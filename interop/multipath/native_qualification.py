#!/usr/bin/env python3
"""E6 native qualification: a missing, skipped or unobserved class is a failed claim."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import struct
import subprocess
import time

GO_VERSIONS = ["go1.26.11", "go1.27.4"]
SUPPORTED_ARCHES = {
    "amd64": {"machines": ("x86_64", "amd64"), "elf_machine": 62},
    "arm64": {"machines": ("aarch64", "arm64"), "elf_machine": 183},
}
RUNTIME_TOOLS = ("strace", "sudo", "unshare", "ip", "nft")
TOLERANCE_MS = 20.0
EAGAIN_RULE = "inject=sendmsg:error=EAGAIN"
# Injected classes run under strace, so their timing is attributed, never qualified.
CLASSES = {
    "expired-before-dispatch": {"rule": None, "timing": {"expiry", "successor_publication"}},
    "eagain-to-deadline": {"rule": EAGAIN_RULE, "timing": {"injected_native_return", "injected_publication"}},
    "retry-fallback": {"rule": EAGAIN_RULE + ":when=2+", "drop_udp": True, "timing": {"injected_retry_return", "injected_fallback_return"}},
    "queued-expiry": {"rule": EAGAIN_RULE, "timing": {"injected_queued_expiry", "injected_current_return"}},
    # R21: these two cases must also witness the delivered writer yield. Each witness
    # fact is positive, and a marked group has more than one datagram.
    "shutdown-join": {"rule": None, "timing": {"public_write_return"}, "witness": ("marked_group_datagrams", "marked_witnessed", "active_close_return_after_close_ms")},
    "request-contention": {
        "rule": None,
        "timing": {"native_return_overrun", "publication", "pressure_native_return_overrun", "pressure_publication"},
        "witness": ("marked_group_datagrams", "marked_witnessed", "pressure_marked_group_datagrams", "pressure_marked_witnessed"),
    },
}
# Only the full profile is native qualification. A named partial profile reports
# its own exact inventory and never claims the full one.
PROFILES = {"full": tuple(CLASSES), "writer-yield": ("shutdown-join", "request-contention")}
NAMESPACE_SETUP = (
    "ip link set lo up && nft add table inet qual && "
    "nft add chain inet qual out '{ type filter hook output priority 0; }' && "
    "nft add rule inet qual out meta l4proto udp drop"
)


def command_for(name, binary, trace):
    selector = f"-test.run=^TestNativeQualification$/^{name}$"
    test = [binary, selector, "-test.count=1", "-test.timeout=30s", "-test.v"]
    rule = CLASSES[name]["rule"]
    if rule is None:
        return test
    traced = ["strace", "-f", "-qq", "--seccomp-bpf", "-o", trace, "-e", "trace=sendmsg", "-e", rule, *test]
    if not CLASSES[name].get("drop_udp"):
        return traced
    # exec keeps the disposable namespace's lifetime equal to the traced process.
    quoted = " ".join(f"'{part}'" for part in traced)
    return ["sudo", "-n", "unshare", "-n", "sh", "-c", f"{NAMESPACE_SETUP} && exec {quoted}"]


def with_evidence(command, evidence):
    # sudo clears the environment, so a namespaced class receives it explicitly.
    if command[0] == "sudo":
        return [*command[:2], "env", f"NATIVE_QUAL_EVIDENCE={evidence}", *command[2:]]
    return command


def check_output(name, output):
    for word in ("SKIP", "FAIL"):
        if re.search(rf"^\s*(--- )?{word}\b", output, re.MULTILINE):
            raise ValueError(f"{word}: {name}")
    if output.count(f"--- PASS: TestNativeQualification/{name} ") != 1:
        raise ValueError(f"{name} must pass exactly once")


def check_trace(name, trace):
    # strace splits a call when another thread's event interleaves. The result is
    # on its resumed line.
    calls = [line for line in trace.splitlines() if "sendmsg resumed>" in line or (" sendmsg(" in line and not line.endswith("<unfinished ...>"))]
    injected = [line for line in calls if "EAGAIN" in line and line.endswith("(INJECTED)")]
    rule = CLASSES[name]["rule"]
    if rule is None:
        if "INJECTED" in trace:
            raise ValueError(f"{name} is uninstrumented: no injection may appear")
        return
    if CLASSES[name].get("drop_udp"):
        real_eperm = bool(calls) and "EPERM" in calls[0] and "INJECTED" not in calls[0]
        if not real_eperm or len(injected) < 2 or len(injected) != len(calls) - 1:
            raise ValueError(f"{name}: retry needs one real EPERM, then at least two injected EAGAIN calls")
        return
    if not injected:
        raise ValueError(f"{name}: no injected sendmsg in the trace")


def check_evidence(name, go, evidence, arch="amd64"):
    if not isinstance(evidence, dict):
        raise ValueError(f"{name}: evidence must be a JSON object")
    if arch not in SUPPORTED_ARCHES:
        raise ValueError(f"unsupported arch: {arch}")
    if evidence.get("class") != name:
        raise ValueError(f"evidence class {evidence.get('class')} is not {name}")
    if evidence.get("go") != go:
        raise ValueError(f"evidence toolchain {evidence.get('go')} is not {go}")
    if evidence.get("goos") != "linux":
        raise ValueError(f"evidence goos {evidence.get('goos')!r} is not 'linux'")
    if evidence.get("goarch") != arch:
        raise ValueError(f"evidence goarch {evidence.get('goarch')!r} is not {arch!r}")
    facts = evidence.get("facts")
    if facts is None:
        facts = {}
    elif not isinstance(facts, dict):
        raise ValueError(f"{name}: facts must be a JSON object")
    for key in CLASSES[name].get("witness", ()):
        value = facts.get(key)
        floor = 1 if key.endswith("marked_group_datagrams") else 0
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= floor:
            raise ValueError(f"{name}: witness fact {key} must be a finite number greater than {floor}, got {value!r}")
    timing = evidence.get("timing_ms")
    if timing is None:
        timing = {}
    elif not isinstance(timing, dict):
        raise ValueError(f"{name}: timing_ms must be a JSON object")
    missing = CLASSES[name]["timing"] - timing.keys()
    if missing:
        raise ValueError(f"{name}: timing not recorded: {sorted(missing)}")
    for key, value in timing.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValueError(f"{name}: timing {key} must be a finite number, got {value!r}")
    if CLASSES[name]["rule"] is not None:
        if evidence.get("traversal") is not True:
            raise ValueError(f"{name}: native poll traversal was not observed")
        return
    late = {key: value for key, value in timing.items() if value > TOLERANCE_MS}
    if late:
        raise ValueError(f"{name}: over the {TOLERANCE_MS} ms tolerance: {late}")


def check_accounting(instances, profile="full"):
    expected = sorted((go, name) for go in GO_VERSIONS for name in PROFILES[profile])
    if sorted(instances) != expected:
        raise ValueError(f"expected the {len(expected)} fixed {profile} instances exactly once, got {len(instances)}")


def status_for(profile, arch="amd64"):
    if arch not in SUPPORTED_ARCHES:
        raise ValueError(f"unsupported arch: {arch}")
    return {
        "profile": profile,
        "arch": arch,
        "instances": len(GO_VERSIONS) * len(PROFILES[profile]),
        "status": "pass",
        "full_qualification": profile == "full",
    }


def build_only_status(profile, arch="amd64"):
    if profile not in PROFILES:
        raise ValueError(f"unsupported profile: {profile}")
    if arch not in SUPPORTED_ARCHES:
        raise ValueError(f"unsupported arch: {arch}")
    return {
        "mode": "build-only",
        "profile": profile,
        "arch": arch,
        "toolchains": len(GO_VERSIONS),
        "instances": 0,
        "status": "built",
        "full_qualification": False,
        "qualification_executed": False,
    }


def is_sha256(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{64}", value))


def check_results(results):
    if not isinstance(results, dict):
        raise ValueError("results must be a JSON object")
    if results.get("goos") != "linux":
        raise ValueError(f"results goos {results.get('goos')!r} is not 'linux'")
    arch = results.get("arch")
    if arch not in SUPPORTED_ARCHES:
        raise ValueError(f"unsupported results arch: {arch!r}")
    profile = results.get("profile")
    if profile not in PROFILES:
        raise ValueError(f"unsupported results profile: {profile!r}")
    mode = results.get("mode", "run")
    if mode not in ("run", "build-only"):
        raise ValueError(f"unsupported results mode: {mode!r}")
    toolchains = results.get("toolchains")
    if not isinstance(toolchains, dict) or set(toolchains.keys()) != set(GO_VERSIONS):
        raise ValueError(f"results toolchains must match {GO_VERSIONS}, got {sorted(toolchains) if isinstance(toolchains, dict) else type(toolchains).__name__}")
    toolchain_prefix = results.get("toolchain_prefix")
    if toolchain_prefix is not None and (not isinstance(toolchain_prefix, str) or not toolchain_prefix):
        raise ValueError(f"invalid toolchain_prefix: {toolchain_prefix!r}")
    expected_machine = SUPPORTED_ARCHES[arch]["elf_machine"]
    for go in GO_VERSIONS:
        meta = toolchains[go]
        if not isinstance(meta, dict):
            raise ValueError(f"toolchain {go} metadata must be a JSON object")
        if meta.get("go") != go:
            raise ValueError(f"toolchain {go}: go mismatch {meta.get('go')!r}")
        if meta.get("goos") != "linux":
            raise ValueError(f"toolchain {go}: goos mismatch {meta.get('goos')!r}")
        if meta.get("goarch") != arch:
            raise ValueError(f"toolchain {go}: goarch mismatch {meta.get('goarch')!r}")
        if meta.get("elf_machine") != expected_machine:
            raise ValueError(f"toolchain {go}: elf_machine mismatch {meta.get('elf_machine')!r}")
        goroot = meta.get("goroot")
        if not isinstance(goroot, str) or not goroot:
            raise ValueError(f"toolchain {go}: missing goroot")
        expected_gotoolchain = "local" if toolchain_prefix is not None else go
        if meta.get("gotoolchain") != expected_gotoolchain:
            raise ValueError(f"toolchain {go}: gotoolchain mismatch {meta.get('gotoolchain')!r} (expected {expected_gotoolchain!r})")
        if toolchain_prefix is not None and Path(goroot) != Path(toolchain_prefix) / go:
            raise ValueError(f"toolchain {go}: goroot {goroot!r} does not match toolchain_prefix {toolchain_prefix!r}")
        if meta.get("go_bin") != str(Path(goroot) / "bin" / "go"):
            raise ValueError(f"toolchain {go}: go_bin {meta.get('go_bin')!r} does not match goroot {goroot!r}")
        for digest_key in ("go_bin_sha256", "compile_sha256", "internal/poll/fd_unix.go", "test_binary_sha256"):
            if not is_sha256(meta.get(digest_key)):
                raise ValueError(f"toolchain {go}: invalid SHA-256 for {digest_key}")
    instances = results.get("instances")
    if not isinstance(instances, list):
        raise ValueError("results instances must be a list")
    status = results.get("status")
    if mode == "build-only":
        if instances:
            raise ValueError("build-only results must not contain executed instances")
        if status != build_only_status(profile, arch=arch):
            raise ValueError(f"invalid build-only status: {status!r}")
        return
    pairs = []
    for record in instances:
        if not isinstance(record, dict):
            raise ValueError(f"malformed instance record: {record!r}")
        if record.get("failure") is not None or record.get("exit") != 0:
            raise ValueError(f"results contain failed instance: {record!r}")
        if record.get("arch") != arch:
            raise ValueError(f"instance arch {record.get('arch')!r} does not match results arch {arch!r}")
        rec_go, rec_class = record.get("go"), record.get("class")
        if not isinstance(rec_go, str) or not isinstance(rec_class, str):
            raise ValueError(f"instance missing go/class identity: {record!r}")
        pairs.append((rec_go, rec_class))
    check_accounting(pairs, profile)
    if status != status_for(profile, arch=arch):
        raise ValueError(f"invalid run status: {status!r}")


def normalize_arch(system, machine):
    if system.lower() != "linux":
        raise ValueError(f"native qualification requires Linux amd64 or arm64, got {system}/{machine}")
    for arch, spec in SUPPORTED_ARCHES.items():
        if machine in spec["machines"]:
            return arch
    raise ValueError(f"native qualification requires Linux amd64 or arm64, got {system}/{machine}")


def resolve_toolchain(go, toolchain_prefix=None):
    if toolchain_prefix is None:
        return Path("go"), None, go
    expected_goroot = (Path(toolchain_prefix) / go).resolve()
    go_bin = expected_goroot / "bin" / "go"
    if not go_bin.is_file() or not os.access(go_bin, os.X_OK):
        raise ValueError(f"missing prepared toolchain executable for {go}: {go_bin}")
    return go_bin, expected_goroot, "local"


def check_prerequisites(system, machine, which, *, arch=None, toolchain_prefix=None, require_runtime_tools=True):
    host_arch = normalize_arch(system, machine)
    if arch is not None:
        if arch not in SUPPORTED_ARCHES:
            raise ValueError(f"unsupported arch: {arch}")
        if arch != host_arch:
            raise ValueError(f"requested arch {arch} does not match native host arch {host_arch}")
    if toolchain_prefix is not None:
        for go in GO_VERSIONS:
            resolve_toolchain(go, toolchain_prefix)
    elif which("go") is None:
        raise ValueError("missing prerequisite: go")
    if require_runtime_tools:
        for tool in RUNTIME_TOOLS:
            if which(tool) is None:
                raise ValueError(f"missing prerequisite: {tool}")
    return host_arch


def capture(*command, env=None):
    return subprocess.run(command, env=env, check=True, capture_output=True, text=True).stdout.strip()


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def check_elf_binary(binary, arch):
    if arch not in SUPPORTED_ARCHES:
        raise ValueError(f"unsupported arch: {arch}")
    expected_machine = SUPPORTED_ARCHES[arch]["elf_machine"]
    header = Path(binary).read_bytes()[:64]
    if len(header) < 20:
        raise ValueError(f"ELF binary too short: {binary}")
    magic, ei_class, ei_data, _, e_machine = struct.unpack_from("<4sBB10xHH", header, 0)
    if magic != b"\x7fELF" or ei_class != 2 or ei_data != 1 or e_machine != expected_machine:
        raise ValueError(
            f"ELF mismatch for {arch}: magic={magic!r} class={ei_class} data={ei_data} "
            f"e_machine={e_machine} (expected {expected_machine})"
        )
    return e_machine


def check_go_version_m(output, go, arch):
    lines = output.splitlines()
    if not lines or not lines[0].endswith(f": {go}"):
        raise ValueError(f"go version -m did not report {go}: {lines[0] if lines else '<empty>'}")
    settings = {}
    for line in lines[1:]:
        parts = line.strip().split("\t")
        if len(parts) == 2 and parts[0] == "build" and "=" in parts[1]:
            key, value = parts[1].split("=", 1)
            settings[key] = value
    if settings.get("GOOS") != "linux":
        raise ValueError(f"go version -m reported GOOS={settings.get('GOOS')!r}, expected 'linux'")
    if settings.get("GOARCH") != arch:
        raise ValueError(f"go version -m reported GOARCH={settings.get('GOARCH')!r}, expected {arch!r}")
    tags = settings.get("-tags", "")
    if "nativequal" not in tags.split(","):
        raise ValueError(f"go version -m missing -tags=nativequal: {tags!r}")


def build(go, output, *, arch="amd64", toolchain_prefix=None, runner=capture):
    if arch not in SUPPORTED_ARCHES:
        raise ValueError(f"unsupported arch: {arch}")
    go_bin, expected_goroot, gotoolchain = resolve_toolchain(go, toolchain_prefix)
    env = os.environ | {"GOTOOLCHAIN": gotoolchain, "CGO_ENABLED": "0", "GOFLAGS": "-buildvcs=false"}
    reported = json.loads(runner(str(go_bin), "env", "-json", "GOVERSION", "GOROOT", "GOOS", "GOARCH", "GOTOOLCHAIN", env=env))
    if reported.get("GOVERSION") != go:
        raise ValueError(f"requested {go}, got {reported.get('GOVERSION')}")
    if reported.get("GOOS") != "linux":
        raise ValueError(f"expected GOOS=linux, got {reported.get('GOOS')!r}")
    if reported.get("GOARCH") != arch:
        raise ValueError(f"expected GOARCH={arch}, got {reported.get('GOARCH')!r}")
    if reported.get("GOTOOLCHAIN") != gotoolchain:
        raise ValueError(f"expected GOTOOLCHAIN={gotoolchain}, got {reported.get('GOTOOLCHAIN')!r}")
    raw_goroot = reported.get("GOROOT")
    if not raw_goroot:
        raise ValueError(f"empty GOROOT for {go}")
    goroot = Path(raw_goroot).resolve()
    if expected_goroot is not None and goroot != expected_goroot:
        raise ValueError(f"mismatched GOROOT for {go}: expected {expected_goroot}, got {goroot}")
    binary = output / f"{go}.test"
    runner(str(go_bin), "test", "-c", "-tags=nativequal", "-o", str(binary), ".", env=env)
    elf_machine = check_elf_binary(binary, arch)
    check_go_version_m(runner(str(go_bin), "version", "-m", str(binary), env=env), go, arch)
    resolved_go_bin = goroot / "bin" / "go"
    compile_bin = goroot / "pkg" / "tool" / f"linux_{arch}" / "compile"
    poll_source = goroot / "src" / "internal" / "poll" / "fd_unix.go"
    return binary, {
        "go": go,
        "goos": "linux",
        "goarch": arch,
        "gotoolchain": gotoolchain,
        "goroot": str(goroot),
        "go_bin": str(resolved_go_bin),
        "go_bin_sha256": sha256_file(resolved_go_bin),
        "compile_sha256": sha256_file(compile_bin),
        "internal/poll/fd_unix.go": sha256_file(poll_source),
        "test_binary": str(binary),
        "test_binary_sha256": sha256_file(binary),
        "elf_machine": elf_machine,
    }


def read_loadavg():
    return Path("/proc/loadavg").read_text().strip()


def terminate_process_group(proc, *, privileged=False):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
        return None
    except ProcessLookupError:
        return None
    except PermissionError as pg_error:
        if privileged:
            try:
                capture("sudo", "-n", "kill", "-KILL", "--", f"-{proc.pid}")
                return None
            except (subprocess.CalledProcessError, OSError) as sudo_error:
                return f"process-group cleanup error: {sudo_error}"
        try:
            proc.kill()
            return None
        except ProcessLookupError:
            return None
        except (PermissionError, OSError) as kill_error:
            return f"process cleanup error: {kill_error} (after {pg_error})"


def run_instance(go, name, binary, output, *, arch="amd64", timeout=60):
    directory = output / go / name
    directory.mkdir(parents=True)
    evidence_path = directory / "evidence.json"
    trace_path = directory / "strace.log"
    env = os.environ | {"NATIVE_QUAL_EVIDENCE": str(evidence_path)}
    command = with_evidence(command_for(name, str(binary.resolve()), str(trace_path)), evidence_path)
    load_before = read_loadavg()
    started = time.monotonic()
    timed_out = False
    stdout = ""
    stderr = ""
    returncode = None
    cleanup_errors = []
    privileged = bool(CLASSES[name].get("drop_udp"))
    proc = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        returncode = proc.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        kill_error = terminate_process_group(proc, privileged=privileged)
        if kill_error is not None:
            cleanup_errors.append(kill_error)
        try:
            stdout, stderr = proc.communicate(timeout=10)
            returncode = proc.returncode
        except subprocess.TimeoutExpired:
            cleanup_errors.append("cleanup error: timed-out child did not exit after kill")
            returncode = proc.poll()
    elapsed = time.monotonic() - started
    if privileged:
        try:
            capture("sudo", "-n", "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(directory))
        except (subprocess.CalledProcessError, OSError) as error:
            cleanup_errors.append(f"cleanup error: {error}")
    try:
        (directory / "test.log").write_text((stdout or "") + (stderr or ""))
    except OSError as error:
        cleanup_errors.append(f"log write error: {error}")
    cleanup_error = "; ".join(cleanup_errors) if cleanup_errors else None
    record = {
        "go": go,
        "class": name,
        "arch": arch,
        "command": command,
        "exit": returncode,
        "seconds": round(elapsed, 3),
        "load_before": load_before,
        "load_after": read_loadavg(),
    }
    if cleanup_error is not None:
        record["cleanup_error"] = cleanup_error
    if timed_out:
        failure = f"timeout after {timeout}s"
        if cleanup_error is not None:
            failure = f"{failure}; {cleanup_error}"
        return record, failure
    if cleanup_error is not None:
        return record, cleanup_error
    if returncode != 0:
        return record, f"exit {returncode}"
    try:
        check_output(name, stdout or "")
        check_trace(name, trace_path.read_text() if trace_path.exists() else "")
        check_evidence(name, go, json.loads(evidence_path.read_text()), arch=arch)
    except (ValueError, OSError) as error:
        return record, str(error)
    return record, None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--profile", choices=sorted(PROFILES), default="full")
    parser.add_argument("--arch", choices=sorted(SUPPORTED_ARCHES), default=None)
    parser.add_argument("--toolchain-prefix", type=Path, default=None)
    parser.add_argument("--build-only", action="store_true")
    args = parser.parse_args()
    arch = check_prerequisites(
        platform.system(),
        platform.machine(),
        shutil.which,
        arch=args.arch,
        toolchain_prefix=args.toolchain_prefix,
        require_runtime_tools=not args.build_only,
    )
    args.output.mkdir(parents=True, exist_ok=False)
    strace_version = capture("strace", "-V").splitlines()[0] if shutil.which("strace") else None
    results = {
        "candidate": args.candidate,
        "mode": "build-only" if args.build_only else "run",
        "profile": args.profile,
        "goos": "linux",
        "arch": arch,
        "host_machine": platform.machine(),
        "toolchain_prefix": str(args.toolchain_prefix.resolve()) if args.toolchain_prefix is not None else None,
        "kernel": capture("uname", "-a"),
        "os_release": Path("/etc/os-release").read_text(),
        "strace": strace_version,
        "toolchains": {},
        "instances": [],
    }
    binaries = {}
    # Stop at the first unresolved failure. There is no repeat-until-pass.
    failure = None
    for go in GO_VERSIONS:
        binaries[go], meta = build(go, args.output, arch=arch, toolchain_prefix=args.toolchain_prefix)
        results["toolchains"][go] = meta
    if args.build_only:
        results["status"] = build_only_status(args.profile, arch=arch)
        results_path = args.output / "results.json"
        results_path.write_text(json.dumps(results, indent=2) + "\n")
        check_results(json.loads(results_path.read_text()))
        print(json.dumps(results["status"]))
        return
    for go in GO_VERSIONS:
        for name in PROFILES[args.profile]:
            if failure is None:
                record, failure = run_instance(go, name, binaries[go], args.output, arch=arch)
                record["failure"] = failure
                results["instances"].append(record)
    results_path = args.output / "results.json"
    results_path.write_text(json.dumps(results, indent=2) + "\n")
    if failure is not None:
        raise SystemExit(f"stopped: {failure}")
    check_accounting([(record["go"], record["class"]) for record in results["instances"]], args.profile)
    # Only a complete passing run records a status, so a stopped run claims nothing.
    results["status"] = status_for(args.profile, arch=arch)
    results_path.write_text(json.dumps(results, indent=2) + "\n")
    check_results(json.loads(results_path.read_text()))
    print(json.dumps(results["status"]))


if __name__ == "__main__":
    main()
