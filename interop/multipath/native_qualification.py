#!/usr/bin/env python3
"""E6 native qualification: a missing, skipped or unobserved class is a failed claim."""

import argparse
import contextlib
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
import sys
import time

REPO_ROOT = Path(__file__).resolve().parents[2]
GO_VERSIONS = ["go1.26.11", "go1.27.4"]
SUPPORTED_ARCHES = {
    "amd64": {"machines": ("x86_64", "amd64"), "elf_machine": 62},
    "arm64": {"machines": ("aarch64", "arm64"), "elf_machine": 183},
}
# Exact prepared distribution prefix and digests bound by MP-ARM-A0
# (docs/audits/2026-11-30-linux-arm64-a0-venue-receipt.md).
A0_ARM64_TOOLCHAIN_PREFIX = Path("/home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains")
A0_ARM64_TOOLCHAIN_DIGESTS = {
    "go1.26.11": {
        "go_bin_sha256": "2c77b9243b17c9d5ecd5983acbdeaee36d470a9b62a2952f1279c319cc9b97fb",
        "compile_sha256": "fcd8ab38428db95acaa3e732570798c354ccbf8521394396acc29549c3e69d68",
        "internal/poll/fd_unix.go": "689fb78bb32b8e810fa1dd2ded475a79574f24a8f40260af2d4a3273392bc2cc",
    },
    "go1.27.4": {
        "go_bin_sha256": "59c65090beeda377c09007eb8fae1c6aadf0a7b551e65ee13d461092d29e8005",
        "compile_sha256": "4070e0e743ba23672219a3687a1f9bfb489fa5c95bfb6584b4f33932339f92ef",
        "internal/poll/fd_unix.go": "675f74e8cbfc73170e08b43947c131706cd59e498d722555fe3b793618f5f162",
    },
}
RUNTIME_TOOLS = ("strace", "sudo", "unshare", "ip", "nft")
TOLERANCE_MS = 20.0
REAP_TIMEOUT_S = 10
CLEANUP_CMD_TIMEOUT_S = 10
PRIVILEGED_TEARDOWN_TIMEOUT_S = 5.0
PRIVILEGED_TEARDOWN_POLL_S = 0.05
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
WITNESS_FACT_SPECS = {
    "marked_group_datagrams": ("int", 1),
    "marked_witnessed": ("int", 0),
    "pressure_marked_group_datagrams": ("int", 1),
    "pressure_marked_witnessed": ("int", 0),
    "active_close_return_after_close_ms": ("number", 0),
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
        kind, floor = WITNESS_FACT_SPECS[key]
        if kind == "int":
            if type(value) is not int or value <= floor:
                raise ValueError(f"{name}: witness fact {key} must be an integer greater than {floor}, got {value!r}")
        else:
            if type(value) not in (int, float) or (type(value) is float and not math.isfinite(value)) or value <= floor:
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


def check_exact_dict(actual, expected, label):
    if not isinstance(actual, dict) or set(actual.keys()) != set(expected.keys()):
        raise ValueError(f"invalid {label}: {actual!r}")
    for key, expected_val in expected.items():
        actual_val = actual[key]
        if type(actual_val) is not type(expected_val) or actual_val != expected_val:
            raise ValueError(f"invalid {label} field {key}: got {actual_val!r} ({type(actual_val).__name__}), expected {expected_val!r} ({type(expected_val).__name__})")


def check_toolchain_digests(go, arch, digests):
    if arch != "arm64":
        return
    expected = A0_ARM64_TOOLCHAIN_DIGESTS[go]
    for key, want in expected.items():
        got = digests.get(key)
        if got != want:
            raise ValueError(f"toolchain {go} arm64 {key} digest mismatch against A0: got {got!r}, expected {want!r}")


def check_results(results):
    if not isinstance(results, dict):
        raise ValueError("results must be a JSON object")
    candidate = results.get("candidate")
    if not isinstance(candidate, str) or not candidate.strip():
        raise ValueError(f"results missing non-empty candidate: {candidate!r}")
    if "mode" not in results or results["mode"] not in ("run", "build-only"):
        raise ValueError(f"results missing or unsupported mode: {results.get('mode')!r}")
    mode = results["mode"]
    if results.get("goos") != "linux":
        raise ValueError(f"results goos {results.get('goos')!r} is not 'linux'")
    arch = results.get("arch")
    if arch not in SUPPORTED_ARCHES:
        raise ValueError(f"unsupported results arch: {arch!r}")
    host_machine = results.get("host_machine")
    if not isinstance(host_machine, str) or not host_machine:
        raise ValueError(f"results missing host_machine: {host_machine!r}")
    host_arch = normalize_arch("linux", host_machine)
    if host_arch != arch:
        raise ValueError(f"results host_machine {host_machine!r} ({host_arch}) does not match results arch {arch!r}")
    profile = results.get("profile")
    if profile not in PROFILES:
        raise ValueError(f"unsupported results profile: {profile!r}")
    toolchains = results.get("toolchains")
    if not isinstance(toolchains, dict) or set(toolchains.keys()) != set(GO_VERSIONS):
        raise ValueError(f"results toolchains must match {GO_VERSIONS}, got {sorted(toolchains) if isinstance(toolchains, dict) else type(toolchains).__name__}")
    toolchain_prefix = results.get("toolchain_prefix")
    if arch == "arm64":
        if not isinstance(toolchain_prefix, str) or Path(toolchain_prefix) != A0_ARM64_TOOLCHAIN_PREFIX:
            raise ValueError(
                f"arm64 results require A0 toolchain_prefix {A0_ARM64_TOOLCHAIN_PREFIX}, got {toolchain_prefix!r}"
            )
    elif toolchain_prefix is not None and (not isinstance(toolchain_prefix, str) or not toolchain_prefix.strip()):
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
        if type(meta.get("elf_machine")) is not int or meta.get("elf_machine") != expected_machine:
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
        check_toolchain_digests(go, arch, meta)
    instances = results.get("instances")
    if not isinstance(instances, list):
        raise ValueError("results instances must be a list")
    status = results.get("status")
    if mode == "build-only":
        if instances:
            raise ValueError("build-only results must not contain executed instances")
        check_exact_dict(status, build_only_status(profile, arch=arch), "build-only status")
        return
    pairs = []
    for record in instances:
        if not isinstance(record, dict):
            raise ValueError(f"malformed instance record: {record!r}")
        if "failure" not in record or record["failure"] is not None:
            raise ValueError(f"results contain failed or incomplete instance: {record!r}")
        if "cleanup_error" in record:
            raise ValueError(f"results contain instance cleanup_error key: {record!r}")
        if type(record.get("exit")) is not int or record["exit"] != 0:
            raise ValueError(f"results contain non-zero or non-integer exit: {record!r}")
        if record.get("arch") != arch:
            raise ValueError(f"instance arch {record.get('arch')!r} does not match results arch {arch!r}")
        rec_go, rec_class = record.get("go"), record.get("class")
        if not isinstance(rec_go, str) or not isinstance(rec_class, str):
            raise ValueError(f"instance missing go/class identity: {record!r}")
        pairs.append((rec_go, rec_class))
    check_accounting(pairs, profile)
    check_exact_dict(status, status_for(profile, arch=arch), "run status")


def normalize_arch(system, machine):
    if system.lower() != "linux":
        raise ValueError(f"native qualification requires Linux amd64 or arm64, got {system}/{machine}")
    for arch, spec in SUPPORTED_ARCHES.items():
        if machine in spec["machines"]:
            return arch
    raise ValueError(f"native qualification requires Linux amd64 or arm64, got {system}/{machine}")


def resolve_toolchain(go, toolchain_prefix=None, *, arch="amd64"):
    if arch not in SUPPORTED_ARCHES:
        raise ValueError(f"unsupported arch: {arch}")
    if toolchain_prefix is None:
        if arch == "arm64":
            raise ValueError("arm64 requires --toolchain-prefix bound to A0 prepared toolchains")
        return Path("go"), None, go
    resolved_prefix = Path(toolchain_prefix).resolve()
    if arch == "arm64" and resolved_prefix != A0_ARM64_TOOLCHAIN_PREFIX:
        raise ValueError(f"arm64 requires A0 toolchain prefix {A0_ARM64_TOOLCHAIN_PREFIX}, got {resolved_prefix}")
    expected_goroot = resolved_prefix / go
    if expected_goroot.is_symlink() or expected_goroot.resolve() != expected_goroot:
        raise ValueError(f"prepared toolchain pin directory for {go} must not be redirected: {expected_goroot}")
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
    if toolchain_prefix is not None or host_arch == "arm64":
        for go in GO_VERSIONS:
            resolve_toolchain(go, toolchain_prefix, arch=host_arch)
    elif which("go") is None:
        raise ValueError("missing prerequisite: go")
    if require_runtime_tools:
        for tool in RUNTIME_TOOLS:
            if which(tool) is None:
                raise ValueError(f"missing prerequisite: {tool}")
    return host_arch


def capture(*command, env=None, cwd=None, timeout=None, start_new_session=False):
    return subprocess.run(
        command,
        env=env,
        cwd=cwd,
        timeout=timeout,
        start_new_session=start_new_session,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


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


def check_test_listing(list_output, binary):
    listed = [line.strip() for line in list_output.splitlines() if line.strip().startswith("Test")]
    if listed != ["TestNativeQualification"]:
        raise ValueError(f"built binary {binary} must list TestNativeQualification exactly once, got {listed!r}")


def build(go, output, *, arch="amd64", toolchain_prefix=None, runner=capture):
    if arch not in SUPPORTED_ARCHES:
        raise ValueError(f"unsupported arch: {arch}")
    go_bin, expected_goroot, gotoolchain = resolve_toolchain(go, toolchain_prefix, arch=arch)
    env = os.environ | {"GOTOOLCHAIN": gotoolchain, "CGO_ENABLED": "0", "GOFLAGS": "-buildvcs=false"}
    reported = json.loads(runner(str(go_bin), "env", "-json", "GOVERSION", "GOROOT", "GOOS", "GOARCH", "GOTOOLCHAIN", env=env, cwd=REPO_ROOT))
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
    resolved_go_bin = goroot / "bin" / "go"
    compile_bin = goroot / "pkg" / "tool" / f"linux_{arch}" / "compile"
    poll_source = goroot / "src" / "internal" / "poll" / "fd_unix.go"
    digests = {
        "go_bin_sha256": sha256_file(resolved_go_bin),
        "compile_sha256": sha256_file(compile_bin),
        "internal/poll/fd_unix.go": sha256_file(poll_source),
    }
    check_toolchain_digests(go, arch, digests)
    binary = Path(output).resolve() / f"{go}.test"
    runner(str(go_bin), "test", "-c", "-tags=nativequal", "-o", str(binary), ".", env=env, cwd=REPO_ROOT)
    elf_machine = check_elf_binary(binary, arch)
    check_go_version_m(runner(str(go_bin), "version", "-m", str(binary), env=env, cwd=REPO_ROOT), go, arch)
    check_test_listing(runner(str(binary), "-test.list=^TestNativeQualification$", env=env, cwd=REPO_ROOT), binary)
    return binary, {
        "go": go,
        "goos": "linux",
        "goarch": arch,
        "gotoolchain": gotoolchain,
        "goroot": str(goroot),
        "go_bin": str(resolved_go_bin),
        **digests,
        "test_binary": str(binary),
        "test_binary_sha256": sha256_file(binary),
        "elf_machine": elf_machine,
    }


def read_loadavg():
    return Path("/proc/loadavg").read_text().strip()


class _DeferredInterrupt(BaseException):
    """Internal interrupt raised inside DeferredInterrupts.interruptible().

    Inherits from BaseException rather than KeyboardInterrupt so CPython's
    Popen.communicate() does not catch it for _sigint_wait_secs and reap the
    direct child before descendant cleanup runs. DeferredInterrupts.__exit__
    converts it to KeyboardInterrupt on exit.
    """

    def __init__(self, signal_name):
        super().__init__(signal_name)
        self.signal_name = signal_name


class DeferredInterrupts:
    """SIGINT and SIGTERM guard for one qualification instance.

    Signals raise only inside interruptible(); during child launch/registration
    and teardown they are recorded and honored once teardown completes and
    previous dispositions are restored. Inherited SIG_IGN stays installed so
    neither the driver nor its children override an ignored signal.
    """

    SIGNALS = (signal.SIGINT, signal.SIGTERM)

    def __init__(self, on_deferred=None):
        self._on_deferred = on_deferred
        self._deferred_reported = False

    def _report_deferred_once(self):
        if not self._deferred_reported and self._on_deferred is not None:
            self._deferred_reported = True
            try:
                self._on_deferred()
            except OSError:
                pass

    def __enter__(self):
        self.pending, self.armed, self.installed = [], False, []
        self._delivered_on_restore = set()
        self.previous = {number: signal.getsignal(number) for number in self.SIGNALS}
        try:
            for number in self.SIGNALS:
                if self.previous[number] is not signal.SIG_IGN:
                    signal.signal(number, self.handle)
                    self.installed.append(number)
        except BaseException:
            self.restore()
            raise
        return self

    def restore(self, *, report_if_pending=False):
        if not self.installed:
            return
        signals_to_block = set(self.installed)
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, signals_to_block)
        try:
            for number in self.installed:
                previous = self.previous[number]
                signal.signal(number, signal.SIG_DFL if previous is None else previous)
            self.installed = []
            # Check for signals newly delivered while masked during restoration
            # (excluding any signal already blocked in the caller's previous_mask)
            # before unmasking, where SIG_DFL could terminate immediately or a
            # returning custom handler could otherwise swallow the cancellation.
            newly_pending = [
                number
                for number in self.SIGNALS
                if number in signals_to_block and number not in previous_mask and number in signal.sigpending()
            ]
            if newly_pending:
                if report_if_pending:
                    self._report_deferred_once()
                for number in newly_pending:
                    if number not in self.pending:
                        self.pending.append(number)
                    self._delivered_on_restore.add(number)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)

    def handle(self, number, frame):
        self.pending.append(number)
        if self.armed:
            self.armed = False
            raise _DeferredInterrupt(signal.Signals(number).name)

    def raise_if_pending(self):
        if self.pending:
            raise _DeferredInterrupt(signal.Signals(self.pending[0]).name)

    @contextlib.contextmanager
    def interruptible(self):
        self.armed = True  # armed first: a signal after this raises; one before is pending
        try:
            if self.pending:
                self.armed = False
                raise _DeferredInterrupt(signal.Signals(self.pending[0]).name)
            yield
        finally:
            self.armed = False

    def __exit__(self, kind, error, traceback):
        can_report = error is None or isinstance(error, Exception)
        if can_report and self.pending:
            self._report_deferred_once()
        try:
            self.restore(report_if_pending=can_report)
        except BaseException:
            if can_report:
                self._report_deferred_once()
            raise
        if isinstance(error, _DeferredInterrupt):
            raise KeyboardInterrupt(error.signal_name) from None
        if self.pending and can_report:
            self._report_deferred_once()
            number = self.pending[0]
            handler = self.previous[number]
            if (
                number not in self._delivered_on_restore
                and callable(handler)
                and handler is not signal.default_int_handler
            ):
                handler(number, None)
            if error is None:
                raise KeyboardInterrupt(signal.Signals(number).name)
            raise KeyboardInterrupt(signal.Signals(number).name) from error
        return False


def parse_process_table(output):
    rows = {}
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 5:
            raise ValueError(f"malformed ps output line: {raw_line!r}")
        try:
            pid, ppid, pgid, sid = int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3])
        except ValueError as error:
            raise ValueError(f"malformed ps output line: {raw_line!r}") from error
        rows[pid] = (ppid, pgid, sid, parts[4])
    return rows


def collect_owned_processes(
    root_pid,
    rows,
    *,
    tracked_pgids=(),
    tracked_sids=(),
    exclude_pids=(),
    exclude_pgids=(),
    exclude_sids=(),
):
    excluded_pids = {0, 1, *exclude_pids}
    excluded_pgids = {0, 1, *exclude_pgids}
    excluded_sids = {0, 1, *exclude_sids}
    owned_pids = {root_pid} if root_pid in rows and root_pid not in excluded_pids else set()
    owned_pgids = (set(tracked_pgids) | {root_pid}) - excluded_pgids
    owned_sids = (set(tracked_sids) | {root_pid}) - excluded_sids

    changed = True
    while changed:
        changed = False
        for pid, (ppid, pgid, sid, _) in rows.items():
            if pid in excluded_pids:
                continue
            if pid in owned_pids or ppid in owned_pids or pgid in owned_pgids or sid in owned_sids:
                if pid not in owned_pids:
                    owned_pids.add(pid)
                    changed = True
                if pgid not in excluded_pgids and pgid not in owned_pgids:
                    owned_pgids.add(pgid)
                    changed = True
                if sid not in excluded_sids and sid not in owned_sids:
                    owned_sids.add(sid)
                    changed = True

    def depth_of(pid):
        depth = 0
        seen = set()
        current = pid
        while current != root_pid and current in rows and current not in seen:
            seen.add(current)
            current = rows[current][0]
            depth += 1
        return depth

    live_descendants = sorted(
        pid for pid in owned_pids if pid != root_pid and not rows[pid][3].startswith("Z")
    )
    pgid_depths = {}
    unscoped_live_descendants = []
    for pid in live_descendants:
        pgid = rows[pid][1]
        if pgid in excluded_pgids:
            unscoped_live_descendants.append(pid)
        elif pgid != root_pid:
            pgid_depths[pgid] = max(pgid_depths.get(pgid, -1), depth_of(pid))
    live_descendant_pgids = [
        pgid for pgid, _ in sorted(pgid_depths.items(), key=lambda item: (item[1], item[0]), reverse=True)
    ]
    root_alive = root_pid in rows and not rows[root_pid][3].startswith("Z")
    return live_descendants, live_descendant_pgids, unscoped_live_descendants, root_alive, owned_pgids, owned_sids


def _c_locale_env():
    env = {key: value for key, value in os.environ.items() if not key.startswith("LC_")}
    env.update({"LC_ALL": "C", "LANG": "C", "LANGUAGE": "C"})
    return env


def _chown_directory(directory):
    try:
        capture(
            "sudo",
            "-n",
            "chown",
            "-R",
            f"{os.getuid()}:{os.getgid()}",
            str(directory),
            timeout=CLEANUP_CMD_TIMEOUT_S,
            start_new_session=True,
        )
        return None
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as error:
        return f"cleanup error: {error}"


def _is_esrch_error(error):
    detail = f"{error.stderr or ''}\n{error.stdout or ''}".lower()
    if "no such process" not in detail:
        return False
    return not any(
        marker in detail
        for marker in ("operation not permitted", "password is required", "not allowed")
    )


def _sudo_kill(sig_name, target):
    try:
        capture(
            "sudo",
            "-n",
            "kill",
            f"-{sig_name}",
            "--",
            target,
            env=_c_locale_env(),
            timeout=CLEANUP_CMD_TIMEOUT_S,
            start_new_session=True,
        )
        return None
    except subprocess.CalledProcessError as error:
        if _is_esrch_error(error):
            return None
        return f"process-group cleanup error: {error}"
    except (subprocess.TimeoutExpired, OSError) as error:
        return f"process-group cleanup error: {error}"


def _close_pipes(proc):
    for stream in (getattr(proc, "stdin", None), getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _best_effort_kill_recovery(first_error, target, extra_targets=()):
    recovery_errors = []
    for extra in extra_targets:
        err = _sudo_kill("KILL", extra)
        if err is not None:
            recovery_errors.append(err)
    root_err = _sudo_kill("KILL", target)
    if root_err is not None:
        recovery_errors.append(root_err)
    if recovery_errors:
        return f"{first_error}; recovery {'; '.join(recovery_errors)}"
    return first_error


def _terminate_privileged_tree(proc):
    root_pid = proc.pid
    if isinstance(root_pid, bool) or not isinstance(root_pid, int) or root_pid <= 1 or root_pid == os.getpid():
        return f"process-group cleanup error: invalid child pid {root_pid!r}"
    exclude_pids = {os.getpid()}
    exclude_pgids = {os.getpgrp()}
    exclude_sids = {os.getsid(0)}
    root_target = f"-{root_pid}"

    # Freeze sudo's own group before snapshotting so sudo cannot spawn a new
    # Defaults use_pty session between ps inspection and SIGKILL.
    stop_error = _sudo_kill("STOP", root_target)
    if stop_error is not None:
        return _best_effort_kill_recovery(stop_error, root_target)

    tracked_pgids = {root_pid} - exclude_pgids
    tracked_sids = {root_pid} - exclude_sids
    observed_descendant_pids = set()
    ownership_anchored = False
    root_killed = False
    deadline = time.monotonic() + PRIVILEGED_TEARDOWN_TIMEOUT_S

    while True:
        try:
            ps_output = capture(
                "sudo",
                "-n",
                "ps",
                "-eo",
                "pid=,ppid=,pgid=,sid=,stat=",
                timeout=CLEANUP_CMD_TIMEOUT_S,
                start_new_session=True,
            )
            rows = parse_process_table(ps_output)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as error:
            base_error = f"process-group cleanup error: failed to inspect privileged descendants: {error}"
            if not root_killed:
                return _best_effort_kill_recovery(base_error, root_target)
            return base_error

        live_descendants, live_descendant_pgids, unscoped_live_descendants, root_alive, owned_pgids, owned_sids = (
            collect_owned_processes(
                root_pid,
                rows,
                tracked_pgids=tracked_pgids,
                tracked_sids=tracked_sids,
                exclude_pids=exclude_pids,
                exclude_pgids=exclude_pgids,
                exclude_sids=exclude_sids,
            )
        )
        tracked_pgids.update(owned_pgids)
        tracked_sids.update(owned_sids)
        owned_live_descendants = set(live_descendants)
        observed_descendant_pids.update(owned_live_descendants)

        # If a previously owned descendant PID is still live outside owned_pids
        # (e.g. detached via setsid() while sudo exited), fail closed without
        # signaling an unverified bare numeric PID.
        detached_live = sorted(
            pid
            for pid in observed_descendant_pids
            if pid not in owned_live_descendants and pid in rows and not rows[pid][3].startswith("Z")
        )
        if detached_live:
            base_error = (
                f"process-group cleanup error: unconfirmed privileged descendant ownership/termination: {detached_live}"
            )
            if not root_killed:
                return _best_effort_kill_recovery(base_error, root_target)
            return base_error

        if root_killed and ownership_anchored and not live_descendants and not root_alive:
            return None

        descendant_targets = [f"-{pgid}" for pgid in live_descendant_pgids] + [
            str(pid) for pid in unscoped_live_descendants
        ]

        if not root_killed:
            if not root_alive and not ownership_anchored:
                # First inspection already saw sudo dead/zombie, so any Defaults use_pty
                # child session would have been reparented before we could observe it.
                # Clean verified targets best-effort, but fail closed and withhold chown.
                base_error = (
                    "process-group cleanup error: sudo root process exited before privileged descendants could be verified"
                )
                return _best_effort_kill_recovery(base_error, root_target, extra_targets=descendant_targets)
            # Confirm live members of sudo's own process group entered stopped
            # state (T/t) before relying on membership and sending SIGKILL to
            # -root_pid (closes early Defaults use_pty setsid() startup race).
            unstopped_root_group = [
                pid
                for pid in ([root_pid] if root_alive else []) + live_descendants
                if pid in rows and rows[pid][1] == root_pid and rows[pid][3][:1] not in ("T", "t")
            ]
            if unstopped_root_group:
                if time.monotonic() >= deadline:
                    base_error = (
                        f"process-group cleanup error: root process group did not stop before kill: {sorted(unstopped_root_group)}"
                    )
                    return _best_effort_kill_recovery(base_error, root_target, extra_targets=descendant_targets)
                retry_stop_error = _sudo_kill("STOP", root_target)
                if retry_stop_error is not None:
                    return _best_effort_kill_recovery(retry_stop_error, root_target, extra_targets=descendant_targets)
                time.sleep(min(PRIVILEGED_TEARDOWN_POLL_S, max(0.0, deadline - time.monotonic())))
                continue
            ownership_anchored = True

        if root_killed and time.monotonic() >= deadline:
            remaining = list(live_descendants) + ([root_pid] if root_alive else [])
            return f"process-group cleanup error: privileged descendants still alive after kill: {sorted(remaining)}"

        target_errors = []
        for target in descendant_targets:
            kill_error = _sudo_kill("KILL", target)
            if kill_error is not None:
                target_errors.append(kill_error)
        if target_errors:
            first_and_rest = "; ".join(target_errors)
            if not root_killed:
                return _best_effort_kill_recovery(first_and_rest, root_target)
            return first_and_rest

        kill_error = _sudo_kill("KILL", root_target)
        if kill_error is not None:
            return _best_effort_kill_recovery(kill_error, root_target)
        root_killed = True

        time.sleep(min(PRIVILEGED_TEARDOWN_POLL_S, max(0.0, deadline - time.monotonic())))


def terminate_process_group(proc, *, privileged=False):
    if privileged:
        return _terminate_privileged_tree(proc)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
        return None
    except ProcessLookupError:
        return None
    except PermissionError as pg_error:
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
    proc = None
    completed_output = None
    reaped = False

    def report_deferred_cleanup_errors():
        if cleanup_errors:
            try:
                print(
                    f"native_qualification cleanup ({go}/{name}): {'; '.join(cleanup_errors)}",
                    file=sys.stderr,
                    flush=True,
                )
            except OSError:
                pass

    with DeferredInterrupts(on_deferred=report_deferred_cleanup_errors) as interrupts:
        try:
            interrupts.raise_if_pending()
            proc = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
            with interrupts.interruptible():
                completed_output = proc.communicate(timeout=timeout)
            stdout, stderr = completed_output
            returncode = proc.returncode
            reaped = True
        except subprocess.TimeoutExpired:
            timed_out = True
            kill_error = terminate_process_group(proc, privileged=privileged)
            if kill_error is not None:
                cleanup_errors.append(kill_error)
            try:
                stdout, stderr = proc.communicate(timeout=REAP_TIMEOUT_S)
                returncode = proc.returncode
                reaped = True
            except subprocess.TimeoutExpired:
                cleanup_errors.append("cleanup error: timed-out child did not exit after kill")
                returncode = proc.poll()
                reaped = False
            except AttributeError:
                _close_pipes(proc)
                try:
                    returncode = proc.wait(timeout=REAP_TIMEOUT_S)
                    reaped = True
                except subprocess.TimeoutExpired:
                    cleanup_errors.append("cleanup error: timed-out child did not exit after kill")
                    returncode = proc.poll()
                    reaped = False
            if privileged:
                if kill_error is None and reaped:
                    chown_error = _chown_directory(directory)
                    if chown_error is not None:
                        cleanup_errors.append(chown_error)
                else:
                    cleanup_errors.append("cleanup error: withheld chown because privileged termination/reap was not confirmed")
            # Flush any recorded cleanup failure before handing signal delivery
            # back to the caller so even a SIG_DFL delivery right at unmask
            # never loses the diagnostic.
            if cleanup_errors:
                interrupts._report_deferred_once()
        except BaseException:
            interrupt_errors = []
            if proc is not None:
                if completed_output is not None:
                    if privileged:
                        chown_error = _chown_directory(directory)
                        if chown_error is not None:
                            interrupt_errors.append(chown_error)
                elif type(proc.returncode) is int:
                    if privileged:
                        interrupt_errors.append(
                            "cleanup error: direct child was reaped during interrupt before privileged descendant termination could be confirmed; withheld chown"
                        )
                    else:
                        interrupt_errors.append(
                            "cleanup error: direct child was reaped during interrupt before process-group termination could be confirmed"
                        )
                else:
                    kill_error = terminate_process_group(proc, privileged=privileged)
                    if kill_error is not None:
                        interrupt_errors.append(kill_error)
                    _close_pipes(proc)
                    try:
                        proc.wait(timeout=REAP_TIMEOUT_S)
                        reaped = True
                    except subprocess.TimeoutExpired:
                        interrupt_errors.append("cleanup error: interrupted child did not exit after kill")
                        reaped = False
                    if privileged:
                        if kill_error is None and reaped:
                            chown_error = _chown_directory(directory)
                            if chown_error is not None:
                                interrupt_errors.append(chown_error)
                        else:
                            interrupt_errors.append("cleanup error: withheld chown because privileged termination/reap was not confirmed")
            if interrupt_errors:
                try:
                    print(
                        f"native_qualification interrupt cleanup ({go}/{name}): {'; '.join(interrupt_errors)}",
                        file=sys.stderr,
                        flush=True,
                    )
                except OSError:
                    pass
            raise
        else:
            if privileged:
                chown_error = _chown_directory(directory)
                if chown_error is not None:
                    cleanup_errors.append(chown_error)
            if cleanup_errors:
                interrupts._report_deferred_once()
    elapsed = time.monotonic() - started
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
    if not args.candidate.strip():
        raise ValueError(f"candidate must be a non-empty string, got {args.candidate!r}")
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
        check_results(results)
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
    check_results(results)
    results_path.write_text(json.dumps(results, indent=2) + "\n")
    check_results(json.loads(results_path.read_text()))
    print(json.dumps(results["status"]))


if __name__ == "__main__":
    main()
