#!/usr/bin/env python3
"""Required peer scenarios: a missing or skipped role is a failed claim."""

import argparse
import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import time

import candidate_binding

PACKAGE = "github.com/GridCastIO/quicquic-go/integrationtests/self"
EXPECTED = ["TestPicoquicOrdinaryControl/client", "TestPicoquicOrdinaryControl/server"]
# R14's two-path smoke reads private owners, so it runs in the root package.
SMOKE_PACKAGE = "github.com/GridCastIO/quicquic-go"
SMOKE_EXPECTED = ["TestPicoquicMultipathSmoke/client", "TestPicoquicMultipathSmoke/server"]
MATRIX_SCENARIOS = (
    "useful-transfer", "absent-negotiation", "path-zero-ack",
    "key-update-silent-path", "status-backup-failover",
    "abandon-reopen-late-feedback", "same-id-migration-rebinding",
    "unequal-mtu-invalid-frame",
)
MATRIX_EXPECTED = [f"TestPicoquicMultipathMatrix/{scenario}/{role}"
                   for scenario in MATRIX_SCENARIOS for role in ("client", "server")]
ZERO_EXPECTED = ["TestMultipathNegotiatedZeroVectors", "TestMultipathNegotiatedZeroControlledPeer"]
# Matrix discovery lists the compiled matrix without executing it; --matrix executes its cases.
DISCOVERY_EXPECTED = ["TestPicoquicMultipathMatrix"]
PICOQUIC_PIN = "fbd46d9a1f54ebf9397f2ee6355b5019ab379fb7"
PICOTLS_PIN = "e446233b4100ebcdec60901c05bfb7f4cd369c5d"
# Each profile is an explicit execution identity. The Linux amd64 Docker profile is the
# default and keeps its image, toolchain and line-buffered launch assumptions.
PROFILES = {
    "linux-docker": ("linux", ("x86_64", "amd64")),
    "linux-arm64-docker": ("linux", ("aarch64", "arm64")),
    "darwin-native": ("darwin", ("arm64",)),
}
DOCKER_PROFILES = {
    "linux-docker": ("amd64", 62, "7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840"),
    "linux-arm64-docker": ("arm64", 183, "3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92"),
}
DOCKER_BASE_IMAGE = "golang:1.27.3-bookworm@sha256:d9b6a1beb9474adc2a1ce842573639b44b2a0dd49b6669f51d3821baf9ec37c9"
DOCKER_BASE_MANIFESTS = {
    "linux-docker": "sha256:e482b31b5d30c31f9e495f4b8cbdf41429b2d74955dfbcd9c0a904483d738390",
    "linux-arm64-docker": "sha256:ae675cdbf1bb782b6de4a56b157c8f91a5c89a594d8fa6475bb71efc4be3cfcb",
}
DEBIAN_SNAPSHOT = "20261031T000000Z"
DEFAULT_BUILD_PACKAGES = Path("/src/build-packages.txt")
DOCKER_ARTIFACTS = {
    "ordinary-control": (Path("/usr/local/bin/picoquicdemo"), Path("/src/peer-control.test")),
    "matrix-discovery": (None, Path("/src/peer-matrix.test")),
    "matrix": (Path("/usr/local/bin/qgf-r17-peer"), Path("/src/peer-matrix.test")),
    "negotiated-zero": (Path("/usr/local/bin/qgf-r17-peer"), Path("/src/peer-matrix.test")),
}
ELF_MACHINES = {62: "x86_64", 183: "aarch64"}
NATIVE_PROFILE = "darwin-native"
PEER_BINARIES = ("picoquicdemo", "qgf-r17-peer")
# The candidate checkout a native test binary is bound to (#1528): by default the one that
# holds this runner, which is the protocol's $SRC.
SOURCE = Path(__file__).resolve().parents[2]


BBR_SCENARIOS = ("useful-transfer", "abandon-reopen-late-feedback", "same-id-migration-rebinding")


def matrix_expected(controller):
    if controller not in ("reno", "bbrv3"):
        raise ValueError("unsupported matrix controller")
    scenarios = BBR_SCENARIOS if controller == "bbrv3" else MATRIX_SCENARIOS
    return [f"TestPicoquicMultipathMatrix/{scenario}/{role}"
            for scenario in scenarios for role in ("client", "server")]


def matrix_invocation(scenario, role, test_binary=None, controller="reno"):
    if f"TestPicoquicMultipathMatrix/{scenario}/{role}" not in matrix_expected(controller):
        raise ValueError("the matrix requires one fixed scenario and endpoint role")
    expression = f"^TestPicoquicMultipathMatrix$/^{scenario}$/^{role}$"
    command = ["go", "test", "-json", "-tags=picoquic", f"-run={expression}", "-count=1", "-timeout=90s", "."]
    if test_binary:
        command = ["go", "tool", "test2json", "-t", "-p", SMOKE_PACKAGE, str(test_binary),
                   "-test.v=test2json", f"-test.run={expression}", "-test.count=1", "-test.timeout=90s"]
    return command, [f"TestPicoquicMultipathMatrix/{scenario}/{role}"]


def check_case_logs(root, expected):
    """Require exactly the declared case logs before reading any metadata, so missing evidence wins."""
    expected_paths = set()
    for case in expected:
        _, scenario, role = case.split("/")
        expected_paths.add(root / scenario / role / "go-test.jsonl")
    actual_paths = set(root.glob("*/*/go-test.jsonl"))
    if actual_paths != expected_paths:
        raise ValueError(f"missing or unexpected matrix case logs: {actual_paths ^ expected_paths}")


def refuse_native_receipt(result, case):
    """Linux amd64 matrix receipts carry no profile or mode; profile-tagged ones belong to their own validator."""
    if "profile" in result or "mode" in result:
        receipt_profile = result.get("profile", "native")
        target = receipt_profile if receipt_profile in PROFILES else NATIVE_PROFILE
        raise ValueError(f"{case}: a {receipt_profile} receipt; validate it with --profile {target}")


def check_matrix(root, controller="reno", policy="primary-backup"):
    expected = matrix_expected(controller)
    identity = None
    check_case_logs(root, expected)
    for case in expected:
        _, scenario, role = case.split("/")
        directory = root / scenario / role
        check_cases((directory / "go-test.jsonl").read_text().splitlines(), SMOKE_PACKAGE, [case])
        result = json.loads((directory / "result.json").read_text())
        refuse_native_receipt(result, case)
        if result.get("status") != "pass" or result.get("executed") != [case] or not result.get("identity"):
            raise ValueError(f"invalid case receipt: {case}")
        if result.get("controller", "reno") != controller:
            raise ValueError(f"matrix controller mismatch: {case}")
        if result.get("policy", "primary-backup") != policy:
            raise ValueError(f"matrix policy mismatch: {case}")
        if identity is None:
            identity = result["identity"]
        elif result["identity"] != identity:
            raise ValueError(f"matrix candidate/build/kernel identity changed: {case}")
    result = {"status": "pass", "executed": expected, "identity": identity, "controller": controller, "policy": policy,
              "guarantee": "example-level; fixed draft-21 QUIC v1 scenarios only"}
    if controller == "reno":
        zero = root / "negotiated-zero"
        if not (zero / "go-test.jsonl").is_file() or not (zero / "result.json").is_file():
            raise ValueError("missing negotiated-zero normative/controlled evidence")
        check_cases((zero / "go-test.jsonl").read_text().splitlines(), SMOKE_PACKAGE, ZERO_EXPECTED)
        zero_result = json.loads((zero / "result.json").read_text())
        refuse_native_receipt(zero_result, "negotiated-zero")
        if zero_result.get("status") != "pass" or zero_result.get("executed") != ZERO_EXPECTED or zero_result.get("identity") != identity:
            raise ValueError("negotiated-zero receipt identity/accounting mismatch")
        result["negotiated_zero"] = {"executed": ZERO_EXPECTED, "independent_peer": False}
    return result


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def is_hex(value, length):
    return isinstance(value, str) and len(value) == length and all(c in "0123456789abcdef" for c in value)


def hex_text(length):
    return lambda value: is_hex(value, length)


def text(value):
    return isinstance(value, str) and value != ""


def exactly(expected):
    return lambda value: value == expected and type(value) is type(expected)


def nonnegative_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0


def command_line(value):
    return isinstance(value, list) and value != [] and all(text(item) for item in value)


def check_record(value, schema, where):
    """Check one parsed JSON value against a typed schema: nested dicts are exact objects,
    callables check values. Unknown, missing or malformed fields fail at any depth."""
    if not isinstance(value, dict) or set(value) != set(schema):
        raise ValueError(f"malformed {where} fields")
    for key, check in schema.items():
        if isinstance(check, dict):
            check_record(value[key], check, f"{where}.{key}")
        elif not check(value[key]):
            raise ValueError(f"malformed {where}.{key}: {value[key]!r}")
    return value


def read_record(path, schema, where):
    try:
        value = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"unreadable {where}: {error}") from error
    return check_record(value, schema, where)


SHA256 = hex_text(64)
REPEATED_SUBTEST = re.compile(r"(.+)#\d+")
GO_RELEASE = re.compile(r"go version go\d+\.\d+(?:\.\d+)?(?:(?:rc|beta)\d+)?(?: X:\S+)? darwin/arm64")
BUILD_IDENTITY_SCHEMA = {
    "version": exactly(1), "profile": exactly(NATIVE_PROFILE),
    "platform": {"system": text, "machine": text, "release": text, "macos": text},
    "picoquic": exactly(PICOQUIC_PIN), "picotls": exactly(PICOTLS_PIN),
    "toolchain": {"cc": text, "sdk_version": text, "sdk_path": text, "cmake": text, "cmake_sha256": SHA256,
                  "pkg_config": text, "pkg_config_sha256": SHA256, "openssl": text, "openssl_root": text,
                  "openssl_static_sha256": {"libcrypto.a": SHA256, "libssl.a": SHA256}},
    "peer_driver_sha256": SHA256,
    "binaries": {name: {"sha256": SHA256} for name in PEER_BINARIES},
    "self_test": exactly("pass"),
}
# The candidate snapshot and the byte-identical rebuild that bind the test binary (#1528),
# in candidate_binding's schema, which every binding reader shares (#1576).
BINDING_FIELDS = ("source", "test_binary_binding")
BINDING_SCHEMA = {"source": candidate_binding.SOURCE_SCHEMA, "test_binary_binding": candidate_binding.BINDING_SCHEMA}
NATIVE_IDENTITY_SCHEMA = {
    "candidate": hex_text(40), "tree": hex_text(40),
    "go": lambda value: text(value) and GO_RELEASE.fullmatch(value) is not None,
    "kernel": {"system": exactly("Darwin"), "release": text, "version": text, "machine": exactly("arm64")},
    "build_identity_sha256": SHA256, "runner_sha256": SHA256, "peer_driver_sha256": SHA256, "test_binary_sha256": SHA256,
} | BINDING_SCHEMA
# Every identity field except the test binary and its binding, which differ between the
# two receipts by design.
NATIVE_SHARED_IDENTITY = tuple(key for key in NATIVE_IDENTITY_SCHEMA if key not in ("test_binary_sha256", "test_binary_binding"))
NATIVE_RUN_SCHEMA = {"profile": exactly(NATIVE_PROFILE), "status": exactly("pass"), "command": command_line,
                     "started": text, "duration_seconds": nonnegative_number}
# A launched peer adds its digest to the identity.
NATIVE_PEER_IDENTITY_SCHEMA = NATIVE_IDENTITY_SCHEMA | {"peer_binary_sha256": SHA256}
# Each native mode writes its own label, so no receipt reads back as another mode's evidence.
NATIVE_RECEIPT_SCHEMAS = {
    "ordinary-control": NATIVE_RUN_SCHEMA | {
        "mode": exactly("ordinary-control"), "policy": exactly("primary-backup"), "controller": exactly("reno"),
        "executed": exactly(EXPECTED), "identity": NATIVE_PEER_IDENTITY_SCHEMA},
    "matrix-discovery": NATIVE_RUN_SCHEMA | {
        "mode": exactly("matrix-discovery"), "listed": exactly(DISCOVERY_EXPECTED), "executed": exactly([]),
        "identity": NATIVE_IDENTITY_SCHEMA},
    # One scenario/role per receipt; check_native_matrix compares the case, controller and policy.
    "matrix": NATIVE_RUN_SCHEMA | {
        "mode": exactly("matrix"), "policy": lambda value: value in ("primary-backup", "aggregate"),
        "controller": lambda value: value in ("reno", "bbrv3"),
        "executed": lambda value: isinstance(value, list) and len(value) == 1 and text(value[0]),
        "identity": NATIVE_PEER_IDENTITY_SCHEMA},
    "negotiated-zero": NATIVE_RUN_SCHEMA | {
        "mode": exactly("negotiated-zero"), "policy": exactly("primary-backup"), "controller": exactly("reno"),
        "executed": exactly(ZERO_EXPECTED), "identity": NATIVE_PEER_IDENTITY_SCHEMA},
}


def is_sha256_digest(value):
    return isinstance(value, str) and len(value) == 71 and value.startswith("sha256:") and is_hex(value[7:], 64)


def docker_identity_schema(profile, with_peer=True, require_test_binary=True):
    goarch, _, go_archive_sha256 = DOCKER_PROFILES[profile]
    _, machines = PROFILES[profile]
    schema = {
        "candidate": hex_text(40),
        "tree": hex_text(40),
        "image": is_sha256_digest,
        "base_image": exactly(DOCKER_BASE_IMAGE),
        "base_manifest": exactly(DOCKER_BASE_MANIFESTS[profile]),
        "debian_snapshot": exactly(DEBIAN_SNAPSHOT),
        "go": exactly(f"go version go1.27.4 linux/{goarch}"),
        "go_archive_sha256": exactly(go_archive_sha256),
        "kernel": {"system": exactly("Linux"), "release": text, "version": text,
                   "machine": lambda value: isinstance(value, str) and value in machines},
        "picoquic": exactly(PICOQUIC_PIN),
        "picotls": exactly(PICOTLS_PIN),
        "build_packages_sha256": SHA256,
        "runner_sha256": SHA256,
        "peer_driver_sha256": SHA256,
        "test_binary_sha256": SHA256 if require_test_binary else (lambda value: value is None or is_hex(value, 64)),
    }
    if with_peer:
        schema["peer_binary_sha256"] = SHA256
    return schema


def execution_identity(binary, test_binary, profile="linux-docker", build_packages=None, mode=None, artifacts=None):
    if profile not in DOCKER_PROFILES:
        raise ValueError(f"unsupported Linux Docker profile: {profile}")
    goarch, elf_machine, go_archive_sha256 = DOCKER_PROFILES[profile]
    candidate = os.environ.get("QGF_SOURCE_COMMIT", "")
    tree = os.environ.get("QGF_SOURCE_TREE", "")
    image = os.environ.get("QGF_IMAGE_ID", "")
    if not is_hex(candidate, 40) or not is_hex(tree, 40) or not is_sha256_digest(image):
        raise ValueError("Docker execution requires exact QGF_SOURCE_COMMIT, QGF_SOURCE_TREE and QGF_IMAGE_ID")
    packages_path = Path(build_packages) if build_packages is not None else DEFAULT_BUILD_PACKAGES
    if not packages_path.is_file() or packages_path.stat().st_size == 0:
        raise ValueError(f"missing or empty build-packages record: {packages_path}")
    version = subprocess.check_output(["go", "version"], text=True, timeout=10).strip()
    if version != f"go version go1.27.4 linux/{goarch}":
        raise ValueError(f"unqualified primary toolchain: {version}")
    if binary is not None:
        check_elf_machine(binary, elf_machine, "peer binary")
    if test_binary is not None:
        check_elf_machine(test_binary, elf_machine, "test binary")
        info = subprocess.check_output(["go", "version", "-m", str(test_binary)], text=True, timeout=10)
        check_test_binary_settings(info, "linux", goarch, "go1.27.4")
    if mode is not None:
        artifact_map = DOCKER_ARTIFACTS if artifacts is None else artifacts
        if mode not in artifact_map:
            raise ValueError(f"unsupported Docker execution mode: {mode}")
        expected_peer, expected_test = artifact_map[mode]
        if binary is not None:
            if expected_peer is None or not Path(expected_peer).is_file():
                raise ValueError(f"missing image peer artifact for {mode}: {expected_peer}")
            if digest(binary) != digest(expected_peer):
                raise ValueError(f"peer binary does not match image artifact {expected_peer}: {binary}")
        if test_binary is not None:
            if expected_test is None or not Path(expected_test).is_file():
                raise ValueError(f"missing image test artifact for {mode}: {expected_test}")
            if digest(test_binary) != digest(expected_test):
                raise ValueError(f"test binary does not match image artifact {expected_test}: {test_binary}")
    identity = {
        "candidate": candidate,
        "tree": tree,
        "image": image,
        "base_image": DOCKER_BASE_IMAGE,
        "base_manifest": DOCKER_BASE_MANIFESTS[profile],
        "debian_snapshot": DEBIAN_SNAPSHOT,
        "go": version,
        "go_archive_sha256": go_archive_sha256,
        "kernel": {"system": platform.system(), "release": platform.release(), "version": platform.version(), "machine": platform.machine()},
        "picoquic": PICOQUIC_PIN,
        "picotls": PICOTLS_PIN,
        "build_packages_sha256": digest(packages_path),
        "runner_sha256": digest(__file__),
        "peer_driver_sha256": digest(Path(__file__).with_name("peer.c")),
        "test_binary_sha256": digest(test_binary) if test_binary else None,
    }
    if binary is not None:
        identity["peer_binary_sha256"] = digest(binary)
    return check_record(identity, docker_identity_schema(profile, with_peer=binary is not None, require_test_binary=test_binary is not None),
                        f"{profile} identity")


def check_cases(lines, package=PACKAGE, expected=EXPECTED):
    passed = []
    for line in lines:
        event = json.loads(line)
        if event.get("Package") != package:
            continue
        action = event.get("Action")
        if action in ("skip", "fail"):
            raise ValueError(f"{action}: {event.get('Test', package)}")
        # Go names a repeated subtest "<name>#NN"; a repeated expected case is a duplicate, not an extra test.
        renamed = REPEATED_SUBTEST.fullmatch(event.get("Test") or "")
        if renamed and renamed.group(1) in expected:
            raise ValueError(f"duplicate expected case: {event['Test']}")
        if action == "pass" and event.get("Test") in expected:
            passed.append(event["Test"])
    if sorted(passed) != sorted(expected):
        raise ValueError(f"missing or duplicate expected cases: {passed}; required {expected}")


def execution_profile(system, machine):
    """Dispatch the host identity to exactly one profile; there is no fallback."""
    for name, (expected_system, machines) in PROFILES.items():
        if system.lower() == expected_system and machine in machines:
            return name
    raise ValueError(f"no peer execution profile for {system}/{machine}")


def check_prerequisites(binary, system, machine, profile="linux-docker"):
    expected_system, machines = PROFILES[profile]
    if system.lower() != expected_system or machine not in machines:
        messages = {
            "linux-docker": "the peer scenarios require Linux amd64",
            "linux-arm64-docker": "the linux-arm64-docker profile requires Linux arm64",
            "darwin-native": "the darwin-native profile requires Darwin arm64",
        }
        raise ValueError(messages[profile])
    if binary is not None and (not Path(binary).is_file() or not os.access(binary, os.X_OK)):
        raise ValueError(f"missing executable peer binary: {binary}")


def required_executables(profile):
    # The native C adapter writes unbuffered output and the ordinary demo is ready
    # when a bounded Dial succeeds, so Darwin does not need GNU stdbuf.
    return ("go", "stdbuf") if profile in DOCKER_PROFILES else ("go",)


def check_elf_machine(path, expected_machine, label="binary"):
    """Require a 64-bit little-endian Linux ELF binary matching the profile's architecture."""
    try:
        header = Path(path).read_bytes()[:20]
    except OSError as error:
        raise ValueError(f"unreadable {label}: {error}") from error
    if len(header) < 20 or header[:4] != b"\x7fELF" or header[4] != 2 or header[5] != 1:
        raise ValueError(f"{label} is not a 64-bit little-endian ELF binary: {path}")
    machine = int.from_bytes(header[18:20], "little")
    if machine != expected_machine:
        actual = ELF_MACHINES.get(machine, f"e_machine={machine}")
        wanted = ELF_MACHINES.get(expected_machine, f"e_machine={expected_machine}")
        raise ValueError(f"{label} architecture is {actual}, not {wanted}: {path}")


def load_build_identity(path, system, machine, binary=None, peer=None):
    """Read back the native build recipe's record; unknown or malformed fields fail. With peer,
    the binary must be the one the record names for that peer."""
    record = read_record(path, BUILD_IDENTITY_SCHEMA, "build identity")
    if record["platform"]["system"] != system or record["platform"]["machine"] != machine:
        raise ValueError(f"build identity platform does not match {system}/{machine}")
    if record["peer_driver_sha256"] != digest(Path(__file__).with_name("peer.c")):
        raise ValueError("build identity was produced from a different peer.c")
    if binary is not None and digest(binary) not in {entry["sha256"] for entry in record["binaries"].values()}:
        raise ValueError(f"peer binary is not one recorded by the build identity: {binary}")
    if binary is not None and peer is not None and digest(binary) != record["binaries"][peer]["sha256"]:
        raise ValueError(f"peer binary is not the {peer} the build identity records: {binary}")
    return record


def check_test_binary_settings(build_info, goos, goarch, toolchain=None):
    """Require `go version -m` build settings of a picoquic-tagged test binary.

    When toolchain is given (such as "go1.27.4"), the binary must have been built by it.
    """
    lines = build_info.splitlines()
    built_by = lines[0].rpartition(": ")[2].strip() if lines else ""
    if toolchain is not None and built_by != toolchain:
        raise ValueError(f"test binary was built by {built_by or 'an unknown toolchain'}, not {toolchain}")
    settings = {}
    for line in lines:
        fields = line.strip().split("\t")
        if len(fields) == 2 and fields[0] == "build":
            key, _, value = fields[1].partition("=")
            settings[key] = value
    tags = settings.get("-tags", "").split(",")
    if settings.get("GOOS") != goos or settings.get("GOARCH") != goarch or "picoquic" not in tags:
        raise ValueError(f"test binary is not a picoquic-tagged {goos}/{goarch} build: {settings}")
    return settings


def native_identity(build_identity, binary, test_binary, source=SOURCE, peer=None):
    candidate = os.environ.get("QGF_SOURCE_COMMIT", "")
    tree = os.environ.get("QGF_SOURCE_TREE", "")
    if not is_hex(candidate, 40) or not is_hex(tree, 40):
        raise ValueError("native execution requires exact QGF_SOURCE_COMMIT and QGF_SOURCE_TREE")
    system, machine = platform.system(), platform.machine()
    load_build_identity(build_identity, system, machine, binary, peer)
    version = subprocess.check_output(["go", "version"], text=True, timeout=10).strip()
    if not version.endswith(" darwin/arm64"):
        raise ValueError(f"native profile requires a darwin/arm64 toolchain: {version}")
    info = subprocess.check_output(["go", "version", "-m", str(test_binary)], text=True, timeout=10)
    check_test_binary_settings(info, "darwin", "arm64", version.split()[2])
    # Before any output or launch: the binary must be the clean candidate's build (#1528).
    bound = candidate_binding.bind(source, candidate, {"test_binary": test_binary}, tree=tree)
    identity = {"candidate": candidate, "tree": tree, "go": version,
                "kernel": {"system": system, "release": platform.release(), "version": platform.version(), "machine": machine},
                "build_identity_sha256": digest(build_identity), "runner_sha256": digest(__file__),
                "peer_driver_sha256": digest(Path(__file__).with_name("peer.c")), "test_binary_sha256": digest(test_binary),
                "source": bound["source"], "test_binary_binding": bound["bindings"]["test_binary"]}
    schema = NATIVE_IDENTITY_SCHEMA
    if binary is not None:
        identity["peer_binary_sha256"] = digest(binary)
        schema = schema | {"peer_binary_sha256": SHA256}
    return check_record(identity, schema, "native identity")


def ordinary_invocation(test_binary=None):
    if test_binary is None:
        command = ["go", "test", "-json", "-tags=picoquic", "-run=^TestPicoquicOrdinaryControl$", "-count=1", "-timeout=90s",
                   "./integrationtests/self", "-version=1"]
    else:
        # An absolute path: a bare name would be looked up on PATH instead of the hashed file.
        command = ["go", "tool", "test2json", "-t", "-p", PACKAGE, str(Path(test_binary).resolve()), "-test.v=test2json",
                   "-test.run=^TestPicoquicOrdinaryControl$", "-test.count=1", "-test.timeout=90s", "-version=1"]
    return command, PACKAGE, EXPECTED


def discovery_command(test_binary):
    return [str(Path(test_binary).resolve()), "-test.list", "^TestPicoquicMultipathMatrix$"]


LINUX_KERNEL_BANNER = re.compile(r"Kernel Version: \d+\.\d+")


def check_listing(lines, profile=None):
    listed = [line.strip() for line in lines if line.strip()]
    # quic_linux_test.go init() emits one leading "Kernel Version: X.Y" line on Linux.
    if profile in DOCKER_PROFILES and listed and LINUX_KERNEL_BANNER.fullmatch(listed[0]):
        listed = listed[1:]
    if listed != DISCOVERY_EXPECTED:
        raise ValueError(f"matrix discovery listed {listed}; required {DISCOVERY_EXPECTED}")
    return listed


def kill_group(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass  # the group already has no members


@contextlib.contextmanager
def sigterm_as_interrupt():
    """While active, SIGTERM raises KeyboardInterrupt, the operator-interrupt unwind path.

    An inherited ignore stays installed, so children still inherit it. The previous
    disposition is restored on exit. Python installs handlers only on the main thread.
    """
    def interrupt(signum, frame):
        raise KeyboardInterrupt("SIGTERM")

    previous = signal.getsignal(signal.SIGTERM)
    if previous is not signal.SIG_IGN:
        signal.signal(signal.SIGTERM, interrupt)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_DFL if previous is None else previous)


def run_group(command, stdout, timeout, env=None, cwd=None):
    """Run one child in its own process group; on any exit or failure, including timeout,
    interrupt or SIGTERM, kill what remains of the group and join the child. Call it from
    the main thread: it installs the SIGTERM conversion while it waits."""
    with sigterm_as_interrupt():
        process = subprocess.Popen(command, env=env, cwd=cwd, stdout=stdout, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        try:
            status = process.wait(timeout=timeout)
        except BaseException:
            kill_group(process.pid)
            process.wait()
            raise
        # A child that exits, for example after a crash, can leave peers it never joined.
        kill_group(process.pid)
        return status


def run_bounded(command, env, log_path, timeout):
    """Run one child in its own process group; on any exit or failure, kill what remains of the group and join the child."""
    with Path(log_path).open("w") as log:
        return run_group(command, log, timeout, env=env)


def read_native_receipt(path, mode, where):
    """Read one native receipt back, naming a missing #1528 binding before its shape, then
    require the binding to describe this receipt's candidate, tree and test binary."""
    try:
        identity = json.loads(Path(path).read_text()).get("identity")
    except (OSError, json.JSONDecodeError, AttributeError):
        identity = None  # read_record reports it
    if isinstance(identity, dict) and any(field not in identity for field in BINDING_FIELDS):
        missing = [field for field in BINDING_FIELDS if field not in identity]
        raise ValueError(f"{where} lacks the #1528 candidate binding ({', '.join(missing)}): "
                         "its test binary was never proven to be the candidate's build")
    receipt = read_record(path, NATIVE_RECEIPT_SCHEMAS[mode], where)
    identity = receipt["identity"]
    candidate_binding.check_binding(identity["source"], identity["test_binary_binding"], identity["test_binary_sha256"],
                                    identity["candidate"], f"{where} identity", "test binary", tree=identity["tree"])
    return receipt


def check_native(root):
    """Read back the native ordinary-control and discovery receipts; neither substitutes for the other."""
    control, discovery = root / "ordinary-control", root / "matrix-discovery"
    paths = (control / "go-test.jsonl", control / "result.json", discovery / "list.txt", discovery / "result.json")
    if not all(path.is_file() for path in paths):
        raise ValueError(f"missing native receipt: {[str(path) for path in paths if not path.is_file()]}")
    check_cases((control / "go-test.jsonl").read_text().splitlines(), PACKAGE, EXPECTED)
    ordinary = read_native_receipt(control / "result.json", "ordinary-control", "native ordinary-control receipt")
    listed = check_listing((discovery / "list.txt").read_text().splitlines(), NATIVE_PROFILE)
    found = read_native_receipt(discovery / "result.json", "matrix-discovery", "native matrix-discovery receipt")
    identities = [ordinary["identity"], found["identity"]]
    if any(identities[0][key] != identities[1][key] for key in NATIVE_SHARED_IDENTITY):
        raise ValueError("native receipts do not share one candidate/toolchain/build identity")
    return {"profile": NATIVE_PROFILE, "status": "pass",
            "ordinary_control": {"executed": EXPECTED, "identity": identities[0]},
            "matrix_discovery": {"listed": listed, "executed": [], "identity": identities[1]},
            "guarantee": "example-level native build, ordinary control and matrix discovery; no multipath executed"}


def check_native_matrix(root, controller="reno", policy="primary-backup"):
    """Read back the native matrix: each case receipt, and for Reno the negotiated-zero
    receipt, with its native label, identity schema and #1528 binding. Every receipt names
    one identity: candidate, tree, toolchain, kernel, build identity, runner, peer and test binary."""
    expected = matrix_expected(controller)
    check_case_logs(root, expected)
    identity = None
    for case in expected:
        _, scenario, role = case.split("/")
        directory = root / scenario / role
        check_cases((directory / "go-test.jsonl").read_text().splitlines(), SMOKE_PACKAGE, [case])
        receipt = read_native_receipt(directory / "result.json", "matrix", f"native matrix receipt {case}")
        if receipt["executed"] != [case]:
            raise ValueError(f"invalid case receipt: {case}")
        if receipt["controller"] != controller:
            raise ValueError(f"matrix controller mismatch: {case}")
        if receipt["policy"] != policy:
            raise ValueError(f"matrix policy mismatch: {case}")
        if identity is None:
            identity = receipt["identity"]
        elif receipt["identity"] != identity:
            raise ValueError(f"native matrix receipts do not share one candidate/toolchain/build identity: {case}")
    result = {"profile": NATIVE_PROFILE, "status": "pass", "executed": expected, "identity": identity,
              "controller": controller, "policy": policy,
              "guarantee": "example-level native Darwin public-profile matrix; fixed draft-21 QUIC v1 scenarios only"}
    if controller == "reno":
        zero = root / "negotiated-zero"
        if not (zero / "go-test.jsonl").is_file() or not (zero / "result.json").is_file():
            raise ValueError("missing negotiated-zero normative/controlled evidence")
        check_cases((zero / "go-test.jsonl").read_text().splitlines(), SMOKE_PACKAGE, ZERO_EXPECTED)
        zero_receipt = read_native_receipt(zero / "result.json", "negotiated-zero", "native negotiated-zero receipt")
        if zero_receipt["identity"] != identity:
            raise ValueError("negotiated-zero receipt identity does not match the matrix cases")
        result["negotiated_zero"] = {"executed": ZERO_EXPECTED, "independent_peer": False}
    return result


def docker_receipt_schema(profile, mode):
    run_schema = {"profile": exactly(profile), "status": exactly("pass"), "command": command_line,
                  "started": text, "duration_seconds": nonnegative_number}
    schemas = {
        "ordinary-control": run_schema | {
            "mode": exactly("ordinary-control"), "policy": exactly("primary-backup"), "controller": exactly("reno"),
            "executed": exactly(EXPECTED),
            "identity": docker_identity_schema(profile, with_peer=True,
                                               require_test_binary=(profile == "linux-arm64-docker"))},
        "matrix-discovery": run_schema | {
            "mode": exactly("matrix-discovery"), "listed": exactly(DISCOVERY_EXPECTED), "executed": exactly([]),
            "identity": docker_identity_schema(profile, with_peer=False, require_test_binary=True)},
        "matrix": run_schema | {
            "mode": exactly("matrix"), "policy": lambda value: value in ("primary-backup", "aggregate"),
            "controller": lambda value: value in ("reno", "bbrv3"),
            "executed": lambda value: isinstance(value, list) and len(value) == 1 and text(value[0]),
            "identity": docker_identity_schema(profile, with_peer=True, require_test_binary=True)},
        "negotiated-zero": run_schema | {
            "mode": exactly("negotiated-zero"), "policy": exactly("primary-backup"), "controller": exactly("reno"),
            "executed": exactly(ZERO_EXPECTED),
            "identity": docker_identity_schema(profile, with_peer=True, require_test_binary=True)},
    }
    return schemas[mode]


DOCKER_SHARED_IDENTITY = tuple(
    key for key in docker_identity_schema("linux-arm64-docker", with_peer=False) if key != "test_binary_sha256"
)


def check_docker_evidence(root, profile, identity):
    """Require host execution-daemon info, inspected image metadata and retained build-packages.txt."""
    goarch = DOCKER_PROFILES[profile][0]
    _, machines = PROFILES[profile]
    info_path, inspect_path, packages_path = root / "docker-info.json", root / "image-inspect.json", root / "build-packages.txt"
    missing = [str(path) for path in (info_path, inspect_path, packages_path) if not path.is_file()]
    if missing:
        raise ValueError(f"missing {profile} daemon/image/package evidence: {missing}")
    if packages_path.stat().st_size == 0:
        raise ValueError(f"empty retained build-packages.txt: {packages_path}")
    packages_sha = digest(packages_path)
    if packages_sha != identity["build_packages_sha256"]:
        raise ValueError("retained build-packages.txt digest does not match receipt build_packages_sha256")
    try:
        info = json.loads(info_path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"unreadable docker-info.json: {error}") from error
    if not isinstance(info, dict):
        raise ValueError("malformed docker-info.json: expected JSON object")
    daemon = {
        "os_type": info.get("OSType"),
        "architecture": info.get("Architecture"),
        "kernel_version": info.get("KernelVersion"),
        "operating_system": info.get("OperatingSystem"),
    }
    if daemon["os_type"] != "linux" or daemon["architecture"] not in machines:
        raise ValueError(f"execution daemon {daemon['os_type']}/{daemon['architecture']} does not match {profile}")
    if daemon["kernel_version"] != identity["kernel"]["release"]:
        raise ValueError(f"execution daemon kernel {daemon['kernel_version']!r} does not match receipt kernel {identity['kernel']['release']!r}")
    if not text(daemon["operating_system"]):
        raise ValueError("malformed docker-info.json OperatingSystem")
    try:
        inspected = json.loads(inspect_path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"unreadable image-inspect.json: {error}") from error
    if not isinstance(inspected, list) or len(inspected) != 1 or not isinstance(inspected[0], dict):
        raise ValueError("malformed image-inspect.json: expected one image inspection object")
    image = {
        "id": inspected[0].get("Id"),
        "os": inspected[0].get("Os"),
        "architecture": inspected[0].get("Architecture"),
    }
    if image["os"] != "linux" or image["architecture"] != goarch:
        raise ValueError(f"inspected image {image['os']}/{image['architecture']} does not match {profile}")
    if image["id"] != identity["image"]:
        raise ValueError(f"inspected image {image['id']!r} does not match receipt image {identity['image']!r}")
    config = inspected[0].get("Config")
    env_list = config.get("Env") if isinstance(config, dict) else None
    if not isinstance(env_list, list) or not all(isinstance(item, str) for item in env_list):
        raise ValueError("malformed image-inspect.json Config.Env")
    for env_key, id_key in (("QGF_SOURCE_COMMIT", "candidate"), ("QGF_SOURCE_TREE", "tree")):
        prefix = f"{env_key}="
        matches = [item[len(prefix):] for item in env_list if item.startswith(prefix)]
        if len(matches) != 1:
            raise ValueError(f"inspected image Config.Env must contain exactly one {env_key} entry, found {len(matches)}")
        if matches[0] != identity[id_key]:
            raise ValueError(f"inspected image {env_key} {matches[0]!r} does not match receipt {id_key} {identity[id_key]!r}")
    return daemon, image, packages_sha


def check_docker_control(root, profile):
    """Read back Linux Docker ordinary-control and matrix-discovery receipts with daemon, image and package evidence."""
    if profile not in DOCKER_PROFILES:
        raise ValueError(f"unsupported Linux Docker profile: {profile}")
    control, discovery = root / "ordinary-control", root / "matrix-discovery"
    paths = (control / "go-test.jsonl", control / "result.json", discovery / "list.txt", discovery / "result.json")
    if not all(path.is_file() for path in paths):
        raise ValueError(f"missing {profile} receipt: {[str(path) for path in paths if not path.is_file()]}")
    check_cases((control / "go-test.jsonl").read_text().splitlines(), PACKAGE, EXPECTED)
    ordinary = read_record(control / "result.json", docker_receipt_schema(profile, "ordinary-control"),
                           f"{profile} ordinary-control receipt")
    listed = check_listing((discovery / "list.txt").read_text().splitlines(), profile)
    found = read_record(discovery / "result.json", docker_receipt_schema(profile, "matrix-discovery"),
                        f"{profile} matrix-discovery receipt")
    identities = [ordinary["identity"], found["identity"]]
    if any(identities[0][key] != identities[1][key] for key in DOCKER_SHARED_IDENTITY):
        raise ValueError(f"{profile} receipts do not share one candidate/image/toolchain/package identity")
    daemon, image, packages_sha = check_docker_evidence(root, profile, identities[0])
    return {"profile": profile, "status": "pass",
            "daemon": daemon, "image": image, "build_packages_sha256": packages_sha,
            "ordinary_control": {"executed": EXPECTED, "identity": identities[0]},
            "matrix_discovery": {"listed": listed, "executed": [], "identity": identities[1]},
            "guarantee": f"example-level {profile} build, ordinary control and matrix discovery; no multipath executed"}


def check_docker_matrix(root, profile, controller="reno", policy="primary-backup"):
    """Read back a profile-tagged Linux Docker matrix and, for Reno, negotiated-zero receipts."""
    if profile not in DOCKER_PROFILES:
        raise ValueError(f"unsupported Linux Docker profile: {profile}")
    expected = matrix_expected(controller)
    check_case_logs(root, expected)
    identity = None
    for case in expected:
        _, scenario, role = case.split("/")
        directory = root / scenario / role
        check_cases((directory / "go-test.jsonl").read_text().splitlines(), SMOKE_PACKAGE, [case])
        receipt = read_record(directory / "result.json", docker_receipt_schema(profile, "matrix"),
                              f"{profile} matrix receipt {case}")
        if receipt["executed"] != [case]:
            raise ValueError(f"invalid case receipt: {case}")
        if receipt["controller"] != controller:
            raise ValueError(f"matrix controller mismatch: {case}")
        if receipt["policy"] != policy:
            raise ValueError(f"matrix policy mismatch: {case}")
        if identity is None:
            identity = receipt["identity"]
        elif receipt["identity"] != identity:
            raise ValueError(f"{profile} matrix receipts do not share one candidate/image/toolchain/package identity: {case}")
    daemon, image, packages_sha = check_docker_evidence(root, profile, identity)
    result = {"profile": profile, "status": "pass", "executed": expected, "identity": identity,
              "daemon": daemon, "image": image, "build_packages_sha256": packages_sha,
              "controller": controller, "policy": policy,
              "guarantee": f"example-level {profile} public-profile matrix; fixed draft-21 QUIC v1 scenarios only"}
    if controller == "reno":
        zero = root / "negotiated-zero"
        if not (zero / "go-test.jsonl").is_file() or not (zero / "result.json").is_file():
            raise ValueError("missing negotiated-zero normative/controlled evidence")
        check_cases((zero / "go-test.jsonl").read_text().splitlines(), SMOKE_PACKAGE, ZERO_EXPECTED)
        zero_receipt = read_record(zero / "result.json", docker_receipt_schema(profile, "negotiated-zero"),
                                   f"{profile} negotiated-zero receipt")
        if zero_receipt["identity"] != identity:
            raise ValueError("negotiated-zero receipt identity does not match the matrix cases")
        result["negotiated_zero"] = {"executed": ZERO_EXPECTED, "independent_peer": False}
    return result


# The peer each native mode's receipt names: the matrix and negotiated-zero share the R17
# adapter's identity (negotiated-zero launches none), the ordinary control runs the demo.
NATIVE_PEERS = {"ordinary-control": "picoquicdemo", "matrix-discovery": None,
                "matrix": "qgf-r17-peer", "negotiated-zero": "qgf-r17-peer"}


def run_mode(args):
    """The execution mode selected by CLI flags."""
    if args.discover_matrix:
        return "matrix-discovery"
    if args.matrix:
        return "matrix"
    if args.zero_vectors:
        return "negotiated-zero"
    if args.smoke:
        return "smoke"
    return "ordinary-control"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--profile", choices=tuple(PROFILES), default="linux-docker",
                        help="explicit execution identity; linux-arm64-docker executes ordinary control and matrix discovery "
                             "in P1 (public matrix and controlled negotiated-zero pass receipts require Q2 ARM64 admission) "
                             "and refuses R14 smoke; darwin-native runs ordinary control, matrix discovery, matrix cases "
                             "and negotiated-zero evidence, never R14 smoke")
    parser.add_argument("--build-identity", type=Path, help="darwin-native build record from native_build.py")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--smoke", action="store_true", help="run R14's two-path smoke instead of the ordinary control")
    modes.add_argument("--matrix", action="store_true", help="run exactly one R17 scenario/role")
    modes.add_argument("--zero-vectors", action="store_true", help="run the separate negotiated-zero normative/controlled evidence")
    modes.add_argument("--validate-matrix", action="store_true", help="validate the retained independent case receipts")
    modes.add_argument("--discover-matrix", action="store_true", help="list the compiled matrix without executing it")
    modes.add_argument("--validate-native", action="store_true", help="validate the ordinary-control and discovery receipts")
    parser.add_argument("--policy", choices=("primary-backup", "aggregate"), default="primary-backup")
    parser.add_argument("--controller", choices=("reno", "bbrv3"), default="reno")
    parser.add_argument("--scenario", choices=MATRIX_SCENARIOS)
    parser.add_argument("--role", choices=("client", "server"))
    parser.add_argument("--test-binary", type=Path)
    parser.add_argument("--source", type=Path,
                        help="darwin-native only: the clean candidate checkout the test binary must rebuild from byte for byte; "
                             "default: the checkout holding this runner")
    args = parser.parse_args()
    native = args.profile == NATIVE_PROFILE
    arm64_docker = args.profile == "linux-arm64-docker"
    if args.source is not None and not native:
        parser.error("--source belongs to the darwin-native profile")
    if args.build_identity is not None and not native:
        parser.error("--build-identity requires --profile darwin-native")
    if (native or arm64_docker) and args.smoke:
        parser.error(f"{args.profile} runs no R14 smoke; the matrix cases are its multipath evidence")
    if args.policy == "aggregate" and (args.controller != "bbrv3" or not (args.matrix or args.validate_matrix)):
        parser.error("aggregate requires the fixed BBR matrix")
    if args.validate_matrix or args.validate_native:
        if args.validate_native:
            result = check_native(args.output) if native else check_docker_control(args.output, args.profile)
        elif native:
            result = check_native_matrix(args.output, args.controller, args.policy)
        elif arm64_docker:
            result = check_docker_matrix(args.output, args.profile, args.controller, args.policy)
        else:
            result = check_matrix(args.output, args.controller, args.policy)
        with (args.output / ("native-result.json" if args.validate_native else "matrix-result.json")).open("x") as output:
            json.dump(result, output, indent=2)
            output.write("\n")
        print(json.dumps(result))
        return
    if args.controller != "reno" and not args.matrix:
        parser.error("BBR is supported only for the fixed matrix")
    if not args.binary and not args.discover_matrix:
        parser.error("--binary is required for execution")
    if args.discover_matrix and args.binary:
        parser.error("matrix discovery launches no peer")
    if not args.matrix and (args.scenario or args.role):
        parser.error("case selection requires --matrix")
    if args.test_binary and args.smoke:
        parser.error("--test-binary is not supported with --smoke")
    if args.discover_matrix and not args.test_binary:
        parser.error("--discover-matrix requires --test-binary")
    if args.matrix and (not args.scenario or not args.role):
        parser.error("--matrix requires --scenario and --role")
    if native and (not args.test_binary or not args.build_identity):
        parser.error("darwin-native requires --test-binary and --build-identity")
    if arm64_docker and not args.test_binary:
        parser.error("linux-arm64-docker requires --test-binary")
    # Resolve once, so the inspected, hashed, recorded and launched files are the same.
    args.test_binary = args.test_binary.resolve() if args.test_binary else None
    args.build_identity = args.build_identity.resolve() if args.build_identity else None
    args.binary = str(Path(args.binary).resolve()) if args.binary else None
    check_prerequisites(args.binary, platform.system(), platform.machine(), args.profile)
    for executable in required_executables(args.profile):
        if shutil.which(executable) is None:
            raise ValueError(f"missing prerequisite: {executable}")
    if args.test_binary and (not args.test_binary.is_file() or not os.access(args.test_binary, os.X_OK)):
        raise ValueError(f"missing executable test binary: {args.test_binary}")
    if native:
        identity = native_identity(args.build_identity, args.binary, args.test_binary, args.source or SOURCE,
                                   peer=NATIVE_PEERS[run_mode(args)])
    elif args.smoke:
        identity = None
    else:
        identity = execution_identity(args.binary, args.test_binary, profile=args.profile, mode=run_mode(args))
    args.output.mkdir(parents=True, exist_ok=False)
    started = datetime.now(timezone.utc).isoformat()
    before = time.monotonic()
    if args.discover_matrix:
        command = discovery_command(args.test_binary)
        attempt = {"profile": args.profile, "mode": "matrix-discovery", "expected": DISCOVERY_EXPECTED,
                   "identity": identity, "command": command, "started": started}
        (args.output / "attempt.json").write_text(json.dumps(attempt, indent=2) + "\n")
        status = run_bounded(command, os.environ, args.output / "list.txt", 30)
        if status != 0:
            raise ValueError(f"matrix discovery exited {status}; see {args.output / 'list.txt'}")
        listed = check_listing((args.output / "list.txt").read_text().splitlines(), args.profile)
        result = {"profile": args.profile, "mode": "matrix-discovery", "status": "pass", "listed": listed, "executed": [],
                  "identity": identity, "command": command, "started": started, "duration_seconds": time.monotonic() - before}
        (args.output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result))
        return
    env = os.environ | {"PICOQUIC_BINARY": str(Path(args.binary).resolve()), "PICOQUIC_LOG_DIR": str(args.output.resolve()),
                        "PICOQUIC_CONTROLLER": args.controller, "PICOQUIC_POLICY": args.policy}
    command, package, expected = ordinary_invocation(args.test_binary)
    if args.smoke:
        command = ["go", "test", "-json", "-tags=picoquic", "-run=^TestPicoquicMultipathSmoke$", "-count=1", "-timeout=90s", "."]
        package, expected = SMOKE_PACKAGE, SMOKE_EXPECTED
    if args.matrix:
        command, expected = matrix_invocation(args.scenario, args.role, args.test_binary, args.controller)
        package = SMOKE_PACKAGE
    if args.zero_vectors:
        expression = "^TestMultipathNegotiatedZero(Vectors|ControlledPeer)$"
        command = ["go", "test", "-json", "-tags=picoquic", f"-run={expression}", "-count=1", "-timeout=90s", "."]
        if args.test_binary:
            command = ["go", "tool", "test2json", "-t", "-p", SMOKE_PACKAGE, str(args.test_binary),
                       "-test.v=test2json", f"-test.run={expression}", "-test.count=1", "-test.timeout=90s"]
        package, expected = SMOKE_PACKAGE, ZERO_EXPECTED
    mode = run_mode(args)
    tagged_receipt = native or arm64_docker or mode == "ordinary-control"
    attempt = {"policy": args.policy, "controller": args.controller, "expected": expected, "identity": identity, "command": command, "started": started}
    if tagged_receipt:
        attempt = {"profile": args.profile, "mode": mode} | attempt
    (args.output / "attempt.json").write_text(json.dumps(attempt, indent=2) + "\n")
    status = run_bounded(command, env, args.output / "go-test.jsonl", 120)
    if status != 0:
        raise ValueError(f"peer control exited {status}; see {args.output / 'go-test.jsonl'}")
    check_cases((args.output / "go-test.jsonl").read_text().splitlines(), package, expected)
    result = {"policy": args.policy, "controller": args.controller, "executed": expected, "status": "pass", "identity": identity,
              "command": command, "started": started, "duration_seconds": time.monotonic() - before}
    if tagged_receipt:
        result = {"profile": args.profile, "mode": mode} | result
    (args.output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
