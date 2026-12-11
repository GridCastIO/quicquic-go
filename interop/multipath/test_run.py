import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("peer_run", Path(__file__).with_name("run.py"))
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)
import test_candidate_binding as binding_fixture


class AccountingTests(unittest.TestCase):
    def events(self, cases, action="pass"):
        return [json.dumps({"Action": action, "Package": runner.PACKAGE, "Test": case}) for case in cases]

    def test_both_roles_are_required(self):
        runner.check_cases(self.events(runner.EXPECTED))
        with self.assertRaisesRegex(ValueError, "missing"):
            runner.check_cases(self.events(runner.EXPECTED[:1]))

    def test_skipped_expected_case_fails(self):
        with self.assertRaisesRegex(ValueError, "skip"):
            runner.check_cases(self.events(runner.EXPECTED, "skip"))

    def test_no_tests_and_duplicate_passes_fail(self):
        for events in ([], self.events(runner.EXPECTED + runner.EXPECTED)):
            with self.subTest(events=events), self.assertRaises(ValueError):
                runner.check_cases(events)

    def test_numbered_repeat_of_a_role_is_a_duplicate(self):
        # Go renames a second "client" subtest "client#01"; parent and package events stay ordinary.
        normal = self.events(runner.EXPECTED + ["TestPicoquicOrdinaryControl"]) + [json.dumps({"Action": "pass", "Package": runner.PACKAGE})]
        runner.check_cases(normal)
        with self.assertRaisesRegex(ValueError, "duplicate expected case"):
            runner.check_cases(normal + self.events([runner.EXPECTED[0] + "#01"]))

    def test_unrelated_package_cannot_supply_evidence(self):
        events = [json.dumps({"Action": "pass", "Package": "other", "Test": case}) for case in runner.EXPECTED]
        with self.assertRaisesRegex(ValueError, "missing"):
            runner.check_cases(events)

    def test_missing_prerequisite_fails_before_execution(self):
        with self.assertRaisesRegex(ValueError, "binary"):
            runner.check_prerequisites("/nonexistent/r1-peer", "linux", "x86_64")
        with self.assertRaisesRegex(ValueError, "Linux amd64"):
            runner.check_prerequisites(__file__, "darwin", "arm64")

    def test_matrix_requires_all_eight_scenarios_in_both_roles(self):
        scenarios = (
            "useful-transfer", "absent-negotiation", "path-zero-ack",
            "key-update-silent-path", "status-backup-failover",
            "abandon-reopen-late-feedback", "same-id-migration-rebinding",
            "unequal-mtu-invalid-frame",
        )
        required = [f"TestPicoquicMultipathMatrix/{scenario}/{role}"
                    for scenario in scenarios for role in ("client", "server")]
        self.assertEqual(runner.MATRIX_EXPECTED, required)
        events = [json.dumps({"Action": "pass", "Package": runner.SMOKE_PACKAGE, "Test": case})
                  for case in required]
        runner.check_cases(events, runner.SMOKE_PACKAGE, runner.MATRIX_EXPECTED)
        for missing in (events[:1], events[:-1], events + events[:1]):
            with self.subTest(events=missing), self.assertRaisesRegex(ValueError, "missing or duplicate"):
                runner.check_cases(missing, runner.SMOKE_PACKAGE, runner.MATRIX_EXPECTED)
        with self.assertRaisesRegex(ValueError, "skip"):
            runner.check_cases(events + [json.dumps({"Action": "skip", "Package": runner.SMOKE_PACKAGE,
                                                  "Test": required[0]})],
                               runner.SMOKE_PACKAGE, runner.MATRIX_EXPECTED)

    def test_matrix_invocation_runs_one_exact_role_with_the_existing_timeout(self):
        command, expected = runner.matrix_invocation("path-zero-ack", "server")
        self.assertEqual(expected, ["TestPicoquicMultipathMatrix/path-zero-ack/server"])
        self.assertIn("-run=^TestPicoquicMultipathMatrix$/^path-zero-ack$/^server$", command)
        self.assertIn("-timeout=90s", command)
        for scenario, role in (("unknown", "server"), ("path-zero-ack", "other")):
            with self.subTest(scenario=scenario, role=role), self.assertRaises(ValueError):
                runner.matrix_invocation(scenario, role)

    def test_bbr_fixed_inventory_and_controller_identity(self):
        scenarios = ("useful-transfer", "abandon-reopen-late-feedback", "same-id-migration-rebinding")
        expected = [f"TestPicoquicMultipathMatrix/{scenario}/{role}"
                    for scenario in scenarios for role in ("client", "server")]
        self.assertEqual(runner.matrix_expected("bbrv3"), expected)
        self.assertEqual(runner.matrix_expected("reno"), runner.MATRIX_EXPECTED)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for case in expected:
                _, scenario, role = case.split("/")
                directory = root / scenario / role
                directory.mkdir(parents=True)
                (directory / "go-test.jsonl").write_text(json.dumps({"Action": "pass", "Package": runner.SMOKE_PACKAGE, "Test": case}) + "\n")
                (directory / "result.json").write_text(json.dumps({"status": "pass", "executed": [case], "controller": "bbrv3", "identity": {"candidate": "a" * 40}}))
            self.assertEqual(runner.check_matrix(root, "bbrv3")["executed"], expected)
            receipt = root / scenarios[0] / "client" / "result.json"
            data = json.loads(receipt.read_text())
            data["controller"] = "reno"
            receipt.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "controller"):
                runner.check_matrix(root, "bbrv3")
        with self.assertRaises(ValueError):
            runner.matrix_invocation("path-zero-ack", "client", controller="bbrv3")

    def test_aggregate_policy_requires_matching_case_receipts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for case in runner.matrix_expected("bbrv3"):
                _, scenario, role = case.split("/")
                directory = root / scenario / role
                directory.mkdir(parents=True)
                (directory / "go-test.jsonl").write_text(json.dumps({"Action": "pass", "Package": runner.SMOKE_PACKAGE, "Test": case}) + "\n")
                (directory / "result.json").write_text(json.dumps({"status": "pass", "executed": [case], "controller": "bbrv3", "policy": "aggregate", "identity": {"candidate": "a" * 40}}))
            self.assertEqual(runner.check_matrix(root, "bbrv3", "aggregate")["policy"], "aggregate")
            with self.assertRaisesRegex(ValueError, "policy"):
                runner.check_matrix(root, "bbrv3", "primary-backup")

    def test_aggregate_requires_case_logs_and_one_candidate_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for case in runner.MATRIX_EXPECTED:
                _, scenario, role = case.split("/")
                directory = root / scenario / role
                directory.mkdir(parents=True)
                (directory / "go-test.jsonl").write_text(json.dumps({"Action": "pass", "Package": runner.SMOKE_PACKAGE, "Test": case}) + "\n")
                (directory / "result.json").write_text(json.dumps({"status": "pass", "executed": [case], "identity": {"candidate": "a" * 40}}))
            with self.assertRaisesRegex(ValueError, "zero"):
                runner.check_matrix(root)
            zero = root / "negotiated-zero"
            zero.mkdir()
            (zero / "go-test.jsonl").write_text("\n".join(json.dumps({"Action": "pass", "Package": runner.SMOKE_PACKAGE, "Test": case}) for case in runner.ZERO_EXPECTED))
            (zero / "result.json").write_text(json.dumps({"status": "pass", "executed": runner.ZERO_EXPECTED, "identity": {"candidate": "a" * 40}}))
            self.assertEqual(runner.check_matrix(root)["executed"], runner.MATRIX_EXPECTED)
            case = root / "path-zero-ack" / "server"
            (case / "result.json").write_text(json.dumps({"status": "pass", "executed": ["TestPicoquicMultipathMatrix/path-zero-ack/server"], "identity": {"candidate": "b" * 40}}))
            with self.assertRaisesRegex(ValueError, "identity"):
                runner.check_matrix(root)
            (case / "go-test.jsonl").unlink()
            with self.assertRaisesRegex(ValueError, "missing"):
                runner.check_matrix(root)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_elf(path, machine):
    path.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + machine.to_bytes(2, "little"))
    path.chmod(0o755)
    return path


def go_build_info(goarch, goos="linux", toolchain="go1.27.5", tags="picoquic"):
    return f"peer.test: {toolchain}\n\tpath\tgithub.com/GridCastIO/quicquic-go.test\n\tbuild\t-tags={tags}\n\tbuild\tGOARCH={goarch}\n\tbuild\tGOOS={goos}\n"


def docker_check_output(version_text, build_info):
    def _call(command, *args, **kwargs):
        if command == ["go", "version"]:
            return version_text
        if command[:3] == ["go", "version", "-m"]:
            return build_info
        raise AssertionError(f"unexpected command: {command}")
    return _call


GO_BUILD_INFO = """peer-matrix.test: go1.27.5
\tpath\tgithub.com/GridCastIO/quicquic-go.test
\tbuild\t-tags=picoquic
\tbuild\tGOARCH=arm64
\tbuild\tGOOS=darwin
"""


class NativeProfileTests(unittest.TestCase):
    """The darwin-native profile is an explicit execution identity, not a Linux fallback."""

    def build_identity(self, directory, peer):
        record = {
            "version": 1, "profile": "darwin-native",
            "platform": {"system": "Darwin", "machine": "arm64", "release": "27.2.0", "macos": "27.2.1"},
            "picoquic": runner.PICOQUIC_PIN, "picotls": runner.PICOTLS_PIN,
            "toolchain": {"cc": "Apple clang version 21.0.0", "sdk_version": "27.2", "sdk_path": "/sdk",
                          "cmake": "cmake version 3.31.12", "cmake_sha256": "c" * 64,
                          "pkg_config": "3.0.11", "pkg_config_sha256": "a" * 64,
                          "openssl": "OpenSSL 3.5.9", "openssl_root": "/openssl",
                          "openssl_static_sha256": {"libcrypto.a": "d" * 64, "libssl.a": "e" * 64}},
            "peer_driver_sha256": sha256(Path(runner.__file__).with_name("peer.c")),
            "binaries": {"picoquicdemo": {"sha256": sha256(peer)}, "qgf-r17-peer": {"sha256": "f" * 64}},
            "self_test": "pass",
        }
        path = Path(directory) / "build-identity.json"
        path.write_text(json.dumps(record))
        return path, record

    def test_identity_dispatch_selects_exactly_one_profile(self):
        self.assertEqual(runner.execution_profile("Linux", "x86_64"), "linux-docker")
        self.assertEqual(runner.execution_profile("Linux", "aarch64"), "linux-arm64-docker")
        self.assertEqual(runner.execution_profile("Linux", "arm64"), "linux-arm64-docker")
        self.assertEqual(runner.execution_profile("Darwin", "arm64"), "darwin-native")
        for system, machine in (("Darwin", "x86_64"), ("Linux", "armv7l"), ("Linux", "ppc64le"), ("Windows", "AMD64")):
            with self.subTest(system=system, machine=machine), self.assertRaisesRegex(ValueError, "no peer execution profile"):
                runner.execution_profile(system, machine)

    def test_requested_profile_must_match_the_host(self):
        runner.check_prerequisites(sys.executable, "darwin", "arm64", "darwin-native")
        runner.check_prerequisites(sys.executable, "linux", "aarch64", "linux-arm64-docker")
        runner.check_prerequisites(sys.executable, "linux", "arm64", "linux-arm64-docker")
        with self.assertRaisesRegex(ValueError, "Darwin arm64"):
            runner.check_prerequisites(__file__, "linux", "x86_64", "darwin-native")
        with self.assertRaisesRegex(ValueError, "Linux amd64"):
            runner.check_prerequisites(__file__, "darwin", "arm64", "linux-docker")
        with self.assertRaisesRegex(ValueError, "Linux amd64"):
            runner.check_prerequisites(__file__, "linux", "aarch64", "linux-docker")
        with self.assertRaisesRegex(ValueError, "Linux arm64"):
            runner.check_prerequisites(__file__, "linux", "x86_64", "linux-arm64-docker")
        with self.assertRaisesRegex(ValueError, "Linux arm64"):
            runner.check_prerequisites(__file__, "darwin", "arm64", "linux-arm64-docker")
        with self.assertRaisesRegex(ValueError, "binary"):
            runner.check_prerequisites("/nonexistent/peer", "darwin", "arm64", "darwin-native")
        with self.assertRaisesRegex(ValueError, "binary"):
            runner.check_prerequisites("/nonexistent/peer", "linux", "aarch64", "linux-arm64-docker")

    def test_native_profile_launches_without_stdbuf(self):
        self.assertEqual(runner.required_executables("linux-docker"), ("go", "stdbuf"))
        self.assertEqual(runner.required_executables("linux-arm64-docker"), ("go", "stdbuf"))
        self.assertEqual(runner.required_executables("darwin-native"), ("go",))

    def test_build_identity_must_match_pins_platform_driver_and_binary(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, record = self.build_identity(temporary, __file__)
            self.assertEqual(runner.load_build_identity(path, "Darwin", "arm64", __file__), record)
            with self.assertRaisesRegex(ValueError, "platform"):
                runner.load_build_identity(path, "Darwin", "x86_64", __file__)
            with self.assertRaisesRegex(ValueError, "peer binary"):
                runner.load_build_identity(path, "Darwin", "arm64", Path(runner.__file__).with_name("peer.c"))
            for field, value in (("picoquic", "0" * 40), ("version", 2), ("peer_driver_sha256", "0" * 64),
                                 ("self_test", "skip"), ("unexpected", 1)):
                with self.subTest(field=field):
                    path.write_text(json.dumps(record | {field: value}))
                    with self.assertRaises(ValueError):
                        runner.load_build_identity(path, "Darwin", "arm64", __file__)
            for platform_record in ({"system": "Darwin", "machine": "arm64"},
                                    record["platform"] | {"unexpected": "x"}, record["platform"] | {"macos": ""}):
                with self.subTest(platform=platform_record):
                    path.write_text(json.dumps(record | {"platform": platform_record}))
                    with self.assertRaisesRegex(ValueError, "malformed"):
                        runner.load_build_identity(path, "Darwin", "arm64", __file__)
            missing = dict(record)
            del missing["toolchain"]
            path.write_text(json.dumps(missing))
            with self.assertRaisesRegex(ValueError, "build identity"):
                runner.load_build_identity(path, "Darwin", "arm64", __file__)
            path.write_text("{not json")
            with self.assertRaises(ValueError):
                runner.load_build_identity(path, "Darwin", "arm64", __file__)
            with self.assertRaisesRegex(ValueError, "build identity"):
                runner.load_build_identity(Path(temporary) / "absent.json", "Darwin", "arm64", __file__)

    def test_test_binary_must_be_a_tagged_native_build(self):
        settings = runner.check_test_binary_settings(GO_BUILD_INFO, "darwin", "arm64", "go1.27.5")
        self.assertEqual(settings["GOOS"], "darwin")
        with self.assertRaisesRegex(ValueError, "built by go1.27.5, not go1.26.12"):
            runner.check_test_binary_settings(GO_BUILD_INFO, "darwin", "arm64", "go1.26.12")
        for wrong in (GO_BUILD_INFO.replace("-tags=picoquic", "-tags=other"),
                      GO_BUILD_INFO.replace("GOOS=darwin", "GOOS=linux"),
                      GO_BUILD_INFO.replace("\tbuild\tGOARCH=arm64\n", "")):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                runner.check_test_binary_settings(wrong, "darwin", "arm64")

    def test_matrix_discovery_lists_exactly_the_matrix(self):
        runner.check_listing(["TestPicoquicMultipathMatrix", ""])
        for lines in ([], ["TestPicoquicMultipathMatrix"] * 2, ["TestPicoquicMultipathMatrix", "TestOther"],
                      ["TestPicoquicMultipathSmoke"]):
            with self.subTest(lines=lines), self.assertRaisesRegex(ValueError, "discovery"):
                runner.check_listing(lines)
        command = runner.discovery_command(Path("/bin/peer-matrix.test"))
        self.assertEqual(command, [str(Path("/bin/peer-matrix.test").resolve()), "-test.list", "^TestPicoquicMultipathMatrix$"])
        # A caller-relative binary launches the hashed file, never a PATH lookup.
        relative = runner.discovery_command(Path("./peer-matrix.test"))[0]
        self.assertEqual(relative, str((Path.cwd() / "peer-matrix.test").resolve()))

    def test_native_ordinary_control_runs_the_compiled_self_binary(self):
        command, package, expected = runner.ordinary_invocation(Path("/bin/peer-control.test"))
        self.assertEqual((package, expected), (runner.PACKAGE, runner.EXPECTED))
        self.assertEqual(command[:7], ["go", "tool", "test2json", "-t", "-p", runner.PACKAGE, str(Path("/bin/peer-control.test").resolve())])
        self.assertIn("-test.run=^TestPicoquicOrdinaryControl$", command)
        self.assertEqual(command[-1], "-version=1")
        relative, _, _ = runner.ordinary_invocation(Path("./peer-control.test"))
        self.assertEqual(relative[6], str((Path.cwd() / "peer-control.test").resolve()))
        linux, _, _ = runner.ordinary_invocation(None)
        self.assertEqual(linux, ["go", "test", "-json", "-tags=picoquic", "-run=^TestPicoquicOrdinaryControl$",
                                 "-count=1", "-timeout=90s", "./integrationtests/self", "-version=1"])

    def test_launch_failure_and_timeout_kill_and_join_the_process_group(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            log = directory / "log"
            with self.assertRaises(OSError):
                runner.run_bounded(["/nonexistent/peer"], os.environ, log, 5)
            # The grandchild alone holds an exclusive lock; the kernel releases it when that
            # process exits, so acquiring it observes descendant termination without a PID race.
            lock, ready, child_pid = directory / "lock", directory / "ready", directory / "child-pid"
            grandchild = ("import fcntl, time; f = open(%r, 'w'); fcntl.flock(f, fcntl.LOCK_EX); "
                          "open(%r, 'w').close(); time.sleep(60)") % (str(lock), str(ready))
            child = ("import os, pathlib, subprocess, sys, time; pathlib.Path(%r).write_text(str(os.getpid())); "
                     "subprocess.Popen([sys.executable, '-c', %r]); "
                     "[time.sleep(0.05) for _ in iter(lambda: not pathlib.Path(%r).exists(), False)]; time.sleep(60)"
                     ) % (str(child_pid), grandchild, str(ready))
            with self.assertRaises(subprocess.TimeoutExpired):
                runner.run_bounded([sys.executable, "-c", child], os.environ, log, 10)
            self.assertTrue(ready.exists(), "the grandchild was running before the timeout")
            # The direct child was joined by run_bounded, so its PID no longer exists.
            with self.assertRaises(ProcessLookupError):
                os.kill(int(child_pid.read_text()), 0)
            import fcntl
            deadline = time.monotonic() + 10
            with lock.open("w") as handle:
                while True:
                    try:
                        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        self.assertLess(time.monotonic(), deadline, "the killed grandchild still holds its lock")
                        time.sleep(0.05)
            # A child that exits nonzero while a descendant survives keeps its status and still loses the descendant.
            ready.unlink()
            crashing = ("import pathlib, subprocess, sys, time; subprocess.Popen([sys.executable, '-c', %r]); "
                        "[time.sleep(0.05) for _ in iter(lambda: not pathlib.Path(%r).exists(), False)]; sys.exit(2)"
                        ) % (grandchild, str(ready))
            self.assertEqual(runner.run_bounded([sys.executable, "-c", crashing], os.environ, log, 10), 2)
            self.assertTrue(ready.exists(), "the grandchild was running when its parent exited")
            deadline = time.monotonic() + 10
            with lock.open("w") as handle:
                while True:
                    try:
                        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        self.assertLess(time.monotonic(), deadline, "the orphaned grandchild still holds its lock")
                        time.sleep(0.05)
            self.assertEqual(runner.run_bounded([sys.executable, "-c", "print('ok')"], os.environ, log, 5), 0)
            self.assertEqual(log.read_text().strip(), "ok")

    def test_sigterm_kills_and_joins_the_process_group(self):
        import fcntl
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            lock, ready, child_pid = directory / "lock", directory / "ready", directory / "child-pid"
            grandchild = ("import fcntl, time; f = open(%r, 'w'); fcntl.flock(f, fcntl.LOCK_EX); "
                          "open(%r, 'w').close(); time.sleep(60)") % (str(lock), str(ready))
            child = ("import os, pathlib, subprocess, sys, time; pathlib.Path(%r).write_text(str(os.getpid())); "
                     "subprocess.Popen([sys.executable, '-c', %r]); "
                     "[time.sleep(0.05) for _ in iter(lambda: not pathlib.Path(%r).exists(), False)]; time.sleep(60)"
                     ) % (str(child_pid), grandchild, str(ready))
            # A separate supervising process, so the test can deliver SIGTERM to the runner alone. It starts
            # from the default disposition: the runner deliberately keeps an inherited ignore. Like a script
            # run, it puts the runner's directory first on sys.path for the runner's sibling imports.
            supervisor = ("import importlib.util, os, signal, sys; sys.dont_write_bytecode = True; "
                          "sys.path.insert(0, %r); signal.signal(signal.SIGTERM, signal.SIG_DFL); "
                          "spec = importlib.util.spec_from_file_location('peer_run', %r); "
                          "runner = importlib.util.module_from_spec(spec); spec.loader.exec_module(runner); "
                          "print('returned', runner.run_bounded([sys.executable, '-c', %r], os.environ, %r, 30))"
                          ) % (str(Path(runner.__file__).resolve().parent), str(Path(runner.__file__).resolve()), child,
                               str(directory / "log"))
            process = subprocess.Popen([sys.executable, "-B", "-c", supervisor],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                deadline = time.monotonic() + 10
                while not ready.exists():
                    self.assertIsNone(process.poll(), "the supervisor exited before SIGTERM")
                    self.assertLess(time.monotonic(), deadline, "the grandchild never took its lock")
                    time.sleep(0.05)
                process.send_signal(signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=10)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()
            # The runner fails through the interrupt path rather than returning a status.
            self.assertNotEqual(process.returncode, 0)
            self.assertIn("KeyboardInterrupt: SIGTERM", stderr)
            self.assertNotIn("returned", stdout)
            with self.assertRaises(ProcessLookupError):
                os.kill(int(child_pid.read_text()), 0)
            deadline = time.monotonic() + 10
            with lock.open("w") as handle:
                while True:
                    try:
                        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        self.assertLess(time.monotonic(), deadline, "the grandchild outlived its terminated runner")
                        time.sleep(0.05)

    def test_sigterm_conversion_restores_the_caller_disposition(self):
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / "log"
            show = [sys.executable, "-c", "import signal; print(signal.getsignal(signal.SIGTERM).name)"]
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            self.assertEqual(runner.run_bounded(show, os.environ, log, 5), 0)
            self.assertEqual(log.read_text().strip(), "SIG_DFL")
            self.assertIs(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)
            with self.assertRaises(subprocess.TimeoutExpired):
                runner.run_bounded([sys.executable, "-c", "import time; time.sleep(60)"], os.environ, log, 0.5)
            self.assertIs(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)
            # An inherited ignore stays installed for the runner and its children.
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            self.assertEqual(runner.run_bounded(show, os.environ, log, 5), 0)
            self.assertEqual(log.read_text().strip(), "SIG_IGN")
            self.assertIs(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)

    @staticmethod
    def binding(digest, package):
        return {"method": "rebuild-from-candidate/v1", "package": package, "form": "test", "toolchain": "go1.27.5",
                "settings": {"-tags": "picoquic", "GOOS": "darwin", "GOARCH": "arm64"}, "sha256": digest,
                "rebuild": "byte-identical"}

    def test_native_receipts_read_the_binding_through_its_owner(self):
        # #1576: one binding schema, candidate_binding's, for this runner and the verdicts.
        owner = binding_fixture.binding
        self.assertIs(runner.BINDING_SCHEMA["source"], owner.SOURCE_SCHEMA)
        self.assertIs(runner.BINDING_SCHEMA["test_binary_binding"], owner.BINDING_SCHEMA)
        self.assertIs(runner.NATIVE_IDENTITY_SCHEMA["test_binary_binding"], owner.BINDING_SCHEMA)

    def test_native_receipts_require_their_candidate_binding(self):
        for receipt in ("ordinary-control", "matrix-discovery"):
            for change, message in (
                    (lambda identity: identity.pop("test_binary_binding"), "lacks the #1528 candidate binding"),
                    (lambda identity: identity.pop("source"), "lacks the #1528 candidate binding"),
                    (lambda identity: identity["source"].update(commit="e" * 40), "source commit"),
                    (lambda identity: identity["source"].update(tree="e" * 40), "source tree"),
                    (lambda identity: identity["test_binary_binding"].update(sha256="e" * 64), "binding names"),
                    (lambda identity: identity["source"].update(clean=False), "malformed")):
                with self.subTest(receipt=receipt, message=message), tempfile.TemporaryDirectory() as temporary:
                    root = self.native_root(temporary)
                    path = root / receipt / "result.json"
                    data = json.loads(path.read_text())
                    change(data["identity"])
                    path.write_text(json.dumps(data))
                    with self.assertRaisesRegex(ValueError, message):
                        runner.check_native(root)

    def native_root(self, temporary):
        root = Path(temporary)
        core = {"candidate": "a" * 40, "tree": "b" * 40, "go": "go version go1.27.5 darwin/arm64",
                "build_identity_sha256": "c" * 64,
                "kernel": {"system": "Darwin", "release": "27.2.0", "version": "Darwin Kernel Version 27.2.0", "machine": "arm64"},
                "runner_sha256": "1" * 64, "peer_driver_sha256": "2" * 64, "test_binary_sha256": "3" * 64,
                "source": {"commit": "a" * 40, "tree": "b" * 40, "head_tree": "b" * 40, "clean": True},
                "test_binary_binding": self.binding("3" * 64, "github.com/GridCastIO/quicquic-go/integrationtests/self")}
        run = {"command": ["go"], "started": "2026-11-19T00:00:00+00:00", "duration_seconds": 1.0}
        control = root / "ordinary-control"
        control.mkdir()
        (control / "go-test.jsonl").write_text("\n".join(
            json.dumps({"Action": "pass", "Package": runner.PACKAGE, "Test": case}) for case in runner.EXPECTED))
        (control / "result.json").write_text(json.dumps(run | {
            "profile": "darwin-native", "mode": "ordinary-control", "policy": "primary-backup", "controller": "reno",
            "status": "pass", "executed": runner.EXPECTED, "identity": core | {"peer_binary_sha256": "d" * 64}}))
        discovery = root / "matrix-discovery"
        discovery.mkdir()
        (discovery / "list.txt").write_text("TestPicoquicMultipathMatrix\n")
        (discovery / "result.json").write_text(json.dumps(run | {
            "profile": "darwin-native", "mode": "matrix-discovery", "status": "pass",
            "listed": runner.DISCOVERY_EXPECTED, "executed": [],
            "identity": core | {"test_binary_sha256": "4" * 64,
                                "test_binary_binding": self.binding("4" * 64, "github.com/GridCastIO/quicquic-go")}}))
        return root

    def test_native_receipts_require_both_roles_and_discovery_separately(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.native_root(temporary)
            result = runner.check_native(root)
            self.assertEqual(result["ordinary_control"]["executed"], runner.EXPECTED)
            self.assertEqual(result["matrix_discovery"]["listed"], runner.DISCOVERY_EXPECTED)
            self.assertEqual(result["matrix_discovery"]["executed"], [])
            discovery = json.loads((root / "matrix-discovery" / "result.json").read_text())
            (root / "matrix-discovery" / "result.json").write_text(json.dumps(discovery | {"identity": discovery["identity"] | {"candidate": "e" * 40}}))
            with self.assertRaisesRegex(ValueError, "identity"):
                runner.check_native(root)
            (root / "matrix-discovery" / "result.json").write_text(json.dumps(discovery | {"executed": runner.MATRIX_EXPECTED}))
            with self.assertRaisesRegex(ValueError, "discovery"):
                runner.check_native(root)
            identity = discovery["identity"]
            linux_kernel = identity["kernel"] | {"system": "Linux", "machine": "x86_64"}
            for malformed in (discovery | {"unexpected": 1}, discovery | {"identity": identity | {"unexpected": 1}}, ["list"],
                              discovery | {"identity": identity | {"kernel": linux_kernel}},
                              discovery | {"identity": identity | {"test_binary_sha256": None}},
                              discovery | {"identity": identity | {"go": "go version go1.27.5 linux/amd64"}},
                              discovery | {"duration_seconds": True}, discovery | {"status": "skip"}):
                with self.subTest(malformed=malformed):
                    (root / "matrix-discovery" / "result.json").write_text(json.dumps(malformed))
                    with self.assertRaisesRegex(ValueError, "malformed"):
                        runner.check_native(root)
            control = json.loads((root / "ordinary-control" / "result.json").read_text())
            for receipt, data in (("ordinary-control", control), ("matrix-discovery", discovery)):
                (root / receipt / "result.json").write_text(json.dumps(data | {"identity": data["identity"] | {"candidate": "x", "tree": 1}}))
            with self.assertRaisesRegex(ValueError, "malformed"):
                runner.check_native(root)
            for receipt, data in (("ordinary-control", control), ("matrix-discovery", discovery)):
                (root / receipt / "result.json").write_text(json.dumps(data | {"identity": data["identity"] | {"go": "go version go darwin/arm64"}}))
            with self.assertRaisesRegex(ValueError, "malformed"):
                runner.check_native(root)
            # Each shared digest alone must agree; the two test binaries differ by design.
            (root / "ordinary-control" / "result.json").write_text(json.dumps(control))
            for key in ("runner_sha256", "peer_driver_sha256"):
                with self.subTest(key=key):
                    (root / "matrix-discovery" / "result.json").write_text(json.dumps(discovery | {"identity": identity | {key: "9" * 64}}))
                    with self.assertRaisesRegex(ValueError, "do not share"):
                        runner.check_native(root)
            (root / "matrix-discovery" / "result.json").write_text(json.dumps(discovery))
            runner.check_native(root)
            jsonl = root / "ordinary-control" / "go-test.jsonl"
            jsonl.write_text(jsonl.read_text() + "\n" + json.dumps({"Action": "pass", "Package": runner.PACKAGE, "Test": runner.EXPECTED[0] + "#01"}))
            with self.assertRaisesRegex(ValueError, "duplicate expected case"):
                runner.check_native(root)
            (root / "matrix-discovery" / "result.json").unlink()
            with self.assertRaisesRegex(ValueError, "missing"):
                runner.check_native(root)
        with tempfile.TemporaryDirectory() as temporary:
            root = self.native_root(temporary)
            (root / "ordinary-control" / "go-test.jsonl").write_text(json.dumps({"Action": "skip", "Package": runner.PACKAGE, "Test": runner.EXPECTED[0]}))
            with self.assertRaisesRegex(ValueError, "skip"):
                runner.check_native(root)

    def case_identity(self):
        """A darwin-native identity for the matrix test binary and the recorded peer."""
        return {"candidate": "a" * 40, "tree": "b" * 40, "go": "go version go1.27.5 darwin/arm64",
                "build_identity_sha256": "c" * 64,
                "kernel": {"system": "Darwin", "release": "27.2.0", "version": "Darwin Kernel Version 27.2.0", "machine": "arm64"},
                "runner_sha256": "1" * 64, "peer_driver_sha256": "2" * 64, "test_binary_sha256": "4" * 64,
                "source": {"commit": "a" * 40, "tree": "b" * 40, "head_tree": "b" * 40, "clean": True},
                "test_binary_binding": self.binding("4" * 64, "github.com/GridCastIO/quicquic-go"),
                "peer_binary_sha256": "d" * 64}

    def test_build_identity_names_the_peer_each_mode_launches(self):
        # The matrix and negotiated-zero receipts carry qgf-r17-peer; the ordinary control, picoquicdemo.
        with tempfile.TemporaryDirectory() as temporary:
            path, record = self.build_identity(temporary, __file__)
            self.assertEqual(runner.load_build_identity(path, "Darwin", "arm64", __file__, "picoquicdemo"), record)
            with self.assertRaisesRegex(ValueError, "not the qgf-r17-peer"):
                runner.load_build_identity(path, "Darwin", "arm64", __file__, "qgf-r17-peer")
        self.assertEqual(runner.NATIVE_PEERS, {"ordinary-control": "picoquicdemo", "matrix-discovery": None,
                                               "matrix": "qgf-r17-peer", "negotiated-zero": "qgf-r17-peer"})
        for argv, peer in ((["--matrix", "--scenario", "useful-transfer", "--role", "client"], "qgf-r17-peer"),
                           (["--zero-vectors"], "qgf-r17-peer"), ([], "picoquicdemo")):
            with self.subTest(argv=argv), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self.native_case(root, *argv, "--output", str(root / "out"))
                self.assertEqual(self.native_identity_mock.call_args.kwargs.get("peer"), peer)

    def test_default_validator_refuses_native_receipts(self):
        # Without --profile darwin-native, a native root fails before matrix-result.json exists.
        for controller, policy in (("reno", "primary-backup"), ("bbrv3", "aggregate")):
            with self.subTest(controller=controller), tempfile.TemporaryDirectory() as temporary:
                root = self.native_matrix_root(Path(temporary), controller, policy)
                for directory in [*root.glob("*/*"), root / "negotiated-zero"]:
                    receipt = directory / "result.json"
                    if receipt.is_file():
                        data = json.loads(receipt.read_text())
                        data["identity"] = {k: v for k, v in data["identity"].items() if k not in ("source", "test_binary_binding")}
                        receipt.write_text(json.dumps(data))
                argv = ["run.py", "--validate-matrix", "--controller", controller, "--policy", policy, "--output", str(root)]
                with mock.patch.object(sys, "argv", argv), self.assertRaisesRegex(ValueError, "--profile darwin-native"):
                    runner.main()
                self.assertFalse((root / "matrix-result.json").exists())

    def run_native(self, argv, identity=None, status=0):
        """main() under darwin-native with the host, toolchain and #1528 binding stubbed:
        native_identity returns identity, and each launch passes the cases its command selects."""
        launches = []

        def run_bounded(command, env, log_path, timeout):
            launches.append((command, env, timeout))
            selected = next(argument for argument in command if argument.startswith("-test.run="))
            if "TestPicoquicMultipathMatrix" in selected:
                scenario, role = re.fullmatch(r"-test\.run=\^TestPicoquicMultipathMatrix\$/\^(.+)\$/\^(.+)\$", selected).groups()
                cases, package = [f"TestPicoquicMultipathMatrix/{scenario}/{role}"], runner.SMOKE_PACKAGE
            elif "NegotiatedZero" in selected:
                cases, package = runner.ZERO_EXPECTED, runner.SMOKE_PACKAGE
            else:
                cases, package = runner.EXPECTED, runner.PACKAGE
            Path(log_path).write_text("\n".join(json.dumps({"Action": "pass", "Package": package, "Test": case}) for case in cases))
            return status

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, {"QGF_SOURCE_COMMIT": "a" * 40, "QGF_SOURCE_TREE": "b" * 40}))
            stack.enter_context(mock.patch.object(sys, "argv", ["run.py", "--profile", "darwin-native", *argv]))
            stack.enter_context(mock.patch.object(runner.platform, "system", return_value="Darwin"))
            stack.enter_context(mock.patch.object(runner.platform, "machine", return_value="arm64"))
            stack.enter_context(mock.patch.object(runner.shutil, "which", return_value="/usr/bin/stand-in"))
            self.native_identity_mock = stack.enter_context(
                mock.patch.object(runner, "native_identity", return_value=identity or self.case_identity()))
            stack.enter_context(mock.patch.object(runner, "run_bounded", side_effect=run_bounded))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            runner.main()
        return launches

    def native_case(self, root, *mode, identity=None):
        """One native execution with the protocol's binaries; mode selects the case."""
        return self.run_native([*mode, "--binary", sys.executable, "--test-binary", sys.executable,
                                "--build-identity", str(root / "build-identity.json")], identity)

    def test_native_matrix_zero_vectors_and_validation_are_admitted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for case in runner.matrix_expected("reno"):
                _, scenario, role = case.split("/")
                output = root / "reno" / scenario / role
                launches = self.native_case(root, "--matrix", "--scenario", scenario, "--role", role, "--output", str(output))
                command, env, timeout = launches[0]
                self.assertEqual(command, runner.matrix_invocation(scenario, role, Path(sys.executable).resolve())[0])
                self.assertEqual((env["PICOQUIC_CONTROLLER"], env["PICOQUIC_POLICY"], timeout), ("reno", "primary-backup", 120))
                self.assertEqual(env["PICOQUIC_BINARY"], str(Path(sys.executable).resolve()))
                for name in ("attempt.json", "result.json"):
                    receipt = json.loads((output / name).read_text())
                    self.assertEqual((receipt["profile"], receipt["mode"]), ("darwin-native", "matrix"), name)
                    self.assertEqual(receipt["identity"], self.case_identity())
                self.assertEqual(json.loads((output / "result.json").read_text())["executed"], [case])
            zero = root / "reno" / "negotiated-zero"
            command, _, _ = self.native_case(root, "--zero-vectors", "--output", str(zero))[0]
            self.assertEqual(command[:7], ["go", "tool", "test2json", "-t", "-p", runner.SMOKE_PACKAGE, str(Path(sys.executable).resolve())])
            self.assertIn("-test.run=^TestMultipathNegotiatedZero(Vectors|ControlledPeer)$", command)
            receipt = json.loads((zero / "result.json").read_text())
            self.assertEqual((receipt["mode"], receipt["executed"]), ("negotiated-zero", runner.ZERO_EXPECTED))
            self.run_native(["--validate-matrix", "--output", str(root / "reno")])
            result = json.loads((root / "reno" / "matrix-result.json").read_text())
            self.assertEqual((result["profile"], result["status"], result["controller"], result["policy"]),
                             ("darwin-native", "pass", "reno", "primary-backup"))
            self.assertEqual(result["executed"], runner.MATRIX_EXPECTED)
            self.assertEqual(result["identity"], self.case_identity())
            self.assertEqual(result["negotiated_zero"], {"executed": runner.ZERO_EXPECTED, "independent_peer": False})
            # The BBR aggregate root: six cases, no negotiated-zero receipt.
            for case in runner.matrix_expected("bbrv3"):
                _, scenario, role = case.split("/")
                self.native_case(root, "--matrix", "--scenario", scenario, "--role", role, "--controller", "bbrv3",
                                 "--policy", "aggregate", "--output", str(root / "aggregate" / scenario / role))
            self.run_native(["--validate-matrix", "--controller", "bbrv3", "--policy", "aggregate", "--output", str(root / "aggregate")])
            result = json.loads((root / "aggregate" / "matrix-result.json").read_text())
            self.assertEqual((result["profile"], result["controller"], result["policy"]), ("darwin-native", "bbrv3", "aggregate"))
            self.assertNotIn("negotiated_zero", result)
            with self.assertRaisesRegex(ValueError, "policy"):
                self.run_native(["--validate-matrix", "--controller", "bbrv3", "--output", str(root / "aggregate")])

    def test_native_modes_have_distinct_labels(self):
        self.assertEqual(set(runner.NATIVE_RECEIPT_SCHEMAS), {"ordinary-control", "matrix-discovery", "matrix", "negotiated-zero"})
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.native_case(root, "--output", str(root / "ordinary-control"),
                             identity=self.case_identity() | {"test_binary_sha256": "3" * 64,
                                                              "test_binary_binding": self.binding("3" * 64, runner.PACKAGE)})
            for name in ("attempt.json", "result.json"):
                self.assertEqual(json.loads((root / "ordinary-control" / name).read_text())["mode"], "ordinary-control")
            matrix = self.native_matrix_root(root / "matrix")
            runner.check_native_matrix(matrix)
            # A receipt read as another mode's evidence is refused by its label.
            for path, label in ((matrix / "path-zero-ack" / "server" / "result.json", "ordinary-control"),
                                (matrix / "path-zero-ack" / "server" / "result.json", "negotiated-zero"),
                                (matrix / "negotiated-zero" / "result.json", "matrix")):
                with self.subTest(path=path, label=label):
                    original = path.read_text()
                    path.write_text(json.dumps(json.loads(original) | {"mode": label}))
                    with self.assertRaisesRegex(ValueError, "malformed .*mode"):
                        runner.check_native_matrix(matrix)
                    path.write_text(original)

    def native_matrix_root(self, root, controller="reno", policy="primary-backup"):
        """Native case receipts as the darwin-native matrix writes them, plus negotiated-zero for Reno."""
        run = {"profile": "darwin-native", "status": "pass", "command": ["go"], "started": "2026-11-19T00:00:00+00:00",
               "duration_seconds": 1.0, "identity": self.case_identity()}
        for case in runner.matrix_expected(controller):
            _, scenario, role = case.split("/")
            directory = root / scenario / role
            directory.mkdir(parents=True)
            (directory / "go-test.jsonl").write_text(json.dumps({"Action": "pass", "Package": runner.SMOKE_PACKAGE, "Test": case}) + "\n")
            (directory / "result.json").write_text(json.dumps(run | {"mode": "matrix", "policy": policy, "controller": controller,
                                                                     "executed": [case]}))
        if controller == "reno":
            zero = root / "negotiated-zero"
            zero.mkdir()
            (zero / "go-test.jsonl").write_text("\n".join(
                json.dumps({"Action": "pass", "Package": runner.SMOKE_PACKAGE, "Test": case}) for case in runner.ZERO_EXPECTED))
            (zero / "result.json").write_text(json.dumps(run | {"mode": "negotiated-zero", "policy": "primary-backup",
                                                                "controller": "reno", "executed": runner.ZERO_EXPECTED}))
        return root

    def test_native_matrix_readback_refuses_foreign_or_unbound_receipts(self):
        case = Path("same-id-migration-rebinding") / "client"
        for path, change, message in (
                (case, lambda identity: identity.update(runner_sha256="9" * 64), "do not share one candidate/toolchain/build identity"),
                (case, lambda identity: identity["kernel"].update(release="27.3.0"), "do not share"),
                (case, lambda identity: identity.update(peer_binary_sha256="9" * 64), "do not share"),
                (case, lambda identity: identity.pop("test_binary_binding"), "lacks the #1528 candidate binding"),
                (case, lambda identity: identity.pop("source"), "lacks the #1528 candidate binding"),
                (case, lambda identity: identity["test_binary_binding"].update(sha256="e" * 64), "binding names"),
                (case, lambda identity: identity["source"].update(commit="e" * 40), "source commit"),
                (case, lambda identity: identity.pop("peer_binary_sha256"), "malformed"),
                (Path("negotiated-zero"), lambda identity: identity.update(test_binary_sha256="9" * 64,
                                                                          test_binary_binding=self.binding("9" * 64, runner.SMOKE_PACKAGE)),
                 "negotiated-zero receipt identity"),
                (Path("negotiated-zero"), lambda identity: identity.pop("test_binary_binding"), "lacks the #1528 candidate binding")):
            with self.subTest(path=str(path), message=message), tempfile.TemporaryDirectory() as temporary:
                root = self.native_matrix_root(Path(temporary))
                receipt = root / path / "result.json"
                data = json.loads(receipt.read_text())
                change(data["identity"])
                receipt.write_text(json.dumps(data))
                with self.assertRaisesRegex(ValueError, message):
                    runner.check_native_matrix(root)
        with tempfile.TemporaryDirectory() as temporary:
            root = self.native_matrix_root(Path(temporary))
            # A Linux-shaped receipt carries no native profile or mode.
            receipt = root / case / "result.json"
            data = json.loads(receipt.read_text())
            receipt.write_text(json.dumps({key: value for key, value in data.items() if key not in ("profile", "mode")}))
            with self.assertRaisesRegex(ValueError, "malformed"):
                runner.check_native_matrix(root)
            receipt.write_text(json.dumps(data | {"executed": ["TestPicoquicMultipathMatrix/path-zero-ack/client"]}))
            with self.assertRaisesRegex(ValueError, "invalid case receipt"):
                runner.check_native_matrix(root)
            receipt.write_text(json.dumps(data | {"controller": "bbrv3"}))
            with self.assertRaisesRegex(ValueError, "controller"):
                runner.check_native_matrix(root)
            receipt.write_text(json.dumps(data))
            (root / "negotiated-zero" / "result.json").unlink()
            with self.assertRaisesRegex(ValueError, "negotiated-zero"):
                runner.check_native_matrix(root)
        with tempfile.TemporaryDirectory() as temporary:
            root = self.native_matrix_root(Path(temporary), "bbrv3", "aggregate")
            self.assertEqual(runner.check_native_matrix(root, "bbrv3", "aggregate")["executed"], runner.matrix_expected("bbrv3"))
            with self.assertRaisesRegex(ValueError, "policy"):
                runner.check_native_matrix(root, "bbrv3", "primary-backup")
            (root / "useful-transfer" / "server" / "go-test.jsonl").unlink()
            with self.assertRaisesRegex(ValueError, "missing"):
                runner.check_native_matrix(root, "bbrv3", "aggregate")

    def test_native_refusals_that_remain(self):
        # The protocol has no native R14 smoke; aggregate stays the fixed BBR matrix; BBR is matrix-only.
        for argv, message in ((["--smoke", "--binary", sys.executable], "R14 smoke"),
                              (["--matrix", "--scenario", "useful-transfer", "--role", "client", "--policy", "aggregate",
                                "--binary", sys.executable], "aggregate requires the fixed BBR matrix"),
                              (["--zero-vectors", "--controller", "bbrv3", "--binary", sys.executable], "BBR is supported only"),
                              (["--zero-vectors", "--policy", "aggregate", "--controller", "bbrv3", "--binary", sys.executable],
                               "aggregate requires the fixed BBR matrix"),
                              (["--matrix", "--scenario", "useful-transfer", "--binary", sys.executable], "--scenario and --role"),
                              (["--zero-vectors"], "--binary is required"),
                              (["--matrix", "--scenario", "useful-transfer", "--role", "client", "--binary", sys.executable],
                               "--test-binary and --build-identity")):
            with self.subTest(argv=argv), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary) / "output"
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                    self.run_native([*argv, "--output", str(output)])
                self.assertIn(message, stderr.getvalue())
                self.assertFalse(output.exists())

    def test_docker_and_runner_pins_agree(self):
        dockerfile = Path(runner.__file__).with_name("Dockerfile").read_text()
        self.assertEqual(re.findall(r"fetch -q --depth 1 origin ([0-9a-f]{40})", dockerfile), [runner.PICOQUIC_PIN])
        self.assertEqual(re.findall(r"PICOQUIC_FETCH_PTLS_TAG=([0-9a-f]{40})", dockerfile), [runner.PICOTLS_PIN])
        self.assertIn(f"FROM {runner.DOCKER_BASE_IMAGE}", dockerfile)
        self.assertIn(f"archive/debian/{runner.DEBIAN_SNAPSHOT}", dockerfile)
        self.assertIn("ARG BUILDARCH", dockerfile)
        self.assertIn("ARG TARGETARCH", dockerfile)
        self.assertIn('test "${BUILDARCH}" = arm64', dockerfile)
        self.assertIn('test "${TARGETARCH}" = "${arch}"', dockerfile)
        for profile, (goarch, _, go_sha256) in runner.DOCKER_PROFILES.items():
            with self.subTest(profile=profile):
                self.assertIn(go_sha256, dockerfile)
                self.assertIn(runner.DOCKER_BASE_MANIFESTS[profile], dockerfile)
                self.assertIn(goarch, dockerfile)

    def test_elf_machine_check_refuses_wrong_arch_or_format(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            amd64_elf = root / "amd64.elf"
            arm64_elf = root / "arm64.elf"
            bad_endian = root / "be.elf"
            script = root / "wrapper.sh"
            amd64_elf.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + (62).to_bytes(2, "little"))
            arm64_elf.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + (183).to_bytes(2, "little"))
            bad_endian.write_bytes(b"\x7fELF\x02\x02\x01" + b"\x00" * 11 + (183).to_bytes(2, "big"))
            script.write_text("#!/bin/sh\n")
            runner.check_elf_machine(amd64_elf, 62, "peer binary")
            runner.check_elf_machine(arm64_elf, 183, "peer binary")
            with self.assertRaisesRegex(ValueError, "architecture is x86_64, not aarch64"):
                runner.check_elf_machine(amd64_elf, 183, "peer binary")
            with self.assertRaisesRegex(ValueError, "architecture is aarch64, not x86_64"):
                runner.check_elf_machine(arm64_elf, 62, "peer binary")
            for bad in (bad_endian, script):
                with self.subTest(bad=bad.name), self.assertRaisesRegex(ValueError, "64-bit little-endian ELF"):
                    runner.check_elf_machine(bad, 183, "peer binary")


class NativeBindingTests(unittest.TestCase):
    """MP-MAC #1528: darwin-native refuses a test binary that is not a byte-identical
    rebuild of the clean QGF_SOURCE_COMMIT/QGF_SOURCE_TREE checkout, before any launch."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.repo = binding_fixture.FixtureRepo(self.root)
        self.identity, _ = NativeProfileTests.build_identity(None, self.root, __file__)

    def build(self, name):
        return self.repo.build(name, tags="picoquic")

    def run_driver(self, test_binary, commit=None, tree=None, profile="darwin-native"):
        """--discover-matrix through main; launching the bound binary is recorded and fails."""
        launches, real_popen, real_output = [], subprocess.Popen, subprocess.check_output

        def popen(command, *args, **kwargs):
            if Path(command[0]).resolve() == Path(test_binary).resolve():
                launches.append(command)
                raise OSError("launch spy: nothing runs in a binding test")
            return real_popen(command, *args, **kwargs)

        def check_output(command, *args, **kwargs):
            # The host's go may target another platform; the fixture was built by this go.
            if command == ["go", "version"]:
                return f"go version {binding_fixture.GO_VERSION} darwin/arm64\n"
            return real_output(command, *args, **kwargs)

        environment = {"QGF_SOURCE_COMMIT": commit or self.repo.head(), "QGF_SOURCE_TREE": tree or self.repo.tree()}
        argv = ["run.py", "--profile", profile, "--discover-matrix", "--test-binary", str(test_binary),
                "--build-identity", str(self.identity), "--source", str(self.repo.root), "--output", str(self.root / "output")]
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, environment))
            stack.enter_context(mock.patch.object(sys, "argv", argv))
            stack.enter_context(mock.patch.object(runner.platform, "system", return_value="Darwin"))
            stack.enter_context(mock.patch.object(runner.platform, "machine", return_value="arm64"))
            stack.enter_context(mock.patch.object(runner.subprocess, "Popen", side_effect=popen))
            stack.enter_context(mock.patch.object(runner.subprocess, "check_output", side_effect=check_output))
            runner.main()
        return launches

    def refused(self, pattern, test_binary, **identity):
        with self.assertRaisesRegex(ValueError, pattern):
            self.run_driver(test_binary, **identity)
        self.assertFalse((self.root / "output").exists(), "refused before any output")

    def test_candidate_build_is_accepted_and_recorded(self):
        test_binary = self.build("peer-matrix.test")
        with self.assertRaisesRegex(OSError, "launch spy"):
            self.run_driver(test_binary)
        identity = json.loads((self.root / "output" / "attempt.json").read_text())["identity"]
        self.assertEqual(identity["source"], {"commit": self.repo.head(), "tree": self.repo.tree(),
                                              "head_tree": self.repo.tree(), "clean": True})
        bound = identity["test_binary_binding"]
        self.assertEqual((bound["sha256"], bound["form"], bound["rebuild"]), (sha256(test_binary), "test", "byte-identical"))
        self.assertEqual(bound["settings"]["-tags"], "picoquic")
        runner.check_record(identity, runner.NATIVE_IDENTITY_SCHEMA, "native identity")

    def test_stale_dirty_mismatched_or_ignored_builds_are_refused(self):
        first, first_tree = self.repo.head(), self.repo.tree()
        stale = self.repo.stale("stale.test", tags="picoquic")
        current = self.build("current.test")
        self.refused("is not the candidate's build", stale)
        self.refused("not the candidate", current, commit=first)
        self.refused("not the recorded tree", current, tree=first_tree)
        self.repo.write("extra_ignored.go", "package bindingfixture\n\nconst Extra = 1\n")
        self.refused("recorded tree omits", self.build("ignored.test"))
        (self.repo.root / "extra_ignored.go").unlink()
        self.repo.write("fixture.go", 'package bindingfixture\n\nconst Version = "edited"\n')
        self.refused("not clean", current)

    def test_linux_docker_takes_no_source(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.run_driver(self.build("linux.test"), profile="linux-docker")
        self.assertFalse((self.root / "output").exists())

    def test_linux_docker_never_binds(self):
        test_binary = write_elf(self.root / "linux.test", 62)
        packages = self.root / "build-packages.txt"
        packages.write_text("cmake\t3.25.1-1\n")
        launches = []

        def run_bounded(command, env, log_path, timeout):
            launches.append(command)
            return 1

        check_output = docker_check_output("go version go1.27.5 linux/amd64\n", go_build_info("amd64"))

        environment = {"QGF_SOURCE_COMMIT": self.repo.head(), "QGF_SOURCE_TREE": self.repo.tree(),
                       "QGF_IMAGE_ID": "sha256:" + "0" * 64}
        artifacts = {"negotiated-zero": (test_binary, test_binary)}
        argv = ["run.py", "--profile", "linux-docker", "--zero-vectors", "--binary", str(test_binary), "--test-binary", str(test_binary),
                "--output", str(self.root / "output")]
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, environment))
            stack.enter_context(mock.patch.object(sys, "argv", argv))
            stack.enter_context(mock.patch.object(runner, "DEFAULT_BUILD_PACKAGES", packages))
            stack.enter_context(mock.patch.object(runner, "DOCKER_ARTIFACTS", artifacts))
            stack.enter_context(mock.patch.object(runner.platform, "system", return_value="Linux"))
            stack.enter_context(mock.patch.object(runner.platform, "machine", return_value="x86_64"))
            stack.enter_context(mock.patch.object(runner.shutil, "which", return_value="/usr/bin/stand-in"))
            stack.enter_context(mock.patch.object(runner.subprocess, "check_output", side_effect=check_output))
            stack.enter_context(mock.patch.object(runner, "run_bounded", side_effect=run_bounded))
            stack.enter_context(mock.patch.object(runner.candidate_binding, "bind",
                                                  side_effect=AssertionError("bound on linux-docker")))
            with self.assertRaisesRegex(ValueError, "peer control exited 1"):
                runner.main()
        self.assertEqual(len(launches), 1)
        identity = json.loads((self.root / "output" / "attempt.json").read_text())["identity"]
        self.assertNotIn("source", identity)
        self.assertNotIn("test_binary_binding", identity)


class LinuxDockerProfileTests(unittest.TestCase):
    """Explicit linux-arm64-docker and linux-docker identity, discovery, ordinary-control and readback."""

    def make_docker_inputs(self, directory, profile="linux-arm64-docker"):
        root = Path(directory)
        _, elf_machine, _ = runner.DOCKER_PROFILES[profile]
        peer = write_elf(root / "picoquicdemo", elf_machine)
        r17_peer = write_elf(root / "qgf-r17-peer", elf_machine)
        test_binary = write_elf(root / "peer-control.test", elf_machine)
        matrix_binary = write_elf(root / "peer-matrix.test", elf_machine)
        packages = root / "build-packages.txt"
        packages.write_text("cmake\t3.25.1-1\nlibssl-dev\t3.0.15-1~deb12u1\n")
        artifacts = {
            "ordinary-control": (peer, test_binary),
            "matrix-discovery": (None, matrix_binary),
            "matrix": (r17_peer, matrix_binary),
            "negotiated-zero": (r17_peer, matrix_binary),
        }
        return peer, test_binary, matrix_binary, packages, artifacts

    def docker_env(self):
        return {
            "QGF_SOURCE_COMMIT": "a" * 40,
            "QGF_SOURCE_TREE": "b" * 40,
            "QGF_IMAGE_ID": "sha256:" + "c" * 64,
        }

    def test_execution_identity_binds_arch_elf_toolchain_image_and_packages(self):
        for profile, goarch, machine in (("linux-docker", "amd64", "x86_64"),
                                         ("linux-arm64-docker", "arm64", "aarch64")):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as temporary:
                peer, test_binary, _, packages, artifacts = self.make_docker_inputs(temporary, profile)
                check_output = docker_check_output(f"go version go1.27.5 linux/{goarch}\n", go_build_info(goarch))

                with mock.patch.dict(os.environ, self.docker_env()), \
                        mock.patch.object(runner.platform, "system", return_value="Linux"), \
                        mock.patch.object(runner.platform, "machine", return_value=machine), \
                        mock.patch.object(runner.subprocess, "check_output", side_effect=check_output):
                    identity = runner.execution_identity(
                        peer, test_binary, profile=profile, build_packages=packages,
                        mode="ordinary-control", artifacts=artifacts,
                    )
                self.assertEqual(identity["go"], f"go version go1.27.5 linux/{goarch}")
                self.assertEqual(identity["base_image"], runner.DOCKER_BASE_IMAGE)
                self.assertEqual(identity["base_manifest"], runner.DOCKER_BASE_MANIFESTS[profile])
                self.assertEqual(identity["debian_snapshot"], runner.DEBIAN_SNAPSHOT)
                self.assertEqual(identity["go_archive_sha256"], runner.DOCKER_PROFILES[profile][2])
                self.assertEqual(identity["build_packages_sha256"], sha256(packages))
                self.assertEqual(identity["peer_binary_sha256"], sha256(peer))
                self.assertEqual(identity["test_binary_sha256"], sha256(test_binary))
                self.assertEqual(identity["kernel"]["machine"], machine)

    def test_execution_identity_refuses_mismatched_compiler_elf_image_or_packages(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            peer, test_binary, _, packages, artifacts = self.make_docker_inputs(temporary, "linux-arm64-docker")
            wrong_elf = write_elf(root / "amd64-peer", 62)
            stale_arm64 = write_elf(root / "stale-arm64", 183)
            stale_arm64.write_bytes(stale_arm64.read_bytes() + b"stale")
            empty_packages = root / "empty-packages.txt"
            empty_packages.write_text("")
            arm64_info = go_build_info("arm64")

            cases = (
                ("wrong go arch", self.docker_env(), peer, test_binary, packages,
                 "go version go1.27.5 linux/amd64\n", arm64_info, "unqualified primary toolchain"),
                ("wrong go version", self.docker_env(), peer, test_binary, packages,
                 "go version go1.27.3 linux/arm64\n", arm64_info, "unqualified primary toolchain"),
                ("wrong peer ELF", self.docker_env(), wrong_elf, test_binary, packages,
                 "go version go1.27.5 linux/arm64\n", arm64_info, "architecture is x86_64, not aarch64"),
                ("wrong test ELF", self.docker_env(), peer, wrong_elf, packages,
                 "go version go1.27.5 linux/arm64\n", arm64_info, "architecture is x86_64, not aarch64"),
                ("wrong test GOARCH", self.docker_env(), peer, test_binary, packages,
                 "go version go1.27.5 linux/arm64\n", go_build_info("amd64"), "not a picoquic-tagged linux/arm64"),
                ("wrong test toolchain", self.docker_env(), peer, test_binary, packages,
                 "go version go1.27.5 linux/arm64\n", go_build_info("arm64", toolchain="go1.26.12"), "built by go1.26.12, not go1.27.5"),
                ("stale peer artifact", self.docker_env(), stale_arm64, test_binary, packages,
                 "go version go1.27.5 linux/arm64\n", arm64_info, "peer binary does not match image artifact"),
                ("stale test artifact", self.docker_env(), peer, stale_arm64, packages,
                 "go version go1.27.5 linux/arm64\n", arm64_info, "test binary does not match image artifact"),
                ("missing image ID", self.docker_env() | {"QGF_IMAGE_ID": ""}, peer, test_binary, packages,
                 "go version go1.27.5 linux/arm64\n", arm64_info, "QGF_IMAGE_ID"),
                ("missing packages", self.docker_env(), peer, test_binary, root / "missing.txt",
                 "go version go1.27.5 linux/arm64\n", arm64_info, "build-packages"),
                ("empty packages", self.docker_env(), peer, test_binary, empty_packages,
                 "go version go1.27.5 linux/arm64\n", arm64_info, "build-packages"),
            )
            for label, env, p_bin, t_bin, pkg, version_text, build_info, pattern in cases:
                with self.subTest(case=label), \
                        mock.patch.dict(os.environ, env, clear=False), \
                        mock.patch.object(runner.platform, "system", return_value="Linux"), \
                        mock.patch.object(runner.platform, "machine", return_value="aarch64"), \
                        mock.patch.object(runner.subprocess, "check_output", side_effect=docker_check_output(version_text, build_info)), \
                        self.assertRaisesRegex(ValueError, pattern):
                    runner.execution_identity(
                        p_bin, t_bin, profile="linux-arm64-docker", build_packages=pkg,
                        mode="ordinary-control", artifacts=artifacts,
                    )

    def test_arm64_ordinary_control_and_discovery_record_identities(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            peer, control_bin, matrix_bin, packages, artifacts = self.make_docker_inputs(temporary, "linux-arm64-docker")
            stale_matrix = write_elf(root / "stale-matrix.test", 183)
            stale_matrix.write_bytes(stale_matrix.read_bytes() + b"stale")
            check_output = docker_check_output("go version go1.27.5 linux/arm64\n", go_build_info("arm64"))
            launches = []

            def run_bounded(command, env, log_path, timeout):
                launches.append(command)
                if "-test.list" in command:
                    Path(log_path).write_text("Kernel Version: 7.0\n\nTestPicoquicMultipathMatrix\n")
                else:
                    Path(log_path).write_text("\n".join(
                        json.dumps({"Action": "pass", "Package": runner.PACKAGE, "Test": case})
                        for case in runner.EXPECTED))
                return 0

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, self.docker_env()))
                stack.enter_context(mock.patch.object(runner, "DEFAULT_BUILD_PACKAGES", packages))
                stack.enter_context(mock.patch.object(runner, "DOCKER_ARTIFACTS", artifacts))
                stack.enter_context(mock.patch.object(runner.platform, "system", return_value="Linux"))
                stack.enter_context(mock.patch.object(runner.platform, "machine", return_value="aarch64"))
                stack.enter_context(mock.patch.object(runner.shutil, "which", return_value="/usr/bin/stand-in"))
                stack.enter_context(mock.patch.object(runner.subprocess, "check_output", side_effect=check_output))
                stack.enter_context(mock.patch.object(runner, "run_bounded", side_effect=run_bounded))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

                # C-007: a stale compatible root binary is refused before launch.
                stale_out = root / "out" / "stale-discovery"
                with mock.patch.object(sys, "argv", [
                    "run.py", "--profile", "linux-arm64-docker", "--discover-matrix",
                    "--test-binary", str(stale_matrix), "--output", str(stale_out),
                ]), self.assertRaisesRegex(ValueError, "test binary does not match image artifact"):
                    runner.main()
                self.assertEqual(launches, [])
                self.assertFalse(stale_out.exists())

                control_out = root / "out" / "ordinary-control"
                with mock.patch.object(sys, "argv", [
                    "run.py", "--profile", "linux-arm64-docker",
                    "--binary", str(peer), "--test-binary", str(control_bin),
                    "--output", str(control_out),
                ]):
                    runner.main()

                discovery_out = root / "out" / "matrix-discovery"
                with mock.patch.object(sys, "argv", [
                    "run.py", "--profile", "linux-arm64-docker", "--discover-matrix",
                    "--test-binary", str(matrix_bin), "--output", str(discovery_out),
                ]):
                    runner.main()

            control_receipt = json.loads((control_out / "result.json").read_text())
            self.assertEqual((control_receipt["profile"], control_receipt["mode"], control_receipt["status"]),
                             ("linux-arm64-docker", "ordinary-control", "pass"))
            self.assertEqual(control_receipt["executed"], runner.EXPECTED)
            self.assertEqual(control_receipt["identity"]["build_packages_sha256"], sha256(packages))
            self.assertEqual(control_receipt["identity"]["peer_binary_sha256"], sha256(peer))
            self.assertEqual(control_receipt["identity"]["test_binary_sha256"], sha256(control_bin))

            discovery_receipt = json.loads((discovery_out / "result.json").read_text())
            self.assertEqual((discovery_receipt["profile"], discovery_receipt["mode"], discovery_receipt["status"]),
                             ("linux-arm64-docker", "matrix-discovery", "pass"))
            self.assertEqual(discovery_receipt["listed"], runner.DISCOVERY_EXPECTED)
            self.assertEqual(discovery_receipt["executed"], [])
            self.assertNotIn("peer_binary_sha256", discovery_receipt["identity"])
            self.assertEqual(discovery_receipt["identity"]["test_binary_sha256"], sha256(matrix_bin))

    def test_arm64_cli_refusals(self):
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "out"
            for argv, message in (
                (["--profile", "linux-arm64-docker", "--smoke", "--binary", sys.executable, "--test-binary", sys.executable],
                 "R14 smoke"),
                (["--profile", "linux-arm64-docker", "--binary", sys.executable],
                 "--test-binary"),
                (["--profile", "linux-arm64-docker", "--discover-matrix", "--binary", sys.executable, "--test-binary", sys.executable],
                 "matrix discovery launches no peer"),
                (["--profile", "linux-arm64-docker", "--build-identity", str(out), "--binary", sys.executable, "--test-binary", sys.executable],
                 "darwin-native"),
                (["--profile", "linux-arm64-docker", "--build-packages", str(out), "--binary", sys.executable, "--test-binary", sys.executable],
                 "unrecognized arguments"),
            ):
                with self.subTest(argv=argv):
                    stderr = io.StringIO()
                    with mock.patch.object(sys, "argv", ["run.py", *argv, "--output", str(out)]), \
                            contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                        runner.main()
                    self.assertIn(message, stderr.getvalue())
                    self.assertFalse(out.exists())

    def docker_identity(self, profile="linux-arm64-docker", with_peer=True, test_sha="3" * 64, packages_sha="5" * 64):
        goarch, _, go_sha256 = runner.DOCKER_PROFILES[profile]
        machine = "aarch64" if profile == "linux-arm64-docker" else "x86_64"
        identity = {
            "candidate": "a" * 40,
            "tree": "b" * 40,
            "image": "sha256:" + "c" * 64,
            "base_image": runner.DOCKER_BASE_IMAGE,
            "base_manifest": runner.DOCKER_BASE_MANIFESTS[profile],
            "debian_snapshot": runner.DEBIAN_SNAPSHOT,
            "go": f"go version go1.27.5 linux/{goarch}",
            "go_archive_sha256": go_sha256,
            "kernel": {"system": "Linux", "release": "7.0.14-linuxkit", "version": "#1 SMP", "machine": machine},
            "picoquic": runner.PICOQUIC_PIN,
            "picotls": runner.PICOTLS_PIN,
            "build_packages_sha256": packages_sha,
            "runner_sha256": "1" * 64,
            "peer_driver_sha256": "2" * 64,
            "test_binary_sha256": test_sha,
        }
        if with_peer:
            identity["peer_binary_sha256"] = "d" * 64
        return identity

    def docker_control_root(self, temporary, profile="linux-arm64-docker"):
        root = Path(temporary)
        goarch = runner.DOCKER_PROFILES[profile][0]
        machine = "aarch64" if profile == "linux-arm64-docker" else "x86_64"
        packages = root / "build-packages.txt"
        packages.write_text("cmake\t3.25.1-1\nlibssl-dev\t3.0.15-1~deb12u1\n")
        packages_sha = sha256(packages)
        (root / "docker-info.json").write_text(json.dumps({
            "OSType": "linux", "Architecture": machine, "KernelVersion": "7.0.14-linuxkit",
            "OperatingSystem": "Docker Desktop", "ServerVersion": "29.10.1",
        }))
        (root / "image-inspect.json").write_text(json.dumps([
            {"Id": "sha256:" + "c" * 64, "Os": "linux", "Architecture": goarch,
             "Config": {"Env": [f"QGF_SOURCE_COMMIT={'a' * 40}", f"QGF_SOURCE_TREE={'b' * 40}"]}},
        ]))
        run = {"command": ["go"], "started": "2026-11-30T00:00:00+00:00", "duration_seconds": 1.0}
        control = root / "ordinary-control"
        control.mkdir()
        (control / "go-test.jsonl").write_text("\n".join(
            json.dumps({"Action": "pass", "Package": runner.PACKAGE, "Test": case}) for case in runner.EXPECTED))
        (control / "result.json").write_text(json.dumps(run | {
            "profile": profile, "mode": "ordinary-control", "policy": "primary-backup", "controller": "reno",
            "status": "pass", "executed": runner.EXPECTED,
            "identity": self.docker_identity(profile, with_peer=True, test_sha="3" * 64, packages_sha=packages_sha)}))
        discovery = root / "matrix-discovery"
        discovery.mkdir()
        (discovery / "list.txt").write_text("TestPicoquicMultipathMatrix\n")
        (discovery / "result.json").write_text(json.dumps(run | {
            "profile": profile, "mode": "matrix-discovery", "status": "pass",
            "listed": runner.DISCOVERY_EXPECTED, "executed": [],
            "identity": self.docker_identity(profile, with_peer=False, test_sha="4" * 64, packages_sha=packages_sha)}))
        return root

    def test_docker_control_readback_requires_both_roles_discovery_and_shared_identity(self):
        for profile in ("linux-arm64-docker", "linux-docker"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as temporary:
                root = self.docker_control_root(temporary, profile)
                result = runner.check_docker_control(root, profile)
                self.assertEqual(result["profile"], profile)
                self.assertEqual(result["daemon"]["architecture"], "aarch64" if profile == "linux-arm64-docker" else "x86_64")
                self.assertEqual(result["image"]["architecture"], runner.DOCKER_PROFILES[profile][0])
                self.assertEqual(result["build_packages_sha256"], sha256(root / "build-packages.txt"))
                self.assertEqual(result["ordinary_control"]["executed"], runner.EXPECTED)
                self.assertEqual(result["matrix_discovery"]["listed"], runner.DISCOVERY_EXPECTED)
                self.assertEqual(result["matrix_discovery"]["executed"], [])

        with tempfile.TemporaryDirectory() as temporary:
            root = self.docker_control_root(temporary, "linux-arm64-docker")
            with self.assertRaisesRegex(ValueError, "malformed"):
                runner.check_docker_control(root, "linux-docker")
            # C-001: foreign execution daemon, mismatched kernel, or wrong inspected image fail readback.
            info_path = root / "docker-info.json"
            original_info = info_path.read_text()
            info_path.write_text(json.dumps(json.loads(original_info) | {"Architecture": "x86_64"}))
            with self.assertRaisesRegex(ValueError, "execution daemon linux/x86_64 does not match linux-arm64-docker"):
                runner.check_docker_control(root, "linux-arm64-docker")
            info_path.write_text(json.dumps(json.loads(original_info) | {"KernelVersion": "6.8.0-other"}))
            with self.assertRaisesRegex(ValueError, "execution daemon kernel"):
                runner.check_docker_control(root, "linux-arm64-docker")
            info_path.write_text(original_info)
            inspect_path = root / "image-inspect.json"
            original_inspect = inspect_path.read_text()
            inspect_path.write_text(json.dumps([json.loads(original_inspect)[0] | {"Architecture": "amd64"}]))
            with self.assertRaisesRegex(ValueError, "inspected image linux/amd64 does not match"):
                runner.check_docker_control(root, "linux-arm64-docker")
            inspect_path.write_text(json.dumps([json.loads(original_inspect)[0] | {"Id": "sha256:" + "9" * 64}]))
            with self.assertRaisesRegex(ValueError, "does not match receipt image"):
                runner.check_docker_control(root, "linux-arm64-docker")
            # C-002: conflicting, missing, or duplicate image Config.Env source values fail readback.
            base_inspected = json.loads(original_inspect)[0]
            for env_values, pattern in (
                ([f"QGF_SOURCE_COMMIT={'e' * 40}", f"QGF_SOURCE_TREE={'b' * 40}"], "QGF_SOURCE_COMMIT.*does not match receipt candidate"),
                ([f"QGF_SOURCE_COMMIT={'a' * 40}", f"QGF_SOURCE_TREE={'e' * 40}"], "QGF_SOURCE_TREE.*does not match receipt tree"),
                ([f"QGF_SOURCE_TREE={'b' * 40}"], "exactly one QGF_SOURCE_COMMIT"),
                ([f"QGF_SOURCE_COMMIT={'a' * 40}", f"QGF_SOURCE_COMMIT={'a' * 40}", f"QGF_SOURCE_TREE={'b' * 40}"],
                 "exactly one QGF_SOURCE_COMMIT"),
                ([f"QGF_SOURCE_COMMIT={'a' * 40}"], "exactly one QGF_SOURCE_TREE"),
            ):
                with self.subTest(env=env_values):
                    inspect_path.write_text(json.dumps([base_inspected | {"Config": {"Env": env_values}}]))
                    with self.assertRaisesRegex(ValueError, pattern):
                        runner.check_docker_control(root, "linux-arm64-docker")
            inspect_path.write_text(original_inspect)
            # C-006: replacing retained build-packages.txt fails digest check.
            packages_path = root / "build-packages.txt"
            original_packages = packages_path.read_text()
            packages_path.write_text("cmake\t3.25.1-1\nreplaced\t1.0\n")
            with self.assertRaisesRegex(ValueError, "build-packages.txt digest does not match"):
                runner.check_docker_control(root, "linux-arm64-docker")
            packages_path.write_text(original_packages)
            for missing_name in ("docker-info.json", "image-inspect.json", "build-packages.txt"):
                with self.subTest(missing=missing_name):
                    backup = (root / missing_name).read_text()
                    (root / missing_name).unlink()
                    with self.assertRaisesRegex(ValueError, "missing linux-arm64-docker daemon/image/package evidence"):
                        runner.check_docker_control(root, "linux-arm64-docker")
                    (root / missing_name).write_text(backup)
            discovery = json.loads((root / "matrix-discovery" / "result.json").read_text())
            for key, value in (
                ("image", "sha256:" + "9" * 64),
                ("candidate", "e" * 40),
                ("build_packages_sha256", "9" * 64),
                ("runner_sha256", "9" * 64),
                ("peer_driver_sha256", "9" * 64),
            ):
                with self.subTest(shared_key=key):
                    (root / "matrix-discovery" / "result.json").write_text(
                        json.dumps(discovery | {"identity": discovery["identity"] | {key: value}}))
                    with self.assertRaisesRegex(ValueError, "do not share"):
                        runner.check_docker_control(root, "linux-arm64-docker")
            for malformed in (
                discovery | {"unexpected": 1},
                discovery | {"mode": "ordinary-control"},
                discovery | {"executed": runner.MATRIX_EXPECTED},
                discovery | {"identity": discovery["identity"] | {"go": "go version go1.27.5 linux/amd64"}},
                discovery | {"identity": discovery["identity"] | {"base_manifest": runner.DOCKER_BASE_MANIFESTS["linux-docker"]}},
                discovery | {"identity": discovery["identity"] | {"kernel": discovery["identity"]["kernel"] | {"machine": "x86_64"}}},
                discovery | {"identity": discovery["identity"] | {"test_binary_sha256": None}},
            ):
                with self.subTest(malformed=malformed):
                    (root / "matrix-discovery" / "result.json").write_text(json.dumps(malformed))
                    with self.assertRaisesRegex(ValueError, "malformed"):
                        runner.check_docker_control(root, "linux-arm64-docker")
            (root / "matrix-discovery" / "result.json").write_text(json.dumps(discovery))
            # Duplicate/skipped ordinary control case fails.
            jsonl = root / "ordinary-control" / "go-test.jsonl"
            original_jsonl = jsonl.read_text()
            jsonl.write_text(original_jsonl + "\n" + json.dumps({"Action": "pass", "Package": runner.PACKAGE, "Test": runner.EXPECTED[0] + "#01"}))
            with self.assertRaisesRegex(ValueError, "duplicate expected case"):
                runner.check_docker_control(root, "linux-arm64-docker")
            jsonl.write_text(json.dumps({"Action": "skip", "Package": runner.PACKAGE, "Test": runner.EXPECTED[0]}))
            with self.assertRaisesRegex(ValueError, "skip"):
                runner.check_docker_control(root, "linux-arm64-docker")
            jsonl.write_text(original_jsonl)
            (root / "matrix-discovery" / "list.txt").unlink()
            with self.assertRaisesRegex(ValueError, "missing"):
                runner.check_docker_control(root, "linux-arm64-docker")

    def test_arm64_matrix_readback_and_cross_profile_isolation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "arm64-matrix"
            root.mkdir()
            packages = root / "build-packages.txt"
            packages.write_text("cmake\t3.25.1-1\n")
            packages_sha = sha256(packages)
            (root / "docker-info.json").write_text(json.dumps({
                "OSType": "linux", "Architecture": "aarch64", "KernelVersion": "7.0.14-linuxkit",
                "OperatingSystem": "Docker Desktop",
            }))
            (root / "image-inspect.json").write_text(json.dumps([
                {"Id": "sha256:" + "c" * 64, "Os": "linux", "Architecture": "arm64",
                 "Config": {"Env": [f"QGF_SOURCE_COMMIT={'a' * 40}", f"QGF_SOURCE_TREE={'b' * 40}"]}},
            ]))
            identity = self.docker_identity("linux-arm64-docker", with_peer=True, test_sha="4" * 64, packages_sha=packages_sha)
            run = {"profile": "linux-arm64-docker", "status": "pass", "command": ["go"],
                   "started": "2026-11-30T00:00:00+00:00", "duration_seconds": 1.0, "identity": identity}
            for case in runner.MATRIX_EXPECTED:
                _, scenario, role = case.split("/")
                directory = root / scenario / role
                directory.mkdir(parents=True)
                (directory / "go-test.jsonl").write_text(json.dumps({"Action": "pass", "Package": runner.SMOKE_PACKAGE, "Test": case}) + "\n")
                (directory / "result.json").write_text(json.dumps(run | {
                    "mode": "matrix", "policy": "primary-backup", "controller": "reno", "executed": [case]}))
            zero = root / "negotiated-zero"
            zero.mkdir()
            (zero / "go-test.jsonl").write_text("\n".join(
                json.dumps({"Action": "pass", "Package": runner.SMOKE_PACKAGE, "Test": case}) for case in runner.ZERO_EXPECTED))
            (zero / "result.json").write_text(json.dumps(run | {
                "mode": "negotiated-zero", "policy": "primary-backup", "controller": "reno", "executed": runner.ZERO_EXPECTED}))
            # Default linux-docker validator refuses arm64 receipts.
            with self.assertRaisesRegex(ValueError, "--profile linux-arm64-docker"):
                runner.check_matrix(root)
            # Explicit linux-arm64-docker validator succeeds via CLI --validate-matrix.
            with mock.patch.object(sys, "argv", ["run.py", "--profile", "linux-arm64-docker", "--validate-matrix", "--output", str(root)]), \
                    contextlib.redirect_stdout(io.StringIO()):
                runner.main()
            validated = json.loads((root / "matrix-result.json").read_text())
            self.assertEqual((validated["profile"], validated["status"], validated["executed"]),
                             ("linux-arm64-docker", "pass", runner.MATRIX_EXPECTED))
            self.assertEqual(validated["daemon"]["architecture"], "aarch64")
            self.assertEqual(validated["image"]["architecture"], "arm64")
            # C-007: missing daemon evidence fails ARM64 matrix readback.
            info_backup = (root / "docker-info.json").read_text()
            (root / "docker-info.json").unlink()
            with self.assertRaisesRegex(ValueError, "missing linux-arm64-docker daemon/image/package evidence"):
                runner.check_docker_matrix(root, "linux-arm64-docker")
            (root / "docker-info.json").write_text(info_backup)
            # Mismatched image identity in one case fails.
            bad_case = root / "path-zero-ack" / "server" / "result.json"
            data = json.loads(bad_case.read_text())
            data["identity"]["image"] = "sha256:" + "f" * 64
            bad_case.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "do not share"):
                runner.check_docker_matrix(root, "linux-arm64-docker")

    def test_validate_native_cli_writes_docker_control_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.docker_control_root(temporary, "linux-arm64-docker")
            (root / "matrix-discovery" / "list.txt").write_text("Kernel Version: 7.0\n\nTestPicoquicMultipathMatrix\n")
            with mock.patch.object(sys, "argv", ["run.py", "--profile", "linux-arm64-docker", "--validate-native", "--output", str(root)]), \
                    contextlib.redirect_stdout(io.StringIO()):
                runner.main()
            result = json.loads((root / "native-result.json").read_text())
            self.assertEqual((result["profile"], result["status"]), ("linux-arm64-docker", "pass"))

    def test_docker_discovery_accepts_only_one_leading_linux_kernel_banner(self):
        self.assertEqual(
            runner.check_listing(["Kernel Version: 7.0", "", "TestPicoquicMultipathMatrix"], "linux-arm64-docker"),
            runner.DISCOVERY_EXPECTED,
        )
        self.assertEqual(
            runner.check_listing(["Kernel Version: 6.8", "TestPicoquicMultipathMatrix"], "linux-docker"),
            runner.DISCOVERY_EXPECTED,
        )
        # Darwin never runs quic_linux_test.go, so a Linux banner is rejected there.
        with self.assertRaisesRegex(ValueError, "discovery"):
            runner.check_listing(["Kernel Version: 7.0", "TestPicoquicMultipathMatrix"], "darwin-native")
        for bad in (
            ["Kernel Version: 7.0", "Kernel Version: 7.0", "TestPicoquicMultipathMatrix"],
            ["TestPicoquicMultipathMatrix", "Kernel Version: 7.0"],
            ["Kernel Version: 7.0", "TestPicoquicMultipathMatrix", "TestOther"],
            ["Kernel Version: 7.0"],
        ):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "discovery"):
                runner.check_listing(bad, "linux-arm64-docker")

    def test_linux_docker_smoke_keeps_untagged_receipt_and_ordinary_without_binary_reads_back(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            peer, _, matrix_bin, packages, artifacts = self.make_docker_inputs(temporary, "linux-docker")
            check_output = docker_check_output("go version go1.27.5 linux/amd64\n", go_build_info("amd64"))

            def run_bounded(command, env, log_path, timeout):
                if "-test.list" in command:
                    Path(log_path).write_text("Kernel Version: 6.8\n\nTestPicoquicMultipathMatrix\n")
                elif "TestPicoquicMultipathSmoke" in " ".join(command):
                    Path(log_path).write_text("\n".join(
                        json.dumps({"Action": "pass", "Package": runner.SMOKE_PACKAGE, "Test": case})
                        for case in runner.SMOKE_EXPECTED))
                else:
                    Path(log_path).write_text("\n".join(
                        json.dumps({"Action": "pass", "Package": runner.PACKAGE, "Test": case})
                        for case in runner.EXPECTED))
                return 0

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, self.docker_env()))
                stack.enter_context(mock.patch.object(runner, "DEFAULT_BUILD_PACKAGES", packages))
                stack.enter_context(mock.patch.object(runner, "DOCKER_ARTIFACTS", artifacts))
                stack.enter_context(mock.patch.object(runner.platform, "system", return_value="Linux"))
                stack.enter_context(mock.patch.object(runner.platform, "machine", return_value="x86_64"))
                stack.enter_context(mock.patch.object(runner.platform, "release", return_value="6.8.0-generic"))
                stack.enter_context(mock.patch.object(runner.shutil, "which", return_value="/usr/bin/stand-in"))
                stack.enter_context(mock.patch.object(runner.subprocess, "check_output", side_effect=check_output))
                stack.enter_context(mock.patch.object(runner, "run_bounded", side_effect=run_bounded))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

                smoke_out = root / "smoke"
                with mock.patch.object(sys, "argv", [
                    "run.py", "--profile", "linux-docker", "--smoke",
                    "--binary", str(peer), "--output", str(smoke_out),
                ]):
                    runner.main()

                control_out = root / "amd64" / "ordinary-control"
                with mock.patch.object(sys, "argv", [
                    "run.py", "--profile", "linux-docker",
                    "--binary", str(peer), "--output", str(control_out),
                ]):
                    runner.main()

                discovery_out = root / "amd64" / "matrix-discovery"
                with mock.patch.object(sys, "argv", [
                    "run.py", "--profile", "linux-docker", "--discover-matrix",
                    "--test-binary", str(matrix_bin), "--output", str(discovery_out),
                ]):
                    runner.main()

            for name in ("attempt.json", "result.json"):
                smoke_receipt = json.loads((smoke_out / name).read_text())
                self.assertNotIn("profile", smoke_receipt, name)
                self.assertNotIn("mode", smoke_receipt, name)
                self.assertIsNone(smoke_receipt["identity"], name)

            amd64_root = root / "amd64"
            (amd64_root / "build-packages.txt").write_text(packages.read_text())
            (amd64_root / "docker-info.json").write_text(json.dumps({
                "OSType": "linux", "Architecture": "x86_64", "KernelVersion": "6.8.0-generic",
                "OperatingSystem": "Ubuntu 24.04",
            }))
            (amd64_root / "image-inspect.json").write_text(json.dumps([
                {"Id": self.docker_env()["QGF_IMAGE_ID"], "Os": "linux", "Architecture": "amd64",
                 "Config": {"Env": [f"QGF_SOURCE_COMMIT={self.docker_env()['QGF_SOURCE_COMMIT']}",
                                    f"QGF_SOURCE_TREE={self.docker_env()['QGF_SOURCE_TREE']}"]}},
            ]))
            control_receipt = json.loads((control_out / "result.json").read_text())
            self.assertIsNone(control_receipt["identity"]["test_binary_sha256"])
            validated = runner.check_docker_control(amd64_root, "linux-docker")
            self.assertEqual(validated["status"], "pass")


if __name__ == "__main__":
    unittest.main()
