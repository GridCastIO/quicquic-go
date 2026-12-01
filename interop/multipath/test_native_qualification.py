import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location("native_qualification", Path(__file__).with_name("native_qualification.py"))
driver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(driver)

INJECTED_LINE = '100 sendmsg(7, {}, 0) = -1 EAGAIN (Resource temporarily unavailable) (INJECTED)\n'
EPERM_LINE = '100 sendmsg(7, {}, 0) = -1 EPERM (Operation not permitted)\n'
SIGNAL_LINE = '101 --- SIGURG {si_signo=SIGURG} ---\n'


class OutputTests(unittest.TestCase):
    def test_exactly_one_pass_is_required(self):
        driver.check_output("expired-before-dispatch", "--- PASS: TestNativeQualification/expired-before-dispatch (0.10s)\nPASS\n")
        for output in ("PASS\n", "--- PASS: TestNativeQualification/queued-expiry (0.10s)\nPASS\n"):
            with self.subTest(output=output), self.assertRaisesRegex(ValueError, "exactly once"):
                driver.check_output("expired-before-dispatch", output)
        line = "--- PASS: TestNativeQualification/expired-before-dispatch (0.10s)\n"
        with self.assertRaisesRegex(ValueError, "exactly once"):
            driver.check_output("expired-before-dispatch", line + line + "PASS\n")

    def test_skip_or_failure_fails(self):
        for word in ("SKIP", "FAIL"):
            with self.subTest(word=word), self.assertRaisesRegex(ValueError, word):
                driver.check_output("shutdown-join", f"--- {word}: TestNativeQualification/shutdown-join (0.00s)\n")


class TraceTests(unittest.TestCase):
    def test_eagain_classes_need_an_injected_call(self):
        driver.check_trace("eagain-to-deadline", INJECTED_LINE + SIGNAL_LINE)
        with self.assertRaisesRegex(ValueError, "injected"):
            driver.check_trace("eagain-to-deadline", SIGNAL_LINE)
        with self.assertRaisesRegex(ValueError, "injected"):
            driver.check_trace("queued-expiry", "100 sendmsg(7, {}, 0) = 8\n")

    def test_retry_class_needs_real_eperm_then_two_injected_calls(self):
        driver.check_trace("retry-fallback", EPERM_LINE + INJECTED_LINE + INJECTED_LINE)
        for trace in (INJECTED_LINE * 3, EPERM_LINE + INJECTED_LINE, EPERM_LINE * 3):
            with self.subTest(trace=trace), self.assertRaisesRegex(ValueError, "retry"):
                driver.check_trace("retry-fallback", trace)
        injected_eperm = EPERM_LINE.rstrip() + " (INJECTED)\n"
        with self.assertRaisesRegex(ValueError, "retry"):
            driver.check_trace("retry-fallback", injected_eperm + INJECTED_LINE + INJECTED_LINE)

    def test_split_call_counts_once_with_its_result(self):
        split = '100 sendmsg(7, {}, 0 <unfinished ...>\n101 --- SIGURG {} ---\n100 <... sendmsg resumed>) = -1 EAGAIN (Resource temporarily unavailable) (INJECTED)\n'
        driver.check_trace("retry-fallback", EPERM_LINE + split + INJECTED_LINE)
        with self.assertRaisesRegex(ValueError, "retry"):
            driver.check_trace("retry-fallback", EPERM_LINE + split)

    def test_uninstrumented_class_has_no_trace(self):
        with self.assertRaisesRegex(ValueError, "no injection"):
            driver.check_trace("shutdown-join", INJECTED_LINE)
        driver.check_trace("shutdown-join", "")


class EvidenceTests(unittest.TestCase):
    def evidence(self, name, **facts):
        witness = dict.fromkeys(driver.CLASSES[name].get("witness", ()), 2)
        return {
            "class": name,
            "go": "go1.27.4",
            "goos": "linux",
            "goarch": "amd64",
            "traversal": True,
            "timing_ms": dict.fromkeys(driver.CLASSES[name]["timing"], 1.5),
            "facts": witness,
        } | facts

    def test_toolchain_class_and_arch_identity_must_match(self):
        driver.check_evidence("eagain-to-deadline", "go1.27.4", self.evidence("eagain-to-deadline"), arch="amd64")
        driver.check_evidence("eagain-to-deadline", "go1.27.4", self.evidence("eagain-to-deadline", goarch="arm64"), arch="arm64")
        with self.assertRaisesRegex(ValueError, "toolchain"):
            driver.check_evidence("eagain-to-deadline", "go1.26.11", self.evidence("eagain-to-deadline"))
        with self.assertRaisesRegex(ValueError, "class"):
            driver.check_evidence("eagain-to-deadline", "go1.27.4", self.evidence("queued-expiry"))
        with self.assertRaisesRegex(ValueError, "goos"):
            driver.check_evidence("eagain-to-deadline", "go1.27.4", self.evidence("eagain-to-deadline", goos="darwin"))
        with self.assertRaisesRegex(ValueError, "goarch"):
            driver.check_evidence("eagain-to-deadline", "go1.27.4", self.evidence("eagain-to-deadline", goarch="amd64"), arch="arm64")
        missing_arch = self.evidence("eagain-to-deadline")
        del missing_arch["goarch"]
        with self.assertRaisesRegex(ValueError, "goarch"):
            driver.check_evidence("eagain-to-deadline", "go1.27.4", missing_arch, arch="amd64")

    def test_non_finite_witness_or_timing_fails(self):
        bad_witness = self.evidence("shutdown-join")
        bad_witness["facts"]["marked_witnessed"] = float("nan")
        with self.assertRaisesRegex(ValueError, "marked_witnessed"):
            driver.check_evidence("shutdown-join", "go1.27.4", bad_witness)
        for bad_val in (float("nan"), float("inf"), True, "1.0"):
            bad_timing = self.evidence("expired-before-dispatch")
            bad_timing["timing_ms"]["expiry"] = bad_val
            with self.subTest(bad_val=bad_val), self.assertRaisesRegex(ValueError, "timing"):
                driver.check_evidence("expired-before-dispatch", "go1.27.4", bad_timing)

    def test_injected_class_needs_traversal(self):
        with self.assertRaisesRegex(ValueError, "traversal"):
            driver.check_evidence("eagain-to-deadline", "go1.27.4", self.evidence("eagain-to-deadline", traversal=False))

    def test_tolerance_binds_only_uninstrumented_timing(self):
        def timing(name, value):
            return self.evidence(name, timing_ms=dict.fromkeys(driver.CLASSES[name]["timing"], value))
        with self.assertRaisesRegex(ValueError, "tolerance"):
            driver.check_evidence("expired-before-dispatch", "go1.27.4", timing("expired-before-dispatch", 20.5))
        driver.check_evidence("expired-before-dispatch", "go1.27.4", timing("expired-before-dispatch", 20.0))
        driver.check_evidence("eagain-to-deadline", "go1.27.4", timing("eagain-to-deadline", 20.5))

    def test_missing_timing_fails(self):
        with self.assertRaisesRegex(ValueError, "timing"):
            driver.check_evidence("shutdown-join", "go1.27.4", self.evidence("shutdown-join", timing_ms={}))

    def test_partial_timing_fails(self):
        partial = self.evidence("request-contention")
        del partial["timing_ms"]["pressure_publication"]
        with self.assertRaisesRegex(ValueError, "pressure_publication"):
            driver.check_evidence("request-contention", "go1.27.4", partial)

    def test_yield_cases_need_every_witness_fact(self):
        for name, required in (
            ("request-contention", {"marked_group_datagrams", "marked_witnessed", "pressure_marked_group_datagrams", "pressure_marked_witnessed"}),
            ("shutdown-join", {"marked_group_datagrams", "marked_witnessed", "active_close_return_after_close_ms"}),
        ):
            self.assertEqual(set(driver.CLASSES[name]["witness"]), required)
            driver.check_evidence(name, "go1.27.4", self.evidence(name))
            for key in sorted(required):
                for value in (None, 0, -0.5, False, True, "3"):
                    evidence = self.evidence(name)
                    if value is None:
                        del evidence["facts"][key]
                    else:
                        evidence["facts"][key] = value
                    with self.subTest(name=name, key=key, value=value), self.assertRaisesRegex(ValueError, key):
                        driver.check_evidence(name, "go1.27.4", evidence)

    def test_a_single_datagram_is_not_a_marked_group(self):
        for name, key in (
            ("shutdown-join", "marked_group_datagrams"),
            ("request-contention", "marked_group_datagrams"),
            ("request-contention", "pressure_marked_group_datagrams"),
        ):
            evidence = self.evidence(name)
            evidence["facts"][key] = 1
            with self.subTest(name=name, key=key), self.assertRaisesRegex(ValueError, key):
                driver.check_evidence(name, "go1.27.4", evidence)

    def test_witness_fact_specs_cover_every_declared_witness_key(self):
        declared = {key for spec in driver.CLASSES.values() for key in spec.get("witness", ())}
        self.assertEqual(set(driver.WITNESS_FACT_SPECS), declared)

    def test_integer_witness_counts_reject_floats_and_invalid_values(self):
        cases = (
            ("shutdown-join", "marked_group_datagrams", 1),
            ("shutdown-join", "marked_witnessed", 0),
            ("request-contention", "marked_group_datagrams", 1),
            ("request-contention", "marked_witnessed", 0),
            ("request-contention", "pressure_marked_group_datagrams", 1),
            ("request-contention", "pressure_marked_witnessed", 0),
        )
        for name, key, floor in cases:
            valid = self.evidence(name)
            valid["facts"][key] = floor + 1
            driver.check_evidence(name, "go1.27.4", valid)
            bad_values = (
                1.5,
                0.5,
                2.5,
                2.0,
                1.0,
                float(floor + 1),
                True,
                False,
                float("nan"),
                float("inf"),
                float("-inf"),
                "2",
                None,
                floor,
                floor - 1,
            )
            for bad in bad_values:
                evidence = self.evidence(name)
                if bad is None:
                    del evidence["facts"][key]
                else:
                    evidence["facts"][key] = bad
                with self.subTest(name=name, key=key, bad=bad), self.assertRaisesRegex(ValueError, key):
                    driver.check_evidence(name, "go1.27.4", evidence)

    def test_active_close_duration_accepts_positive_int_and_float_and_rejects_invalid(self):
        for good in (1, 2, 0.5, 1.5, 2.0):
            evidence = self.evidence("shutdown-join")
            evidence["facts"]["active_close_return_after_close_ms"] = good
            with self.subTest(good=good):
                driver.check_evidence("shutdown-join", "go1.27.4", evidence)
        for bad in (0, 0.0, -0.5, -1, True, False, float("nan"), float("inf"), float("-inf"), "3", None):
            evidence = self.evidence("shutdown-join")
            if bad is None:
                del evidence["facts"]["active_close_return_after_close_ms"]
            else:
                evidence["facts"]["active_close_return_after_close_ms"] = bad
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "active_close_return_after_close_ms"):
                driver.check_evidence("shutdown-join", "go1.27.4", evidence)

    def test_unchanged_classes_need_no_witness(self):
        for name in ("expired-before-dispatch", "eagain-to-deadline", "retry-fallback", "queued-expiry"):
            self.assertNotIn("witness", driver.CLASSES[name])
            driver.check_evidence(name, "go1.27.4", self.evidence(name, facts={}))

    def test_join_stays_out_of_the_timing_tolerance(self):
        evidence = self.evidence("shutdown-join")
        evidence["facts"] |= {"client_join_ms": 80.0, "server_join_ms": 90.0}
        driver.check_evidence("shutdown-join", "go1.27.4", evidence)


class AccountingTests(unittest.TestCase):
    def instances(self, profile="full"):
        return [(go, name) for go in driver.GO_VERSIONS for name in driver.PROFILES[profile]]

    def test_twelve_fixed_instances(self):
        self.assertEqual(len(self.instances()), 12)
        self.assertEqual(driver.PROFILES["full"], tuple(driver.CLASSES))
        driver.check_accounting(self.instances())
        driver.check_accounting(self.instances(), "full")

    def test_missing_or_duplicate_instance_fails(self):
        instances = self.instances()
        for bad in (instances[1:], instances + instances[:1], []):
            with self.subTest(count=len(bad)), self.assertRaisesRegex(ValueError, "instances"):
                driver.check_accounting(bad)

    def test_writer_yield_profile_is_four_fixed_instances(self):
        self.assertEqual(set(driver.PROFILES["writer-yield"]), {"request-contention", "shutdown-join"})
        instances = self.instances("writer-yield")
        self.assertEqual(len(instances), 4)
        driver.check_accounting(instances, "writer-yield")
        extra = instances + [("go1.27.4", "queued-expiry")]
        for bad in (instances[1:], instances + instances[:1], extra, [], self.instances()):
            with self.subTest(count=len(bad)), self.assertRaisesRegex(ValueError, "writer-yield instances"):
                driver.check_accounting(bad, "writer-yield")

    def test_partial_profile_cannot_claim_full_qualification(self):
        with self.assertRaisesRegex(ValueError, "instances"):
            driver.check_accounting(self.instances("writer-yield"))
        self.assertEqual(
            driver.status_for("full", arch="amd64"),
            {"profile": "full", "arch": "amd64", "instances": 12, "status": "pass", "full_qualification": True},
        )
        self.assertEqual(
            driver.status_for("writer-yield", arch="arm64"),
            {"profile": "writer-yield", "arch": "arm64", "instances": 4, "status": "pass", "full_qualification": False},
        )
        with self.assertRaisesRegex(ValueError, "unsupported arch"):
            driver.status_for("full", arch="riscv64")

    def test_unknown_profile_fails(self):
        with self.assertRaises(KeyError):
            driver.check_accounting([], "contention-only")


class CommandTests(unittest.TestCase):
    def test_injection_rules(self):
        eagain = " ".join(driver.command_for("eagain-to-deadline", "bin", "trace"))
        self.assertIn("--seccomp-bpf", eagain)
        self.assertIn("inject=sendmsg:error=EAGAIN ", eagain + " ")
        retry = " ".join(driver.command_for("retry-fallback", "bin", "trace"))
        self.assertIn("inject=sendmsg:error=EAGAIN:when=2+", retry)
        self.assertIn("unshare -n", retry)
        self.assertIn("meta l4proto udp drop", retry)

    def test_uninstrumented_classes_have_no_tracer(self):
        for name in ("expired-before-dispatch", "shutdown-join", "request-contention"):
            command = driver.command_for(name, "bin", "trace")
            self.assertNotIn("strace", " ".join(command))
            self.assertEqual(command[0], "bin")

    def test_namespaced_class_passes_evidence_through_sudo(self):
        command = driver.with_evidence(driver.command_for("retry-fallback", "bin", "trace"), "out.json")
        self.assertEqual(command[:4], ["sudo", "-n", "env", "NATIVE_QUAL_EVIDENCE=out.json"])
        self.assertEqual(command[4:6], ["unshare", "-n"])
        plain = driver.command_for("queued-expiry", "bin", "trace")
        self.assertEqual(driver.with_evidence(plain, "out.json"), plain)

    def test_selector_names_exactly_one_class(self):
        self.assertIn("-test.run=^TestNativeQualification$/^queued-expiry$", driver.command_for("queued-expiry", "bin", "trace"))

    def test_missing_prerequisite_fails_before_execution(self):
        with self.assertRaisesRegex(ValueError, "Linux amd64 or arm64"):
            driver.check_prerequisites("darwin", "arm64", lambda _: "/bin/x")
        with self.assertRaisesRegex(ValueError, "Linux amd64 or arm64"):
            driver.check_prerequisites("linux", "riscv64", lambda _: "/bin/x")
        with self.assertRaisesRegex(ValueError, "Linux amd64 or arm64"):
            driver.check_prerequisites("linux", "*", lambda _: "/bin/x")
        with self.assertRaisesRegex(ValueError, "strace"):
            driver.check_prerequisites("linux", "x86_64", lambda tool: None if tool == "strace" else "/bin/x")

    def test_explicit_arch_enum_and_host_target_identity(self):
        self.assertEqual(driver.check_prerequisites("linux", "x86_64", lambda _: "/bin/x"), "amd64")
        # arm64 requires --toolchain-prefix (no PATH fallback)
        with self.assertRaisesRegex(ValueError, "toolchain-prefix"):
            driver.check_prerequisites("linux", "aarch64", lambda _: "/bin/x")
        with self.assertRaisesRegex(ValueError, "host arch"):
            driver.check_prerequisites("linux", "x86_64", lambda _: "/bin/x", arch="arm64")
        with self.assertRaisesRegex(ValueError, "host arch"):
            driver.check_prerequisites("linux", "aarch64", lambda _: "/bin/x", arch="amd64")
        with self.assertRaisesRegex(ValueError, "unsupported arch"):
            driver.check_prerequisites("linux", "aarch64", lambda _: "/bin/x", arch="riscv64")

    def test_prepared_toolchain_prefix_does_not_require_go_on_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp)
            for ver in driver.GO_VERSIONS:
                go_bin = prefix / ver / "bin" / "go"
                go_bin.parent.mkdir(parents=True)
                go_bin.write_text("#!/bin/sh\n")
                go_bin.chmod(0o755)
            no_go = lambda tool: None if tool == "go" else f"/usr/bin/{tool}"
            # Non-A0 prefix is rejected for arm64 before building.
            with self.assertRaisesRegex(ValueError, "A0 toolchain prefix"):
                driver.check_prerequisites("linux", "aarch64", no_go, arch="arm64", toolchain_prefix=prefix)
            with mock.patch.object(driver, "A0_ARM64_TOOLCHAIN_PREFIX", prefix.resolve()):
                self.assertEqual(
                    driver.check_prerequisites("linux", "aarch64", no_go, arch="arm64", toolchain_prefix=prefix),
                    "arm64",
                )
                self.assertEqual(
                    driver.check_prerequisites("linux", "arm64", no_go, arch="arm64", toolchain_prefix=prefix),
                    "arm64",
                )
                # build-only mode needs only the prepared toolchains, not runtime tracing/netns tools.
                self.assertEqual(
                    driver.check_prerequisites(
                        "linux", "aarch64", lambda _: None, arch="arm64", toolchain_prefix=prefix, require_runtime_tools=False
                    ),
                    "arm64",
                )
            # Redirected symlink pin directory fails during prerequisites.
            real_pin = Path(tmp) / "elsewhere"
            (real_pin / "bin").mkdir(parents=True)
            (real_pin / "bin" / "go").write_text("#!/bin/sh\n")
            (real_pin / "bin" / "go").chmod(0o755)
            symlink_prefix = Path(tmp) / "sym-prefix"
            symlink_prefix.mkdir()
            (symlink_prefix / driver.GO_VERSIONS[0]).symlink_to(real_pin)
            for ver in driver.GO_VERSIONS[1:]:
                go_bin = symlink_prefix / ver / "bin" / "go"
                go_bin.parent.mkdir(parents=True)
                go_bin.write_text("#!/bin/sh\n")
                go_bin.chmod(0o755)
            with mock.patch.object(driver, "A0_ARM64_TOOLCHAIN_PREFIX", symlink_prefix.resolve()):
                with self.assertRaisesRegex(ValueError, "redirected"):
                    driver.check_prerequisites("linux", "aarch64", no_go, arch="arm64", toolchain_prefix=symlink_prefix)
            # Removing one prepared pin must fail.
            (prefix / driver.GO_VERSIONS[1] / "bin" / "go").unlink()
            with mock.patch.object(driver, "A0_ARM64_TOOLCHAIN_PREFIX", prefix.resolve()):
                with self.assertRaisesRegex(ValueError, driver.GO_VERSIONS[1]):
                    driver.check_prerequisites("linux", "aarch64", no_go, arch="arm64", toolchain_prefix=prefix)


def make_elf(e_machine, ei_class=2, ei_data=1, magic=b"\x7fELF"):
    return struct.pack("<4sBB10xHH", magic, ei_class, ei_data, 2, e_machine) + b"\x00" * 44


class BuildAttributionTests(unittest.TestCase):
    def make_toolchain(self, root, go, arch):
        goroot = root / go
        go_bin = goroot / "bin" / "go"
        compile_bin = goroot / "pkg" / "tool" / f"linux_{arch}" / "compile"
        poll_src = goroot / "src" / "internal" / "poll" / "fd_unix.go"
        for path, body in (
            (go_bin, f"#!/bin/sh\n# {go}\n".encode()),
            (compile_bin, f"compile-{go}-{arch}".encode()),
            (poll_src, f"package poll // {go}\n".encode()),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
        go_bin.chmod(0o755)
        digests = {
            "go_bin_sha256": hashlib.sha256(go_bin.read_bytes()).hexdigest(),
            "compile_sha256": hashlib.sha256(compile_bin.read_bytes()).hexdigest(),
            "internal/poll/fd_unix.go": hashlib.sha256(poll_src.read_bytes()).hexdigest(),
        }
        return goroot, go_bin, compile_bin, poll_src, digests

    def make_runner(self, env_report, binary_bytes, version_m, list_output="Kernel Version: 6.8\n\nTestNativeQualification\n"):
        calls = []

        def runner(*command, env=None, cwd=None):
            calls.append((command, env, cwd))
            if len(command) >= 3 and command[1:3] == ("env", "-json"):
                return json.dumps(env_report)
            if len(command) >= 3 and command[1:3] == ("test", "-c"):
                out_path = Path(command[command.index("-o") + 1])
                out_path.write_bytes(binary_bytes)
                return ""
            if len(command) >= 3 and command[1:3] == ("version", "-m"):
                return version_m
            if len(command) == 2 and command[1] == "-test.list=^TestNativeQualification$":
                return list_output
            raise AssertionError(f"unexpected command: {command}")

        return calls, runner

    def test_prepared_arm64_build_binds_goroot_poller_compiler_and_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "toolchains"
            output = root / "out"
            output.mkdir()
            goroot, go_bin, compile_bin, poll_src, digests = self.make_toolchain(prefix, "go1.26.11", "arm64")
            binary_bytes = make_elf(183)
            version_m = (
                f"{output / 'go1.26.11.test'}: go1.26.11\n"
                "\tbuild\t-tags=nativequal\n"
                "\tbuild\tGOOS=linux\n"
                "\tbuild\tGOARCH=arm64\n"
                "\tbuild\tGOARM64=v8.0\n"
            )
            calls, runner = self.make_runner(
                {
                    "GOVERSION": "go1.26.11",
                    "GOROOT": str(goroot.resolve()),
                    "GOOS": "linux",
                    "GOARCH": "arm64",
                    "GOTOOLCHAIN": "local",
                },
                binary_bytes,
                version_m,
            )
            with (
                mock.patch.object(driver, "A0_ARM64_TOOLCHAIN_PREFIX", prefix.resolve()),
                mock.patch.dict(driver.A0_ARM64_TOOLCHAIN_DIGESTS, {"go1.26.11": digests}),
            ):
                binary, meta = driver.build("go1.26.11", output, arch="arm64", toolchain_prefix=prefix, runner=runner)
            self.assertEqual(binary, (output / "go1.26.11.test").resolve())
            self.assertEqual(calls[0][0][0], str(go_bin.resolve()))
            self.assertEqual(calls[0][1]["GOTOOLCHAIN"], "local")
            self.assertEqual(calls[1][2], driver.REPO_ROOT)
            self.assertEqual(meta["go"], "go1.26.11")
            self.assertEqual(meta["goos"], "linux")
            self.assertEqual(meta["goarch"], "arm64")
            self.assertEqual(meta["gotoolchain"], "local")
            self.assertEqual(meta["goroot"], str(goroot.resolve()))
            self.assertEqual(meta["elf_machine"], 183)
            self.assertEqual(meta["internal/poll/fd_unix.go"], hashlib.sha256(poll_src.read_bytes()).hexdigest())
            self.assertEqual(meta["go_bin_sha256"], hashlib.sha256(go_bin.read_bytes()).hexdigest())
            self.assertEqual(meta["compile_sha256"], hashlib.sha256(compile_bin.read_bytes()).hexdigest())
            self.assertEqual(meta["test_binary_sha256"], hashlib.sha256(binary_bytes).hexdigest())

    def test_amd64_path_selection_still_builds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            goroot, _, _, _, _ = self.make_toolchain(root / "cache", "go1.26.11", "amd64")
            output = root / "out"
            output.mkdir()
            version_m = "bin: go1.26.11\n\tbuild\t-tags=nativequal\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=amd64\n"
            calls, runner = self.make_runner(
                {
                    "GOVERSION": "go1.26.11",
                    "GOROOT": str(goroot.resolve()),
                    "GOOS": "linux",
                    "GOARCH": "amd64",
                    "GOTOOLCHAIN": "go1.26.11",
                },
                make_elf(62),
                version_m,
            )
            binary, meta = driver.build("go1.26.11", output, arch="amd64", runner=runner)
            self.assertEqual(calls[0][0][0], "go")
            self.assertEqual(calls[0][1]["GOTOOLCHAIN"], "go1.26.11")
            self.assertEqual(meta["goarch"], "amd64")
            self.assertEqual(meta["elf_machine"], 62)
            self.assertEqual(binary, (output / "go1.26.11.test").resolve())

    def test_arm64_a0_digest_mismatch_fails_before_compilation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "toolchains"
            output = root / "out"
            output.mkdir()
            goroot, _, _, _, _ = self.make_toolchain(prefix, "go1.26.11", "arm64")
            version_m = "bin: go1.26.11\n\tbuild\t-tags=nativequal\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=arm64\n"
            calls, runner = self.make_runner(
                {
                    "GOVERSION": "go1.26.11",
                    "GOROOT": str(goroot.resolve()),
                    "GOOS": "linux",
                    "GOARCH": "arm64",
                    "GOTOOLCHAIN": "local",
                },
                make_elf(183),
                version_m,
            )
            # Without patching A0 digests, synthetic files must fail before `go test -c`.
            with mock.patch.object(driver, "A0_ARM64_TOOLCHAIN_PREFIX", prefix.resolve()):
                with self.assertRaisesRegex(ValueError, "digest mismatch against A0"):
                    driver.build("go1.26.11", output, arch="arm64", toolchain_prefix=prefix, runner=runner)
            self.assertEqual(len(calls), 1, "go test -c must not run after digest mismatch")
            self.assertEqual(calls[0][0][1:3], ("env", "-json"))

    def test_build_from_subdirectory_uses_repo_root_and_checks_fixture_listing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "toolchains"
            goroot, _, _, _, digests = self.make_toolchain(prefix, "go1.27.4", "arm64")
            version_m = "bin: go1.27.4\n\tbuild\t-tags=nativequal\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=arm64\n"
            env_report = {
                "GOVERSION": "go1.27.4",
                "GOROOT": str(goroot.resolve()),
                "GOOS": "linux",
                "GOARCH": "arm64",
                "GOTOOLCHAIN": "local",
            }
            orig_cwd = os.getcwd()
            try:
                os.chdir(driver.REPO_ROOT / "http3")
                rel_out = Path(tmp) / "rel-out"
                rel_out.mkdir()
                rel_arg = Path(os.path.relpath(rel_out))
                calls, runner = self.make_runner(env_report, make_elf(183), version_m)
                with (
                    mock.patch.object(driver, "A0_ARM64_TOOLCHAIN_PREFIX", prefix.resolve()),
                    mock.patch.dict(driver.A0_ARM64_TOOLCHAIN_DIGESTS, {"go1.27.4": digests}),
                ):
                    binary, _ = driver.build("go1.27.4", rel_arg, arch="arm64", toolchain_prefix=prefix, runner=runner)
                self.assertEqual(binary, (rel_out / "go1.27.4.test").resolve())
                self.assertEqual(calls[1][2], driver.REPO_ROOT)
                # Binary built without TestNativeQualification (e.g. wrong package) must fail.
                _, bad_runner = self.make_runner(env_report, make_elf(183), version_m, list_output="")
                with (
                    mock.patch.object(driver, "A0_ARM64_TOOLCHAIN_PREFIX", prefix.resolve()),
                    mock.patch.dict(driver.A0_ARM64_TOOLCHAIN_DIGESTS, {"go1.27.4": digests}),
                ):
                    with self.assertRaisesRegex(ValueError, "TestNativeQualification"):
                        driver.build("go1.27.4", rel_arg, arch="arm64", toolchain_prefix=prefix, runner=bad_runner)
            finally:
                os.chdir(orig_cwd)

    def test_mismatched_goroot_goversion_goarch_or_gotoolchain_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "toolchains"
            output = root / "out"
            output.mkdir()
            goroot, _, _, _, digests = self.make_toolchain(prefix, "go1.26.11", "arm64")
            base_env = {
                "GOVERSION": "go1.26.11",
                "GOROOT": str(goroot.resolve()),
                "GOOS": "linux",
                "GOARCH": "arm64",
                "GOTOOLCHAIN": "local",
            }
            valid_version_m = "bin: go1.26.11\n\tbuild\t-tags=nativequal\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=arm64\n"
            for field, bad_value, pattern in (
                ("GOROOT", "/usr/local/go", "GOROOT"),
                ("GOVERSION", "go1.27.0", "requested go1.26.11"),
                ("GOARCH", "amd64", "GOARCH"),
                ("GOOS", "darwin", "GOOS"),
                ("GOTOOLCHAIN", "auto", "GOTOOLCHAIN"),
            ):
                with self.subTest(field=field):
                    _, runner = self.make_runner(base_env | {field: bad_value}, make_elf(183), valid_version_m)
                    with (
                        mock.patch.object(driver, "A0_ARM64_TOOLCHAIN_PREFIX", prefix.resolve()),
                        mock.patch.dict(driver.A0_ARM64_TOOLCHAIN_DIGESTS, {"go1.26.11": digests}),
                    ):
                        with self.assertRaisesRegex(ValueError, pattern):
                            driver.build("go1.26.11", output, arch="arm64", toolchain_prefix=prefix, runner=runner)

    def test_wrong_elf_or_version_m_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "toolchains"
            output = root / "out"
            output.mkdir()
            goroot, _, _, _, digests = self.make_toolchain(prefix, "go1.27.4", "arm64")
            base_env = {
                "GOVERSION": "go1.27.4",
                "GOROOT": str(goroot.resolve()),
                "GOOS": "linux",
                "GOARCH": "arm64",
                "GOTOOLCHAIN": "local",
            }
            valid_version_m = "bin: go1.27.4\n\tbuild\t-tags=nativequal\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=arm64\n"
            with (
                mock.patch.object(driver, "A0_ARM64_TOOLCHAIN_PREFIX", prefix.resolve()),
                mock.patch.dict(driver.A0_ARM64_TOOLCHAIN_DIGESTS, {"go1.27.4": digests}),
            ):
                # Wrong ELF machine (amd64=62 on arm64 build)
                _, runner = self.make_runner(base_env, make_elf(62), valid_version_m)
                with self.assertRaisesRegex(ValueError, "ELF"):
                    driver.build("go1.27.4", output, arch="arm64", toolchain_prefix=prefix, runner=runner)
                # Big-endian ELF rejected
                _, runner = self.make_runner(base_env, make_elf(183, ei_data=2), valid_version_m)
                with self.assertRaisesRegex(ValueError, "ELF"):
                    driver.build("go1.27.4", output, arch="arm64", toolchain_prefix=prefix, runner=runner)
                # Wrong go version -m metadata
                for bad_vm, pattern in (
                    ("bin: go1.27.0\n\tbuild\t-tags=nativequal\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=arm64\n", "go version -m"),
                    ("bin: go1.27.4\n\tbuild\t-tags=nativequal\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=amd64\n", "GOARCH"),
                    ("bin: go1.27.4\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=arm64\n", "nativequal"),
                ):
                    with self.subTest(bad_vm=bad_vm):
                        _, runner = self.make_runner(base_env, make_elf(183), bad_vm)
                        with self.assertRaisesRegex(ValueError, pattern):
                            driver.build("go1.27.4", output, arch="arm64", toolchain_prefix=prefix, runner=runner)


class CleanupAndReadbackTests(unittest.TestCase):
    def sample_toolchain(self, go, arch="arm64", prefix=None):
        prefix_str = str(driver.A0_ARM64_TOOLCHAIN_PREFIX if prefix is None and arch == "arm64" else (prefix or "/opt/toolchains"))
        digests = (
            driver.A0_ARM64_TOOLCHAIN_DIGESTS[go]
            if arch == "arm64"
            else {
                "go_bin_sha256": "a" * 64,
                "compile_sha256": "b" * 64,
                "internal/poll/fd_unix.go": "c" * 64,
            }
        )
        return {
            "go": go,
            "goos": "linux",
            "goarch": arch,
            "gotoolchain": "local",
            "goroot": f"{prefix_str}/{go}",
            "go_bin": f"{prefix_str}/{go}/bin/go",
            **digests,
            "test_binary": f"/tmp/out/{go}.test",
            "test_binary_sha256": "d" * 64,
            "elf_machine": driver.SUPPORTED_ARCHES[arch]["elf_machine"],
        }

    def sample_results(self, profile="full", arch="arm64", mode="run", host_machine=None, prefix=None):
        prefix_str = str(driver.A0_ARM64_TOOLCHAIN_PREFIX if prefix is None and arch == "arm64" else (prefix or "/opt/toolchains"))
        toolchains = {go: self.sample_toolchain(go, arch, prefix=prefix_str) for go in driver.GO_VERSIONS}
        if host_machine is None:
            host_machine = "aarch64" if arch == "arm64" else "x86_64"
        if mode == "build-only":
            return {
                "candidate": "deadbeef",
                "mode": "build-only",
                "profile": profile,
                "goos": "linux",
                "arch": arch,
                "host_machine": host_machine,
                "toolchain_prefix": prefix_str,
                "toolchains": toolchains,
                "instances": [],
                "status": driver.build_only_status(profile, arch=arch),
            }
        instances = [
            {"go": go, "class": name, "arch": arch, "exit": 0, "failure": None}
            for go in driver.GO_VERSIONS
            for name in driver.PROFILES[profile]
        ]
        return {
            "candidate": "deadbeef",
            "mode": "run",
            "profile": profile,
            "goos": "linux",
            "arch": arch,
            "host_machine": host_machine,
            "toolchain_prefix": prefix_str,
            "toolchains": toolchains,
            "instances": instances,
            "status": driver.status_for(profile, arch=arch),
        }

    def test_timeout_kills_process_group_and_records_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            sleep_cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
            with (
                mock.patch.object(driver, "command_for", return_value=sleep_cmd),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
            ):
                record, failure = driver.run_instance(
                    "go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64", timeout=0.1
                )
            self.assertIsNotNone(failure)
            self.assertIn("timeout", failure)
            self.assertEqual(record["go"], "go1.26.11")
            self.assertEqual(record["class"], "expired-before-dispatch")
            self.assertTrue((out / "go1.26.11" / "expired-before-dispatch" / "test.log").exists())

    def test_drop_udp_cleanup_error_fails_instance(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            pass_script = (
                "import json, os, pathlib, sys; "
                "pathlib.Path(os.environ['NATIVE_QUAL_EVIDENCE']).write_text(json.dumps({"
                "'class': 'retry-fallback', 'go': 'go1.26.11', 'goos': 'linux', 'goarch': 'arm64', "
                "'traversal': True, 'timing_ms': {'injected_retry_return': 1.0, 'injected_fallback_return': 1.0}, 'facts': {}})); "
                "pathlib.Path(sys.argv[1]).write_text("
                "'100 sendmsg(7, {}, 0) = -1 EPERM (Operation not permitted)\\n"
                "100 sendmsg(7, {}, 0) = -1 EAGAIN (Resource temporarily unavailable) (INJECTED)\\n"
                "100 sendmsg(7, {}, 0) = -1 EAGAIN (Resource temporarily unavailable) (INJECTED)\\n'); "
                "print('--- PASS: TestNativeQualification/retry-fallback (0.01s)')"
            )
            trace_file = out / "go1.26.11" / "retry-fallback" / "strace.log"
            cmd = [sys.executable, "-c", pass_script, str(trace_file)]
            with (
                mock.patch.object(driver, "command_for", return_value=cmd),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver, "capture", side_effect=subprocess.CalledProcessError(1, ["sudo", "-n", "chown"])),
            ):
                record, failure = driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64")
            self.assertIsNotNone(failure)
            self.assertIn("cleanup", failure)
            self.assertIn("cleanup_error", record)

    def test_malformed_evidence_json_returns_instance_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            bad_json_script = (
                "import os, pathlib; "
                "pathlib.Path(os.environ['NATIVE_QUAL_EVIDENCE']).write_text('{not-json'); "
                "print('--- PASS: TestNativeQualification/expired-before-dispatch (0.01s)')"
            )
            with (
                mock.patch.object(driver, "command_for", return_value=[sys.executable, "-c", bad_json_script]),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
            ):
                _, failure = driver.run_instance("go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64")
            self.assertIsNotNone(failure)

    def test_check_results_validates_run_and_build_only_readback(self):
        driver.check_results(self.sample_results("full", "arm64", "run", host_machine="aarch64"))
        driver.check_results(self.sample_results("full", "arm64", "run", host_machine="arm64"))
        driver.check_results(self.sample_results("writer-yield", "amd64", "run", host_machine="x86_64"))
        driver.check_results(self.sample_results("writer-yield", "amd64", "run", host_machine="amd64"))
        driver.check_results(self.sample_results("full", "arm64", "build-only"))

        # C-002: missing or contradictory host_machine fails in both run and build-only modes
        for mode in ("run", "build-only"):
            missing_host = self.sample_results("full", "arm64", mode)
            del missing_host["host_machine"]
            with self.subTest(mode=mode, case="missing_host"), self.assertRaisesRegex(ValueError, "host_machine"):
                driver.check_results(missing_host)
            wrong_host = self.sample_results("full", "arm64", mode, host_machine="x86_64")
            with self.subTest(mode=mode, case="wrong_host"), self.assertRaisesRegex(ValueError, "host_machine"):
                driver.check_results(wrong_host)
            wrong_amd64 = self.sample_results("full", "amd64", mode, host_machine="aarch64")
            with self.subTest(mode=mode, case="wrong_amd64"), self.assertRaisesRegex(ValueError, "host_machine"):
                driver.check_results(wrong_amd64)

        # C-010: missing mode, missing/empty candidate, and wrong status JSON types fail
        missing_mode = self.sample_results("full", "arm64", "run")
        del missing_mode["mode"]
        with self.assertRaisesRegex(ValueError, "mode"):
            driver.check_results(missing_mode)

        for bad_cand in (None, "", "   "):
            bad = self.sample_results("full", "arm64", "build-only")
            if bad_cand is None:
                del bad["candidate"]
            else:
                bad["candidate"] = bad_cand
            with self.subTest(bad_cand=bad_cand), self.assertRaisesRegex(ValueError, "candidate"):
                driver.check_results(bad)

        bad_bool_status = self.sample_results("full", "arm64", "run")
        bad_bool_status["status"]["full_qualification"] = 1
        with self.assertRaisesRegex(ValueError, "full_qualification"):
            driver.check_results(bad_bool_status)

        bad_float_status = self.sample_results("full", "arm64", "build-only")
        bad_float_status["status"]["instances"] = 0.0
        with self.assertRaisesRegex(ValueError, "instances"):
            driver.check_results(bad_float_status)

        # C-003: boolean exit, absent failure key, and populated cleanup_error fail independently
        bool_exit = self.sample_results("writer-yield", "arm64", "run")
        bool_exit["instances"][0]["exit"] = False
        with self.assertRaisesRegex(ValueError, "exit"):
            driver.check_results(bool_exit)

        missing_failure = self.sample_results("writer-yield", "arm64", "run")
        del missing_failure["instances"][0]["failure"]
        with self.assertRaisesRegex(ValueError, "failed or incomplete"):
            driver.check_results(missing_failure)

        with_cleanup_err = self.sample_results("writer-yield", "arm64", "run")
        with_cleanup_err["instances"][0]["cleanup_error"] = "chown failed"
        with self.assertRaisesRegex(ValueError, "cleanup_error"):
            driver.check_results(with_cleanup_err)

        null_cleanup_err = self.sample_results("writer-yield", "arm64", "run")
        null_cleanup_err["instances"][0]["cleanup_error"] = None
        with self.assertRaisesRegex(ValueError, "cleanup_error"):
            driver.check_results(null_cleanup_err)

        # C-009: arm64 readback rejects synthetic 64-zero poller digest, missing prefix, and non-A0 prefix
        bad_poller = self.sample_results("full", "arm64", "build-only")
        bad_poller["toolchains"]["go1.26.11"]["internal/poll/fd_unix.go"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "digest mismatch against A0"):
            driver.check_results(bad_poller)

        missing_prefix = self.sample_results("full", "arm64", "build-only")
        missing_prefix["toolchain_prefix"] = None
        with self.assertRaisesRegex(ValueError, "toolchain_prefix"):
            driver.check_results(missing_prefix)

        non_a0_prefix = self.sample_results("full", "arm64", "build-only", prefix="/opt/toolchains")
        with self.assertRaisesRegex(ValueError, "A0 toolchain_prefix"):
            driver.check_results(non_a0_prefix)

        # build-only cannot claim full qualification or executed qualification
        bad_bo = self.sample_results("full", "arm64", "build-only")
        bad_bo["status"]["full_qualification"] = True
        with self.assertRaisesRegex(ValueError, "build-only"):
            driver.check_results(bad_bo)

        # mismatched toolchain arch fails readback
        bad_tc = self.sample_results("full", "arm64", "build-only")
        bad_tc["toolchains"]["go1.26.11"]["goarch"] = "amd64"
        with self.assertRaisesRegex(ValueError, "goarch"):
            driver.check_results(bad_tc)

        # failed instance in run fails readback
        bad_run = self.sample_results("writer-yield", "arm64", "run")
        bad_run["instances"][0]["failure"] = "exit 1"
        with self.assertRaisesRegex(ValueError, "failed"):
            driver.check_results(bad_run)

        # missing toolchain pin fails readback
        missing_tc = self.sample_results("full", "arm64", "build-only")
        del missing_tc["toolchains"]["go1.27.4"]
        with self.assertRaisesRegex(ValueError, "toolchains"):
            driver.check_results(missing_tc)

        # mismatched goroot or gotoolchain against toolchain_prefix fails readback
        bad_goroot = self.sample_results("full", "arm64", "build-only")
        bad_goroot["toolchains"]["go1.26.11"]["goroot"] = "/usr/local/go"
        with self.assertRaisesRegex(ValueError, "goroot"):
            driver.check_results(bad_goroot)

        bad_gtc = self.sample_results("full", "arm64", "build-only")
        bad_gtc["toolchains"]["go1.26.11"]["gotoolchain"] = "auto"
        with self.assertRaisesRegex(ValueError, "gotoolchain"):
            driver.check_results(bad_gtc)

        # mismatched or missing instance arch/keys raises ValueError (never KeyError)
        bad_inst_arch = self.sample_results("writer-yield", "arm64", "run")
        bad_inst_arch["instances"][0]["arch"] = "amd64"
        with self.assertRaisesRegex(ValueError, "arch"):
            driver.check_results(bad_inst_arch)

        missing_inst_key = self.sample_results("writer-yield", "arm64", "run")
        del missing_inst_key["instances"][0]["class"]
        with self.assertRaisesRegex(ValueError, "instance"):
            driver.check_results(missing_inst_key)

    def test_interrupt_terminates_and_reaps_child_before_propagating(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            real_popen = subprocess.Popen
            spawned = []

            def interrupting_popen(*args, **kwargs):
                proc = real_popen(*args, **kwargs)
                spawned.append(proc)
                orig_communicate = proc.communicate

                def fake_communicate(timeout=None):
                    if len(spawned) == 1 and timeout == 60:
                        spawned.append("interrupted")
                        raise KeyboardInterrupt()
                    return orig_communicate(timeout=timeout)

                proc.communicate = fake_communicate
                return proc

            sleep_cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
            with (
                mock.patch.object(driver, "command_for", return_value=sleep_cmd),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", side_effect=interrupting_popen),
            ):
                with self.assertRaises(KeyboardInterrupt):
                    driver.run_instance("go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64")
            child = spawned[0]
            self.assertIsNotNone(child.poll(), "child must be reaped before KeyboardInterrupt propagates")
            with self.assertRaises(ProcessLookupError):
                os.kill(child.pid, 0)

    def test_privileged_interrupt_runs_chown_and_surfaces_cleanup_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            events = []
            fake_proc = mock.MagicMock()
            fake_proc.pid = 515151
            fake_proc.returncode = None
            fake_proc.communicate.side_effect = KeyboardInterrupt()
            fake_proc.wait.return_value = -9

            ps_snapshots = ["515151 1 515151 515151 Ts\n", "515151 1 515151 515151 Z\n"]

            def record_capture(*cmd, **kwargs):
                events.append(("capture", cmd[:4], kwargs.get("timeout"), kwargs.get("start_new_session")))
                if cmd[:3] == ("sudo", "-n", "ps"):
                    return ps_snapshots.pop(0)
                if cmd[:3] == ("sudo", "-n", "chown"):
                    raise subprocess.CalledProcessError(1, list(cmd))
                return ""

            stderr_buf = io.StringIO()
            with (
                mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(driver.os, "killpg") as mock_killpg,
                mock.patch.object(driver, "capture", side_effect=record_capture),
                mock.patch.object(driver.sys, "stderr", stderr_buf),
            ):
                with self.assertRaises(KeyboardInterrupt):
                    driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64")
            mock_killpg.assert_not_called()
            self.assertEqual(events[0][1], ("sudo", "-n", "kill", "-STOP"))
            self.assertEqual(events[-1][1], ("sudo", "-n", "chown", "-R"))
            self.assertIn("cleanup error", stderr_buf.getvalue())

    def test_main_rejects_blank_candidate_before_creating_output_or_building(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "should-not-exist"
            with (
                mock.patch.object(sys, "argv", ["native_qualification.py", "--output", str(out), "--candidate", "   ", "--build-only"]),
                mock.patch.object(driver, "check_prerequisites") as mock_prereq,
                mock.patch.object(driver, "build") as mock_build,
            ):
                with self.assertRaisesRegex(ValueError, "candidate"):
                    driver.main()
            self.assertFalse(out.exists())
            mock_prereq.assert_not_called()
            mock_build.assert_not_called()

    def test_sudo_timeout_permission_error_is_recorded_as_cleanup_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            fake_proc = mock.MagicMock()
            fake_proc.pid = 424242
            fake_proc.returncode = -9
            fake_proc.communicate.side_effect = [
                subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
                ("", ""),
            ]
            with (
                mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(driver.os, "killpg") as mock_killpg,
                mock.patch.object(
                    driver,
                    "capture",
                    side_effect=subprocess.CalledProcessError(1, ["sudo", "-n", "kill"], stderr="sudo: a password is required\n"),
                ) as mock_capture,
            ):
                record, failure = driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)
            self.assertIsNotNone(failure)
            self.assertIn("timeout", failure)
            self.assertIn("cleanup", failure)
            self.assertIn("cleanup_error", record)
            mock_killpg.assert_not_called()
            kill_calls = [c for c in mock_capture.call_args_list if c.args[:3] == ("sudo", "-n", "kill")]
            chown_calls = [c for c in mock_capture.call_args_list if c.args[:3] == ("sudo", "-n", "chown")]
            self.assertGreaterEqual(len(kill_calls), 1)
            self.assertEqual(chown_calls, [], "chown must be withheld when privileged termination fails")


class SignalHandlingTests(unittest.TestCase):
    def test_sigterm_to_supervisor_terminates_child_and_grandchild(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ready_file = root / "pids.json"
            lock_file = root / "grandchild.lock"
            gc_ready = root / "gc_ready"
            done_marker = root / "returned_normally"
            driver_path = Path(__file__).with_name("native_qualification.py").resolve()
            supervisor_code = f"""
import importlib.util, json, os, pathlib, subprocess, sys, time
from unittest import mock

spec = importlib.util.spec_from_file_location("native_qualification", {str(driver_path)!r})
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)

grandchild_code = '''
import fcntl, os, pathlib, sys, time
fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
pathlib.Path(sys.argv[2]).write_text(str(os.getpid()))
time.sleep(60)
'''

child_code = f'''
import json, os, pathlib, subprocess, sys, time
ready = pathlib.Path(sys.argv[1])
lock_path = sys.argv[2]
gc_ready = pathlib.Path(sys.argv[3])
grandchild = subprocess.Popen(
    [sys.executable, "-c", {{grandchild_code!r}}, lock_path, str(gc_ready)],
    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
while not gc_ready.exists():
    time.sleep(0.01)
tmp_file = ready.with_suffix(".tmp")
tmp_file.write_text(json.dumps({{{{"child": os.getpid(), "grandchild": grandchild.pid}}}}))
os.replace(tmp_file, ready)
time.sleep(60)
'''

out = pathlib.Path({str(root / "out")!r})
out.mkdir()
fake_bin = out / "go1.26.11.test"
fake_bin.write_text("")
cmd = [sys.executable, "-c", child_code, {str(ready_file)!r}, {str(lock_file)!r}, {str(gc_ready)!r}]
with (
    mock.patch.object(driver, "command_for", return_value=cmd),
    mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
):
    driver.run_instance("go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64", timeout=30)
pathlib.Path({str(done_marker)!r}).write_text("returned")
"""
            supervisor = subprocess.Popen(
                [sys.executable, "-c", supervisor_code],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            pids = None
            try:
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    if ready_file.exists():
                        pids = json.loads(ready_file.read_text())
                        break
                    if supervisor.poll() is not None:
                        break
                    time.sleep(0.02)
                self.assertIsNotNone(pids, f"child did not become ready; supervisor={supervisor.poll()}")
                os.kill(pids["child"], 0)
                os.kill(pids["grandchild"], 0)

                # Confirm grandchild holds exclusive lock before SIGTERM.
                with lock_file.open("r+") as probe:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

                os.kill(supervisor.pid, signal.SIGTERM)
                _, stderr = supervisor.communicate(timeout=10)
                self.assertNotEqual(supervisor.returncode, 0)
                self.assertIn("KeyboardInterrupt", stderr)
                self.assertFalse(done_marker.exists(), "driver must not return normally after SIGTERM")

                # Direct child was reaped by supervisor -> immediate ProcessLookupError.
                with self.assertRaises(ProcessLookupError, msg=f"child pid {pids['child']} survived SIGTERM"):
                    os.kill(pids["child"], 0)

                # Grandchild exit releases kernel flock even if init briefly retains zombie.
                acquired = False
                lock_deadline = time.monotonic() + 2.0
                with lock_file.open("r+") as probe:
                    while time.monotonic() < lock_deadline:
                        try:
                            fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                            acquired = True
                            break
                        except BlockingIOError:
                            time.sleep(0.02)
                self.assertTrue(acquired, f"grandchild pid {pids['grandchild']} still holds lock after SIGTERM")
            finally:
                if supervisor.poll() is None:
                    supervisor.kill()
                    supervisor.communicate(timeout=5)
                if pids is not None:
                    for label in ("grandchild", "child"):
                        try:
                            os.kill(pids[label], signal.SIGKILL)
                        except ProcessLookupError:
                            pass

    def test_sigterm_during_launch_window_does_not_strand_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            real_popen = subprocess.Popen
            spawned = []
            prev_term = signal.getsignal(signal.SIGTERM)

            def popen_with_sigterm(*args, **kwargs):
                proc = real_popen(*args, **kwargs)
                spawned.append(proc)
                # Signal arrives during the launch/registration window before Popen returns.
                os.kill(os.getpid(), signal.SIGTERM)
                return proc

            sleep_cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
            with (
                mock.patch.object(driver, "command_for", return_value=sleep_cmd),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", side_effect=popen_with_sigterm),
            ):
                with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                    driver.run_instance("go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64", timeout=30)
            self.assertEqual(len(spawned), 1)
            child = spawned[0]
            self.assertIsNotNone(child.poll(), "child must be reaped after launch-window SIGTERM")
            with self.assertRaises(ProcessLookupError):
                os.kill(child.pid, 0)
            self.assertEqual(signal.getsignal(signal.SIGTERM), prev_term)

    def test_sigterm_during_timeout_teardown_completes_cleanup_before_propagating(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            real_terminate = driver.terminate_process_group
            real_popen = subprocess.Popen
            spawned = []
            events = []
            prev_term = signal.getsignal(signal.SIGTERM)

            def tracking_popen(*args, **kwargs):
                proc = real_popen(*args, **kwargs)
                spawned.append(proc)
                return proc

            def signaling_terminate(proc, *, privileged=False):
                events.append("terminate_start")
                os.kill(os.getpid(), signal.SIGTERM)
                result = real_terminate(proc, privileged=privileged)
                events.append("terminate_done")
                return result

            sleep_cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
            with (
                mock.patch.object(driver, "command_for", return_value=sleep_cmd),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", side_effect=tracking_popen),
                mock.patch.object(driver, "terminate_process_group", side_effect=signaling_terminate),
            ):
                with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                    driver.run_instance("go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64", timeout=0.1)
            self.assertEqual(events, ["terminate_start", "terminate_done"])
            child = spawned[0]
            self.assertIsNotNone(child.poll(), "child must be reaped even when SIGTERM arrives during teardown")
            with self.assertRaises(ProcessLookupError):
                os.kill(child.pid, 0)
            self.assertEqual(signal.getsignal(signal.SIGTERM), prev_term)

    def test_second_signal_during_interrupt_teardown_does_not_abort_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            real_terminate = driver.terminate_process_group
            real_popen = subprocess.Popen
            spawned = []
            events = []

            def interrupting_popen(*args, **kwargs):
                proc = real_popen(*args, **kwargs)
                spawned.append(proc)
                orig_communicate = proc.communicate

                def fake_communicate(timeout=None):
                    if len(events) == 0:
                        events.append("first_signal")
                        os.kill(os.getpid(), signal.SIGTERM)
                    return orig_communicate(timeout=timeout)

                proc.communicate = fake_communicate
                return proc

            def second_signal_terminate(proc, *, privileged=False):
                events.append("terminate_start")
                os.kill(os.getpid(), signal.SIGINT)
                result = real_terminate(proc, privileged=privileged)
                events.append("terminate_done")
                return result

            sleep_cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
            with (
                mock.patch.object(driver, "command_for", return_value=sleep_cmd),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", side_effect=interrupting_popen),
                mock.patch.object(driver, "terminate_process_group", side_effect=second_signal_terminate),
            ):
                with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                    driver.run_instance("go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64", timeout=30)
            self.assertEqual(events, ["first_signal", "terminate_start", "terminate_done"])
            child = spawned[0]
            self.assertIsNotNone(child.poll())
            with self.assertRaises(ProcessLookupError):
                os.kill(child.pid, 0)

    def test_inherited_sigterm_dispositions_restored_and_sig_ign_preserved_for_child(self):
        orig_term = signal.getsignal(signal.SIGTERM)
        custom_calls = []

        def custom_handler(signum, frame):
            custom_calls.append(signum)

        try:
            for label, disp in (("SIG_DFL", signal.SIG_DFL), ("custom", custom_handler), ("SIG_IGN", signal.SIG_IGN)):
                for mode in ("normal", "timeout", "interrupt"):
                    if disp is signal.SIG_IGN and mode == "interrupt":
                        continue  # SIG_IGN ignores SIGTERM; tested separately below
                    with self.subTest(disposition=label, mode=mode), tempfile.TemporaryDirectory() as tmp:
                        out = Path(tmp)
                        fake_bin = out / "go1.26.11.test"
                        fake_bin.write_text("")
                        signal.signal(signal.SIGTERM, disp)
                        if mode == "normal":
                            cmd = [sys.executable, "-c", "print('done')"]
                            with (
                                mock.patch.object(driver, "command_for", return_value=cmd),
                                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                            ):
                                driver.run_instance("go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64", timeout=10)
                        elif mode == "timeout":
                            cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
                            with (
                                mock.patch.object(driver, "command_for", return_value=cmd),
                                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                            ):
                                _, failure = driver.run_instance("go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64", timeout=0.1)
                            self.assertIn("timeout", failure)
                        else:
                            real_popen = subprocess.Popen

                            def sigterm_popen(*args, **kwargs):
                                proc = real_popen(*args, **kwargs)
                                orig_comm = proc.communicate
                                fired = []

                                def comm(timeout=None):
                                    if not fired:
                                        fired.append(True)
                                        os.kill(os.getpid(), signal.SIGTERM)
                                    return orig_comm(timeout=timeout)

                                proc.communicate = comm
                                return proc

                            cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
                            with (
                                mock.patch.object(driver, "command_for", return_value=cmd),
                                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                                mock.patch.object(driver.subprocess, "Popen", side_effect=sigterm_popen),
                            ):
                                with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                                    driver.run_instance("go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64", timeout=30)
                        self.assertEqual(signal.getsignal(signal.SIGTERM), disp)

            # Inherited SIG_IGN must remain ignored for both driver and child process.
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                fake_bin = out / "go1.26.11.test"
                fake_bin.write_text("")
                marker = out / "child_sig_ign.txt"
                child_script = (
                    "import pathlib, signal, sys; "
                    "pathlib.Path(sys.argv[1]).write_text(str(signal.getsignal(signal.SIGTERM) is signal.SIG_IGN))"
                )
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                real_popen = subprocess.Popen

                def send_ignored_sigterm(*args, **kwargs):
                    self.assertIs(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)
                    os.kill(os.getpid(), signal.SIGTERM)
                    return real_popen(*args, **kwargs)

                with (
                    mock.patch.object(driver, "command_for", return_value=[sys.executable, "-c", child_script, str(marker)]),
                    mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                    mock.patch.object(driver.subprocess, "Popen", side_effect=send_ignored_sigterm),
                ):
                    driver.run_instance("go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64", timeout=10)
                self.assertEqual(marker.read_text(), "True")
                self.assertIs(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)
        finally:
            signal.signal(signal.SIGTERM, orig_term)


class PrivilegedProcessDiscoveryTests(unittest.TestCase):
    def test_parse_process_table_parses_valid_rows_and_rejects_malformed(self):
        rows = driver.parse_process_table(
            "  100   50  100  100 Ss\n"
            "  101  100  101  101 Ss\n"
            "  102  101  102  101 Sl+\n"
            "\n"
        )
        self.assertEqual(
            rows,
            {
                100: (50, 100, 100, "Ss"),
                101: (100, 101, 101, "Ss"),
                102: (101, 102, 101, "Sl+"),
            },
        )
        self.assertEqual(driver.parse_process_table(""), {})
        for bad in ("100 50 100", "abc 50 100 100 S", "100 50 100 100"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                driver.parse_process_table(bad)

    def test_collect_owned_processes_discovers_use_pty_sessions_deepest_first(self):
        # Models Ubuntu sudo Defaults use_pty:
        # driver(50, pgid=50, sid=50) -> sudo(100, pgid=100, sid=100)
        # -> monitor(101, pgid=101, sid=101) -> strace(102, pgid=102, sid=101) -> test(103, pgid=102, sid=101)
        # plus unrelated process(200, pgid=50, sid=50) and zombie descendant(104, stat=Z+).
        rows = {
            1: (0, 1, 1, "Ss"),
            50: (1, 50, 50, "Ss"),
            200: (50, 50, 50, "R+"),
            100: (50, 100, 100, "Ss"),
            101: (100, 101, 101, "Ss"),
            102: (101, 102, 101, "S+"),
            103: (102, 102, 101, "Sl+"),
            104: (102, 102, 101, "Z+"),
            999: (1, 999, 999, "Ss"),
        }
        live_desc, desc_pgids, unscoped, root_alive, owned_pgids, owned_sids = driver.collect_owned_processes(
            100, rows, exclude_pids={50}, exclude_pgids={50}, exclude_sids={50}
        )
        self.assertEqual(live_desc, [101, 102, 103])
        self.assertEqual(desc_pgids, [102, 101])  # deepest child workload PGID before monitor PGID
        self.assertEqual(unscoped, [])
        self.assertTrue(root_alive)
        self.assertEqual(owned_pgids, {100, 101, 102})
        self.assertEqual(owned_sids, {100, 101})

    def test_collect_owned_processes_tracks_reparented_descendants_after_sudo_exits(self):
        # After sudo(100) becomes zombie and monitor(101) exits, reparented strace(102)
        # has ppid=1 but remains in tracked sid=101 / pgid=102.
        rows = {
            100: (50, 100, 100, "Z"),
            102: (1, 102, 101, "D"),
            999: (1, 999, 999, "Ss"),
        }
        live_desc, desc_pgids, unscoped, root_alive, owned_pgids, owned_sids = driver.collect_owned_processes(
            100,
            rows,
            tracked_pgids={100, 101, 102},
            tracked_sids={100, 101},
            exclude_pids={50},
            exclude_pgids={50},
            exclude_sids={50},
        )
        self.assertEqual(live_desc, [102])
        self.assertEqual(desc_pgids, [102])
        self.assertEqual(unscoped, [])
        self.assertFalse(root_alive)
        self.assertIn(102, owned_pgids)
        self.assertIn(101, owned_sids)

    def test_collect_owned_processes_never_targets_driver_pgid_or_pid1(self):
        # If a descendant somehow shares excluded pgid=50, it is targeted via unscoped PID list, never -50.
        rows = {
            50: (1, 50, 50, "Ss"),
            100: (50, 100, 100, "Ss"),
            101: (100, 50, 100, "S"),
        }
        live_desc, desc_pgids, unscoped, root_alive, owned_pgids, owned_sids = driver.collect_owned_processes(
            100, rows, exclude_pids={50}, exclude_pgids={50}, exclude_sids={50}
        )
        self.assertEqual(live_desc, [101])
        self.assertEqual(desc_pgids, [])
        self.assertEqual(unscoped, [101])
        self.assertNotIn(50, owned_pgids)
        self.assertNotIn(50, owned_sids)
        self.assertTrue(root_alive)


class PrivilegedTeardownAndChownGatingTests(unittest.TestCase):
    USE_PTY_PS_ALIVE = (
        "4000 1 4000 4000 Ts\n"
        "4001 4000 4001 4001 Ss\n"
        "4002 4001 4002 4001 S+\n"
        "4003 4002 4002 4001 Sl+\n"
    )
    USE_PTY_PS_GONE = "4000 1 4000 4000 Z\n"

    def test_privileged_timeout_use_pty_targets_descendants_before_sudo_and_chown_after_reap(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            events = []
            ps_snapshots = [self.USE_PTY_PS_ALIVE, self.USE_PTY_PS_GONE]

            fake_proc = mock.MagicMock()
            fake_proc.pid = 4000
            fake_proc.returncode = -9

            def fake_communicate(timeout=None):
                if timeout == 0.1:
                    raise subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1)
                events.append(("reap", timeout))
                return ("", "")

            fake_proc.communicate.side_effect = fake_communicate

            def fake_capture(*cmd, **kwargs):
                self.assertIsNotNone(kwargs.get("timeout"), f"cleanup command missing timeout: {cmd}")
                events.append(("cmd", cmd))
                if cmd[:3] == ("sudo", "-n", "ps"):
                    return ps_snapshots.pop(0)
                return ""

            with (
                mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(driver.os, "killpg") as mock_killpg,
                mock.patch.object(driver, "capture", side_effect=fake_capture),
                mock.patch.object(driver.time, "sleep"),
            ):
                record, failure = driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)

            mock_killpg.assert_not_called()
            self.assertEqual(failure, "timeout after 0.1s")
            self.assertNotIn("cleanup_error", record)
            expected_dir = str(out / "go1.26.11" / "retry-fallback")
            self.assertEqual(
                events,
                [
                    ("cmd", ("sudo", "-n", "kill", "-STOP", "--", "-4000")),
                    ("cmd", ("sudo", "-n", "ps", "-eo", "pid=,ppid=,pgid=,sid=,stat=")),
                    ("cmd", ("sudo", "-n", "kill", "-KILL", "--", "-4002")),
                    ("cmd", ("sudo", "-n", "kill", "-KILL", "--", "-4001")),
                    ("cmd", ("sudo", "-n", "kill", "-KILL", "--", "-4000")),
                    ("cmd", ("sudo", "-n", "ps", "-eo", "pid=,ppid=,pgid=,sid=,stat=")),
                    ("reap", driver.REAP_TIMEOUT_S),
                    ("cmd", ("sudo", "-n", "chown", "-R", f"{os.getuid()}:{os.getgid()}", expected_dir)),
                ],
            )

    def test_privileged_interrupt_use_pty_runs_chown_only_after_confirmed_termination_and_reap(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            events = []
            ps_snapshots = [self.USE_PTY_PS_ALIVE, self.USE_PTY_PS_GONE]

            fake_proc = mock.MagicMock()
            fake_proc.pid = 4000
            fake_proc.returncode = None

            def fake_communicate(timeout=None):
                os.kill(os.getpid(), signal.SIGTERM)
                return ("", "")

            def fake_wait(timeout=None):
                events.append(("reap", timeout))
                fake_proc.returncode = -9
                return -9

            fake_proc.communicate.side_effect = fake_communicate
            fake_proc.wait.side_effect = fake_wait

            def fake_capture(*cmd, **kwargs):
                self.assertIsNotNone(kwargs.get("timeout"))
                events.append(("cmd", cmd[:6]))
                if cmd[:3] == ("sudo", "-n", "ps"):
                    return ps_snapshots.pop(0)
                return ""

            stderr_buf = io.StringIO()
            with (
                mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(driver.os, "killpg") as mock_killpg,
                mock.patch.object(driver, "capture", side_effect=fake_capture),
                mock.patch.object(driver.time, "sleep"),
                mock.patch.object(driver.sys, "stderr", stderr_buf),
            ):
                with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                    driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=30)

            mock_killpg.assert_not_called()
            self.assertEqual(stderr_buf.getvalue(), "")
            reap_idx = next(i for i, e in enumerate(events) if e[0] == "reap")
            chown_idx = next(i for i, e in enumerate(events) if e[0] == "cmd" and e[1][:3] == ("sudo", "-n", "chown"))
            kill_4002_idx = next(i for i, e in enumerate(events) if e == ("cmd", ("sudo", "-n", "kill", "-KILL", "--", "-4002")))
            kill_4000_idx = next(i for i, e in enumerate(events) if e == ("cmd", ("sudo", "-n", "kill", "-KILL", "--", "-4000")))
            self.assertLess(kill_4002_idx, kill_4000_idx)
            self.assertLess(kill_4000_idx, reap_idx)
            self.assertLess(reap_idx, chown_idx)

    def test_privileged_esrch_on_already_exited_targets_produces_no_cleanup_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            ps_snapshots = [self.USE_PTY_PS_ALIVE, self.USE_PTY_PS_GONE]
            fake_proc = mock.MagicMock()
            fake_proc.pid = 4000
            fake_proc.returncode = -9
            fake_proc.communicate.side_effect = [
                subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
                ("", ""),
            ]

            esrch_targets = []

            def fake_capture(*cmd, **kwargs):
                if cmd[:3] == ("sudo", "-n", "ps"):
                    return ps_snapshots.pop(0)
                if cmd[:3] == ("sudo", "-n", "kill") and cmd[-1] in ("-4002", "-4000"):
                    esrch_targets.append((cmd[3], cmd[-1]))
                    raise subprocess.CalledProcessError(
                        1, list(cmd), stderr=f"kill: sending signal to {cmd[-1]} failed: No such process\n"
                    )
                return ""

            with (
                mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(driver, "capture", side_effect=fake_capture) as mock_capture,
                mock.patch.object(driver.time, "sleep"),
            ):
                record, failure = driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)

            self.assertEqual(failure, "timeout after 0.1s")
            self.assertNotIn("cleanup_error", record)
            self.assertIn(("-STOP", "-4000"), esrch_targets)
            self.assertIn(("-KILL", "-4002"), esrch_targets)
            self.assertIn(("-KILL", "-4000"), esrch_targets)
            chown_calls = [c for c in mock_capture.call_args_list if c.args[:3] == ("sudo", "-n", "chown")]
            self.assertEqual(len(chown_calls), 1)

    def test_privileged_timeout_withholds_chown_on_unconfirmed_termination_or_reap(self):
        cases = (
            "kill_auth_error",
            "kill_timeout",
            "ps_malformed",
            "descendant_stuck_alive",
            "reap_timeout",
        )
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                fake_bin = out / "go1.26.11.test"
                fake_bin.write_text("")
                fake_proc = mock.MagicMock()
                fake_proc.pid = 4000
                fake_proc.returncode = None
                fake_proc.poll.return_value = None
                if case == "reap_timeout":
                    fake_proc.communicate.side_effect = [
                        subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
                        subprocess.TimeoutExpired(cmd=["sudo"], timeout=10),
                    ]
                else:
                    fake_proc.communicate.side_effect = [
                        subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
                        ("", ""),
                    ]

                calls = []
                clock = [100.0]

                def fake_monotonic():
                    val = clock[0]
                    if case == "descendant_stuck_alive":
                        clock[0] += 3.0
                    return val

                ps_count = [0]

                def fake_capture(*cmd, **kwargs):
                    calls.append(cmd)
                    if case == "kill_auth_error" and cmd[:3] == ("sudo", "-n", "kill"):
                        raise subprocess.CalledProcessError(1, list(cmd), stderr="sudo: a password is required\n")
                    if case == "kill_timeout" and cmd[:3] == ("sudo", "-n", "kill"):
                        raise subprocess.TimeoutExpired(cmd=list(cmd), timeout=10)
                    if case == "ps_malformed" and cmd[:3] == ("sudo", "-n", "ps"):
                        return "not-valid-ps-output\n"
                    if case == "descendant_stuck_alive" and cmd[:3] == ("sudo", "-n", "ps"):
                        ps_count[0] += 1
                        return self.USE_PTY_PS_ALIVE if ps_count[0] == 1 else "4000 1 4000 4000 Z\n4003 1 4002 4001 D\n"
                    if case == "reap_timeout" and cmd[:3] == ("sudo", "-n", "ps"):
                        ps_count[0] += 1
                        return self.USE_PTY_PS_ALIVE if ps_count[0] == 1 else self.USE_PTY_PS_GONE
                    return ""

                with (
                    mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                    mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                    mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                    mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                    mock.patch.object(driver, "capture", side_effect=fake_capture),
                    mock.patch.object(driver.time, "sleep"),
                    mock.patch.object(driver.time, "monotonic", side_effect=fake_monotonic),
                ):
                    record, failure = driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)

                chown_calls = [c for c in calls if c[:3] == ("sudo", "-n", "chown")]
                self.assertEqual(chown_calls, [], f"chown must be withheld for case={case}")
                self.assertIn("cleanup_error", record)
                self.assertIn("timeout", failure)
                self.assertIn("cleanup", failure)
                if case == "ps_malformed":
                    self.assertIn(("sudo", "-n", "kill", "-KILL", "--", "-4000"), calls)

    def test_privileged_interrupt_withholds_chown_and_logs_stderr_when_unconfirmed(self):
        for case in ("kill_error", "descendant_stuck_alive", "reap_timeout"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                fake_bin = out / "go1.26.11.test"
                fake_bin.write_text("")
                fake_proc = mock.MagicMock()
                fake_proc.pid = 4000
                fake_proc.returncode = None
                fake_proc.communicate.side_effect = KeyboardInterrupt("SIGTERM")
                if case == "reap_timeout":
                    fake_proc.wait.side_effect = subprocess.TimeoutExpired(cmd=["sudo"], timeout=10)
                else:
                    fake_proc.wait.return_value = -9

                calls = []
                clock = [100.0]

                def fake_monotonic():
                    val = clock[0]
                    if case == "descendant_stuck_alive":
                        clock[0] += 3.0
                    return val

                ps_count = [0]

                def fake_capture(*cmd, **kwargs):
                    calls.append(cmd)
                    if case == "kill_error" and cmd[:3] == ("sudo", "-n", "kill"):
                        raise subprocess.CalledProcessError(1, list(cmd), stderr="sudo: not allowed\n")
                    if case == "descendant_stuck_alive" and cmd[:3] == ("sudo", "-n", "ps"):
                        ps_count[0] += 1
                        return self.USE_PTY_PS_ALIVE if ps_count[0] == 1 else "4000 1 4000 4000 Z\n4003 1 4002 4001 D\n"
                    if case == "reap_timeout" and cmd[:3] == ("sudo", "-n", "ps"):
                        ps_count[0] += 1
                        return self.USE_PTY_PS_ALIVE if ps_count[0] == 1 else self.USE_PTY_PS_GONE
                    return ""

                stderr_buf = io.StringIO()
                with (
                    mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                    mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                    mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                    mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                    mock.patch.object(driver, "capture", side_effect=fake_capture),
                    mock.patch.object(driver.time, "sleep"),
                    mock.patch.object(driver.time, "monotonic", side_effect=fake_monotonic),
                    mock.patch.object(driver.sys, "stderr", stderr_buf),
                ):
                    with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                        driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=30)

                chown_calls = [c for c in calls if c[:3] == ("sudo", "-n", "chown")]
                self.assertEqual(chown_calls, [], f"chown must be withheld on interrupt for case={case}")
                self.assertIn("cleanup error", stderr_buf.getvalue())

    def test_privileged_normal_exit_runs_bounded_chown_and_passes_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            pass_script = (
                "import json, os, pathlib, sys; "
                "pathlib.Path(os.environ['NATIVE_QUAL_EVIDENCE']).write_text(json.dumps({"
                "'class': 'retry-fallback', 'go': 'go1.26.11', 'goos': 'linux', 'goarch': 'arm64', "
                "'traversal': True, 'timing_ms': {'injected_retry_return': 1.0, 'injected_fallback_return': 1.0}, 'facts': {}})); "
                "pathlib.Path(sys.argv[1]).write_text("
                "'100 sendmsg(7, {}, 0) = -1 EPERM (Operation not permitted)\\n"
                "100 sendmsg(7, {}, 0) = -1 EAGAIN (Resource temporarily unavailable) (INJECTED)\\n"
                "100 sendmsg(7, {}, 0) = -1 EAGAIN (Resource temporarily unavailable) (INJECTED)\\n'); "
                "print('--- PASS: TestNativeQualification/retry-fallback (0.01s)')"
            )
            trace_file = out / "go1.26.11" / "retry-fallback" / "strace.log"
            cmd = [sys.executable, "-c", pass_script, str(trace_file)]
            seen = []

            def fake_capture(*args, **kwargs):
                seen.append((args, kwargs.get("timeout")))
                return ""

            with (
                mock.patch.object(driver, "command_for", return_value=cmd),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver, "capture", side_effect=fake_capture),
            ):
                record, failure = driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64")

            self.assertIsNone(failure)
            self.assertNotIn("cleanup_error", record)
            self.assertEqual(len(seen), 1)
            self.assertEqual(seen[0][0][:3], ("sudo", "-n", "chown"))
            self.assertIsNotNone(seen[0][1])

    def test_interrupt_after_communicate_reap_skips_signaling_and_still_runs_chown(self):
        # Genuine post-completion: communicate() returned normally before SIGTERM arrived
        # during privileged chown teardown -> no signaling of reaped PID, chown runs, SIGTERM propagates.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            fake_proc = mock.MagicMock()
            fake_proc.pid = 4000
            fake_proc.returncode = 0
            fake_proc.communicate.return_value = ("", "")
            calls = []

            def fake_capture(*cmd, **kwargs):
                calls.append(cmd)
                os.kill(os.getpid(), signal.SIGTERM)
                return ""

            with (
                mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "true"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(driver, "terminate_process_group") as mock_terminate,
                mock.patch.object(driver, "capture", side_effect=fake_capture),
            ):
                with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                    driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=30)

            mock_terminate.assert_not_called()
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][:3], ("sudo", "-n", "chown"))

    def test_interrupt_time_reap_before_communicate_completes_withholds_chown_and_never_signals_reaped_pid(self):
        # C-007 / C-010: if communicate() set an integer returncode and raised KeyboardInterrupt
        # without completing communication, do not signal the reaped PID and withhold privileged chown.
        for exit_code in (0, 42):
            with self.subTest(exit_code=exit_code), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                fake_bin = out / "go1.26.11.test"
                fake_bin.write_text("")
                fake_proc = mock.MagicMock()
                fake_proc.pid = 4000
                fake_proc.returncode = None

                def reap_during_interrupt(timeout=None):
                    fake_proc.returncode = exit_code
                    raise KeyboardInterrupt("SIGTERM")

                fake_proc.communicate.side_effect = reap_during_interrupt
                stderr_buf = io.StringIO()
                with (
                    mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                    mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                    mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                    mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                    mock.patch.object(driver, "terminate_process_group") as mock_terminate,
                    mock.patch.object(driver, "capture") as mock_capture,
                    mock.patch.object(driver.sys, "stderr", stderr_buf),
                ):
                    with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                        driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=30)

                mock_terminate.assert_not_called()
                mock_capture.assert_not_called()
                self.assertIn("withheld chown", stderr_buf.getvalue())

    def test_sigterm_while_direct_child_exits_still_kills_devnull_grandchild(self):
        # C-007 / C-012: direct child spawns a DEVNULL-redirected grandchild holding a lock
        # and exits quickly (code 42). Because DeferredInterrupts raises _DeferredInterrupt
        # (not KeyboardInterrupt), CPython's Popen.communicate() does not run _wait(0.25) and
        # reap the direct child prematurely; terminate_process_group kills the grandchild too.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock_file = root / "gc.lock"
            gc_ready = root / "gc.ready"
            child_ready = root / "child.ready"
            grandchild_code = (
                "import fcntl, os, pathlib, sys, time; "
                "fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600); "
                "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB); "
                "pathlib.Path(sys.argv[2]).write_text(str(os.getpid())); "
                "time.sleep(60)"
            )
            child_code = (
                "import os, pathlib, subprocess, sys, time\n"
                "gc = subprocess.Popen([sys.executable, '-c', sys.argv[1], sys.argv[2], sys.argv[3]], "
                "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                "gc_ready = pathlib.Path(sys.argv[3])\n"
                "while not gc_ready.exists():\n"
                "    time.sleep(0.01)\n"
                "pathlib.Path(sys.argv[4]).write_text(str(gc.pid))\n"
                "time.sleep(0.05)\n"
                "sys.exit(42)\n"
            )
            out = root / "out"
            out.mkdir()
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            cmd = [sys.executable, "-c", child_code, grandchild_code, str(lock_file), str(gc_ready), str(child_ready)]
            real_popen = subprocess.Popen
            spawned = []
            gc_pid = [None]

            def sigterm_when_ready_popen(*args, **kwargs):
                proc = real_popen(*args, **kwargs)
                spawned.append(proc)
                orig_communicate = proc.communicate

                def wait_ready_then_sigterm(timeout=None):
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline and not child_ready.exists():
                        time.sleep(0.01)
                    self.assertTrue(child_ready.exists(), "child did not publish readiness")
                    gc_pid[0] = int(child_ready.read_text().strip())
                    # Trigger SIGTERM right inside real Popen.communicate() while direct child is about to exit.
                    orig_inner = proc._communicate

                    def interrupt_inside_communicate(*c_args, **c_kwargs):
                        os.kill(os.getpid(), signal.SIGTERM)
                        return orig_inner(*c_args, **c_kwargs)

                    proc._communicate = interrupt_inside_communicate
                    return orig_communicate(timeout=timeout)

                proc.communicate = wait_ready_then_sigterm
                return proc

            try:
                with (
                    mock.patch.object(driver, "command_for", return_value=cmd),
                    mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                    mock.patch.object(driver.subprocess, "Popen", side_effect=sigterm_when_ready_popen),
                ):
                    with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                        driver.run_instance("go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64", timeout=30)

                child = spawned[0]
                self.assertIsNotNone(child.poll())
                acquired = False
                lock_deadline = time.monotonic() + 2.0
                with lock_file.open("r+") as probe:
                    while time.monotonic() < lock_deadline:
                        try:
                            fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                            acquired = True
                            break
                        except BlockingIOError:
                            time.sleep(0.02)
                self.assertTrue(acquired, f"DEVNULL grandchild pid {gc_pid[0]} survived SIGTERM")
            finally:
                if gc_pid[0] is not None:
                    try:
                        os.kill(gc_pid[0], signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_early_communicate_interrupt_reaps_via_wait_without_attribute_error(self):
        # C-003: SIGTERM delivered inside _communicate before _fileobj2output exists must
        # reap via closed pipes + wait(), preserve KeyboardInterrupt("SIGTERM"), and log stderr on wait timeout.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            real_popen = subprocess.Popen
            spawned = []

            def early_interrupt_popen(*args, **kwargs):
                proc = real_popen(*args, **kwargs)
                spawned.append(proc)

                def partial_communicate(input=None, endtime=None, orig_timeout=None):
                    # Signal before CPython initializes self._fileobj2output.
                    os.kill(os.getpid(), signal.SIGTERM)
                    return ("", "")

                proc._communicate = partial_communicate
                return proc

            sleep_cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
            with (
                mock.patch.object(driver, "command_for", return_value=sleep_cmd),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", side_effect=early_interrupt_popen),
            ):
                with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                    driver.run_instance("go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64", timeout=30)

            child = spawned[0]
            self.assertTrue(child._communication_started)
            self.assertFalse(hasattr(child, "_fileobj2output"))
            self.assertIsNotNone(child.poll(), "child must be reaped via wait() despite partial _communicate init")
            with self.assertRaises(ProcessLookupError):
                os.kill(child.pid, 0)

        # Also verify wait() timeout after early _communicate interrupt logs stderr and preserves KeyboardInterrupt.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            fake_proc = mock.MagicMock()
            fake_proc.pid = 4000
            fake_proc.returncode = None

            def early_sigterm(timeout=None):
                os.kill(os.getpid(), signal.SIGTERM)
                return ("", "")

            fake_proc.communicate.side_effect = early_sigterm
            fake_proc.wait.side_effect = subprocess.TimeoutExpired(cmd=["sleep"], timeout=10)
            stderr_buf = io.StringIO()
            with (
                mock.patch.object(driver, "command_for", return_value=["sleep", "30"]),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(driver, "terminate_process_group", return_value=None),
                mock.patch.object(driver.sys, "stderr", stderr_buf),
            ):
                with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                    driver.run_instance("go1.26.11", "expired-before-dispatch", fake_bin, out, arch="arm64", timeout=30)
            self.assertIn("interrupted child did not exit after kill", stderr_buf.getvalue())

    def test_early_use_pty_setsid_race_confirms_stop_or_fails_closed_without_chown(self):
        # C-006 (a): monitor 4001 is still in group 4000 on snapshot 1 (not stopped), then
        # moves to group/session 4001 while sudo 4000 is stopped (still parent) on snapshot 2.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            ps_snapshots = [
                "4000 1 4000 4000 Ss\n4001 4000 4000 4000 R\n",
                "4000 1 4000 4000 Ts\n4001 4000 4001 4001 Ss\n",
                "4000 1 4000 4000 Z\n",
            ]
            fake_proc = mock.MagicMock()
            fake_proc.pid = 4000
            fake_proc.returncode = -9
            fake_proc.communicate.side_effect = [
                subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
                ("", ""),
            ]
            cmds = []

            def fake_capture(*cmd, **kwargs):
                cmds.append(cmd)
                if cmd[:3] == ("sudo", "-n", "ps"):
                    return ps_snapshots.pop(0)
                return ""

            with (
                mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(driver, "capture", side_effect=fake_capture),
                mock.patch.object(driver.time, "sleep"),
            ):
                record, failure = driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)

            self.assertEqual(failure, "timeout after 0.1s")
            self.assertNotIn("cleanup_error", record)
            kill_4001_idx = cmds.index(("sudo", "-n", "kill", "-KILL", "--", "-4001"))
            kill_4000_idx = cmds.index(("sudo", "-n", "kill", "-KILL", "--", "-4000"))
            self.assertLess(kill_4001_idx, kill_4000_idx)

        # C-006 (b): exact two-snapshot detached monitor replay -> sudo becomes Z and monitor 4001
        # appears stopped under ppid=1 in group/session 4001. Must not kill bare PID 4001, must
        # record cleanup error, and must withhold chown even when direct-child reap succeeds.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            ps_snapshots = [
                "4000 1 4000 4000 Ss\n4001 4000 4000 4000 R\n",
                "4000 1 4000 4000 Z\n4001 1 4001 4001 T\n",
            ]
            fake_proc = mock.MagicMock()
            fake_proc.pid = 4000
            fake_proc.returncode = -9
            fake_proc.communicate.side_effect = [
                subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
                ("", ""),
            ]
            cmds = []

            def fake_capture(*cmd, **kwargs):
                cmds.append(cmd)
                if cmd[:3] == ("sudo", "-n", "ps"):
                    return ps_snapshots.pop(0)
                return ""

            with (
                mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(driver, "capture", side_effect=fake_capture),
                mock.patch.object(driver.time, "sleep"),
            ):
                record, failure = driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)

            self.assertIn("cleanup_error", record)
            self.assertIn("unconfirmed", record["cleanup_error"])
            self.assertIn("4001", record["cleanup_error"])
            self.assertIn("cleanup", failure)
            self.assertNotIn(("sudo", "-n", "kill", "-KILL", "--", "4001"), cmds)
            self.assertNotIn(("sudo", "-n", "kill", "-KILL", "--", "-4001"), cmds)
            chown_calls = [c for c in cmds if c[:3] == ("sudo", "-n", "chown")]
            self.assertEqual(chown_calls, [])

    def test_ambiguous_stop_or_transient_root_kill_failure_attempts_bounded_kill_recovery(self):
        # C-002: ambiguous STOP failure and transient root-group KILL failure both attempt
        # bounded termination-only KILL recovery (never SIGCONT), retain first error + recovery
        # error when recovery fails, and withhold chown.
        for mode in ("stop_timeout_recovery_ok", "stop_timeout_recovery_fails", "root_kill_transient_fails"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                fake_bin = out / "go1.26.11.test"
                fake_bin.write_text("")
                fake_proc = mock.MagicMock()
                fake_proc.pid = 4000
                fake_proc.returncode = -9
                fake_proc.communicate.side_effect = [
                    subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
                    ("", ""),
                ]
                cmds = []
                root_kill_attempts = [0]

                def fake_capture(*cmd, **kwargs):
                    cmds.append(cmd)
                    if mode == "stop_timeout_recovery_ok":
                        if cmd == ("sudo", "-n", "kill", "-STOP", "--", "-4000"):
                            raise subprocess.TimeoutExpired(cmd=list(cmd), timeout=10)
                        return ""
                    if mode == "stop_timeout_recovery_fails":
                        if cmd == ("sudo", "-n", "kill", "-STOP", "--", "-4000"):
                            raise subprocess.TimeoutExpired(cmd=list(cmd), timeout=10)
                        if cmd == ("sudo", "-n", "kill", "-KILL", "--", "-4000"):
                            raise subprocess.CalledProcessError(1, list(cmd), stderr="sudo: recovery denied\n")
                        return ""
                    # root_kill_transient_fails
                    if cmd[:3] == ("sudo", "-n", "ps"):
                        return self.USE_PTY_PS_ALIVE
                    if cmd == ("sudo", "-n", "kill", "-KILL", "--", "-4000"):
                        root_kill_attempts[0] += 1
                        if root_kill_attempts[0] == 1:
                            raise subprocess.CalledProcessError(1, list(cmd), stderr="transient error\n")
                        return ""
                    return ""

                with (
                    mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                    mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                    mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                    mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                    mock.patch.object(driver, "capture", side_effect=fake_capture),
                    mock.patch.object(driver.time, "sleep"),
                ):
                    record, failure = driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)

                self.assertIn("cleanup_error", record)
                self.assertIn("cleanup", failure)
                # Never send SIGCONT; always attempt bounded KILL recovery; always withhold chown.
                self.assertFalse(any(len(c) > 3 and c[3] == "-CONT" for c in cmds))
                self.assertEqual([c for c in cmds if c[:3] == ("sudo", "-n", "chown")], [])
                kill_root_calls = [c for c in cmds if c == ("sudo", "-n", "kill", "-KILL", "--", "-4000")]
                if mode == "root_kill_transient_fails":
                    self.assertEqual(len(kill_root_calls), 2)
                else:
                    self.assertEqual(len(kill_root_calls), 1)
                if mode == "stop_timeout_recovery_fails":
                    self.assertIn("recovery", record["cleanup_error"])

    def test_late_sigterm_at_guard_exit_flushes_cleanup_errors_to_stderr(self):
        # C-004: SIGTERM arriving right on entry to DeferredInterrupts.__exit__ after a
        # privileged timeout cleanup failure must still flush cleanup_errors to stderr.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            fake_proc = mock.MagicMock()
            fake_proc.pid = 4000
            fake_proc.returncode = -9
            fake_proc.communicate.side_effect = [
                subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
                ("", ""),
            ]
            orig_exit = driver.DeferredInterrupts.__exit__

            def late_sigterm_exit(self_guard, kind, error, tb):
                os.kill(os.getpid(), signal.SIGTERM)
                return orig_exit(self_guard, kind, error, tb)

            stderr_buf = io.StringIO()
            with (
                mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(
                    driver,
                    "capture",
                    side_effect=subprocess.CalledProcessError(1, ["sudo", "-n", "kill"], stderr="sudo: denied\n"),
                ),
                mock.patch.object(driver.DeferredInterrupts, "__exit__", late_sigterm_exit),
                mock.patch.object(driver.sys, "stderr", stderr_buf),
            ):
                with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                    driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)

            self.assertIn("process-group cleanup error", stderr_buf.getvalue())
            self.assertIn("withheld chown", stderr_buf.getvalue())

    def test_sigterm_during_masked_restore_flushes_stderr_under_sig_dfl(self):
        # C-004 exact repro: under inherited SIG_DFL, SIGTERM arriving between the two
        # signal.signal calls inside masked restore() must flush cleanup_errors to stderr
        # BEFORE unmasking lets SIG_DFL terminate the process.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            driver_path = Path(__file__).with_name("native_qualification.py").resolve()
            script = f"""
import importlib.util, os, pathlib, signal, subprocess
from unittest import mock

spec = importlib.util.spec_from_file_location("native_qualification", {str(driver_path)!r})
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)

signal.signal(signal.SIGTERM, signal.SIG_DFL)
out = pathlib.Path({str(root / "out")!r})
out.mkdir()
fake_bin = out / "go1.26.11.test"
fake_bin.write_text("")
fake_proc = mock.MagicMock()
fake_proc.pid = 4000
fake_proc.returncode = -9
fake_proc.communicate.side_effect = [
    subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
    ("", ""),
]

real_signal = signal.signal
fired = [False]
def sigterm_between_restores(number, handler):
    prev = real_signal(number, handler)
    if not fired[0] and number == signal.SIGINT and handler is signal.default_int_handler:
        fired[0] = True
        os.kill(os.getpid(), signal.SIGTERM)
    return prev

with (
    mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
    mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
    mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
    mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
    mock.patch.object(
        driver,
        "capture",
        side_effect=subprocess.CalledProcessError(1, ["sudo", "-n", "kill"], stderr="sudo: denied\\n"),
    ),
    mock.patch.object(driver.signal, "signal", side_effect=sigterm_between_restores),
):
    driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)
"""
            res = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, -signal.SIGTERM)
            self.assertIn("process-group cleanup error", res.stderr)
            self.assertIn("withheld chown", res.stderr)

    def test_sigterm_during_masked_restore_with_returning_custom_handler_still_propagates(self):
        # SIGTERM delivered while masked during restore() with a returning custom handler
        # must invoke the custom handler once, flush cleanup errors, restore dispositions &
        # mask, and still raise KeyboardInterrupt("SIGTERM") rather than returning normally.
        orig_int = signal.getsignal(signal.SIGINT)
        orig_term = signal.getsignal(signal.SIGTERM)
        orig_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        custom_calls = []

        def custom_term(signum, frame):
            custom_calls.append(signum)

        try:
            signal.signal(signal.SIGINT, signal.default_int_handler)
            signal.signal(signal.SIGTERM, custom_term)
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                fake_bin = out / "go1.26.11.test"
                fake_bin.write_text("")
                fake_proc = mock.MagicMock()
                fake_proc.pid = 4000
                fake_proc.returncode = -9
                fake_proc.communicate.side_effect = [
                    subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
                    ("", ""),
                ]
                real_signal = signal.signal
                fired = [False]

                def sigterm_between_restores(number, handler):
                    prev = real_signal(number, handler)
                    if not fired[0] and number == signal.SIGINT and handler is signal.default_int_handler:
                        fired[0] = True
                        os.kill(os.getpid(), signal.SIGTERM)
                    return prev

                stderr_buf = io.StringIO()
                with (
                    mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                    mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                    mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                    mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                    mock.patch.object(
                        driver,
                        "capture",
                        side_effect=subprocess.CalledProcessError(1, ["sudo", "-n", "kill"], stderr="sudo: denied\n"),
                    ),
                    mock.patch.object(driver.signal, "signal", side_effect=sigterm_between_restores),
                    mock.patch.object(driver.sys, "stderr", stderr_buf),
                ):
                    with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                        driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)

                self.assertEqual(custom_calls, [signal.SIGTERM])
                self.assertIs(signal.getsignal(signal.SIGTERM), custom_term)
                self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), orig_mask)
                self.assertIn("process-group cleanup error", stderr_buf.getvalue())
                self.assertIn("withheld chown", stderr_buf.getvalue())
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, orig_mask)
            signal.signal(signal.SIGINT, orig_int)
            signal.signal(signal.SIGTERM, orig_term)

    def test_sigterm_at_interruptible_exit_after_communicate_still_runs_chown(self):
        # If SIGTERM fires right as interruptible() exits after proc.communicate() has already
        # returned its output tuple, completed_output is set -> no signaling of reaped PID and
        # privileged chown still runs cleanly before KeyboardInterrupt("SIGTERM") propagates.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            orig_interruptible = driver.DeferredInterrupts.interruptible

            @driver.contextlib.contextmanager
            def sigterm_on_exit_interruptible(self_guard):
                with orig_interruptible(self_guard):
                    yield
                    os.kill(os.getpid(), signal.SIGTERM)

            calls = []

            def fake_capture(*cmd, **kwargs):
                calls.append(cmd)
                return ""

            with (
                mock.patch.object(driver, "command_for", return_value=[sys.executable, "-c", "print('ok')"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.DeferredInterrupts, "interruptible", sigterm_on_exit_interruptible),
                mock.patch.object(driver, "terminate_process_group") as mock_terminate,
                mock.patch.object(driver, "capture", side_effect=fake_capture),
            ):
                with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                    driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=30)

            mock_terminate.assert_not_called()
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][:3], ("sudo", "-n", "chown"))

    def test_caller_blocked_pending_signal_is_not_promoted_on_restore(self):
        # A signal already blocked by the caller before entering DeferredInterrupts
        # must stay blocked and pending for the caller rather than raising KeyboardInterrupt.
        orig_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        orig_term = signal.getsignal(signal.SIGTERM)
        seen = []

        def catch_term(signum, frame):
            seen.append(signum)

        try:
            signal.signal(signal.SIGTERM, catch_term)
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
            os.kill(os.getpid(), signal.SIGTERM)
            with driver.DeferredInterrupts():
                pass
            self.assertEqual(seen, [], "caller-blocked SIGTERM must remain blocked inside and on exit")
            self.assertIn(signal.SIGTERM, signal.sigpending())
            self.assertIs(signal.getsignal(signal.SIGTERM), catch_term)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, orig_mask)
            signal.signal(signal.SIGTERM, orig_term)
        self.assertEqual(seen, [signal.SIGTERM])

    def test_broken_stderr_pipe_still_restores_handlers_and_propagates_interrupt(self):
        # A failing stderr write during deferred diagnostic emission must not skip
        # signal restoration or displace the pending KeyboardInterrupt.
        orig_int = signal.getsignal(signal.SIGINT)
        orig_term = signal.getsignal(signal.SIGTERM)

        class BrokenStderr:
            def write(self, data):
                raise BrokenPipeError("broken stderr pipe")

            def flush(self):
                raise BrokenPipeError("broken stderr pipe")

        def custom_term(signum, frame):
            pass

        try:
            signal.signal(signal.SIGINT, signal.default_int_handler)
            signal.signal(signal.SIGTERM, custom_term)
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                fake_bin = out / "go1.26.11.test"
                fake_bin.write_text("")
                fake_proc = mock.MagicMock()
                fake_proc.pid = 4000
                fake_proc.returncode = -9
                fake_proc.communicate.side_effect = [
                    subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
                    ("", ""),
                ]

                def fail_and_sigterm(*cmd, **kwargs):
                    os.kill(os.getpid(), signal.SIGTERM)
                    raise subprocess.CalledProcessError(1, list(cmd), stderr="sudo: denied\n")

                with (
                    mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                    mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                    mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                    mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                    mock.patch.object(driver, "capture", side_effect=fail_and_sigterm),
                    mock.patch.object(driver.sys, "stderr", BrokenStderr()),
                ):
                    with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                        driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)

                self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)
                self.assertIs(signal.getsignal(signal.SIGTERM), custom_term)
        finally:
            signal.signal(signal.SIGINT, orig_int)
            signal.signal(signal.SIGTERM, orig_term)

    def test_sigterm_immediately_before_sig_setmask_still_preserves_flushed_stderr(self):
        # C-004: even if SIGTERM arrives after sigpending() and immediately before SIG_SETMASK
        # under inherited SIG_DFL, cleanup_errors was already flushed before restore() began.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            driver_path = Path(__file__).with_name("native_qualification.py").resolve()
            script = f"""
import importlib.util, os, pathlib, signal, subprocess
from unittest import mock

spec = importlib.util.spec_from_file_location("native_qualification", {str(driver_path)!r})
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)

signal.signal(signal.SIGTERM, signal.SIG_DFL)
out = pathlib.Path({str(root / "out")!r})
out.mkdir()
fake_bin = out / "go1.26.11.test"
fake_bin.write_text("")
fake_proc = mock.MagicMock()
fake_proc.pid = 4000
fake_proc.returncode = -9
fake_proc.communicate.side_effect = [
    subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
    ("", ""),
]

real_sigmask = signal.pthread_sigmask
def sigterm_before_unmask(how, mask):
    if how == signal.SIG_SETMASK:
        os.kill(os.getpid(), signal.SIGTERM)
    return real_sigmask(how, mask)

with (
    mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
    mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
    mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
    mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
    mock.patch.object(
        driver,
        "capture",
        side_effect=subprocess.CalledProcessError(1, ["sudo", "-n", "kill"], stderr="sudo: denied\\n"),
    ),
    mock.patch.object(driver.signal, "pthread_sigmask", side_effect=sigterm_before_unmask),
):
    driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)
"""
            res = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, -signal.SIGTERM)
            self.assertIn("process-group cleanup error", res.stderr)
            self.assertIn("withheld chown", res.stderr)

    def test_group_specific_kill_failure_still_attempts_remaining_descendant_groups_before_root(self):
        # Round-2 C-001: failing KILL on workload group -4102 must still attempt monitor group -4101
        # before root recovery -4100, preserve the first error, and withhold chown.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            fake_proc = mock.MagicMock()
            fake_proc.pid = 4100
            fake_proc.returncode = -9
            fake_proc.communicate.side_effect = [
                subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
                ("", ""),
            ]
            ps_alive = (
                "4100 1 4100 4100 Ts\n"
                "4101 4100 4101 4101 Ss\n"
                "4102 4101 4102 4101 S+\n"
            )
            cmds = []

            def fake_capture(*cmd, **kwargs):
                cmds.append(cmd)
                if cmd[:3] == ("sudo", "-n", "ps"):
                    return ps_alive
                if cmd == ("sudo", "-n", "kill", "-KILL", "--", "-4102"):
                    raise subprocess.TimeoutExpired(cmd=list(cmd), timeout=10)
                return ""

            with (
                mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(driver, "capture", side_effect=fake_capture),
                mock.patch.object(driver.time, "sleep"),
            ):
                record, failure = driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)

            idx_4102 = cmds.index(("sudo", "-n", "kill", "-KILL", "--", "-4102"))
            idx_4101 = cmds.index(("sudo", "-n", "kill", "-KILL", "--", "-4101"))
            idx_4100 = cmds.index(("sudo", "-n", "kill", "-KILL", "--", "-4100"))
            self.assertLess(idx_4102, idx_4101)
            self.assertLess(idx_4101, idx_4100)
            self.assertEqual([c for c in cmds if c[:3] == ("sudo", "-n", "chown")], [])
            self.assertIn("cleanup_error", record)
            self.assertIn("-4102", record["cleanup_error"])
            self.assertIn("cleanup", failure)

        # Also check later pass (after root_killed=True): failing first remaining group still attempts second.
        fake_proc = mock.MagicMock()
        fake_proc.pid = 4100
        pass2_ps = [
            "4100 1 4100 4100 Ts\n4101 4100 4101 4101 Ss\n4102 4101 4102 4101 S+\n",
            "4100 1 4100 4100 Z\n4101 1 4101 4101 Ss\n4102 4101 4102 4101 S+\n",
        ]
        pass2_cmds = []
        kill_4102_count = [0]

        def pass2_capture(*cmd, **kwargs):
            pass2_cmds.append(cmd)
            if cmd[:3] == ("sudo", "-n", "ps"):
                return pass2_ps.pop(0)
            if cmd == ("sudo", "-n", "kill", "-KILL", "--", "-4102"):
                kill_4102_count[0] += 1
                if kill_4102_count[0] == 2:
                    raise subprocess.CalledProcessError(1, list(cmd), stderr="sudo: transient\n")
            return ""

        with (
            mock.patch.object(driver, "capture", side_effect=pass2_capture),
            mock.patch.object(driver.time, "sleep"),
        ):
            err = driver.terminate_process_group(fake_proc, privileged=True)
        self.assertIsNotNone(err)
        self.assertIn("-4102", err)
        self.assertEqual(pass2_cmds.count(("sudo", "-n", "kill", "-KILL", "--", "-4101")), 2)

    def test_cleanup_helpers_isolated_from_foreground_group_sigint(self):
        # Round-2 C-002 (a): privileged ps, kill, and chown all pass start_new_session=True to capture().
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            fake_bin = out / "go1.26.11.test"
            fake_bin.write_text("")
            fake_proc = mock.MagicMock()
            fake_proc.pid = 4000
            fake_proc.returncode = -9
            fake_proc.communicate.side_effect = [
                subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
                ("", ""),
            ]
            ps_snapshots = [self.USE_PTY_PS_ALIVE, self.USE_PTY_PS_GONE]
            seen_sessions = []

            def fake_capture(*cmd, **kwargs):
                seen_sessions.append((cmd[:3], kwargs.get("start_new_session")))
                if cmd[:3] == ("sudo", "-n", "ps"):
                    return ps_snapshots.pop(0)
                return ""

            with (
                mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(driver, "capture", side_effect=fake_capture),
                mock.patch.object(driver.time, "sleep"),
            ):
                driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)

            self.assertTrue(all(isolated is True for _, isolated in seen_sessions), seen_sessions)
            self.assertEqual({prefix for prefix, _ in seen_sessions}, {("sudo", "-n", "kill"), ("sudo", "-n", "ps"), ("sudo", "-n", "chown")})

        # Round-2 C-002 (b): real isolated supervisor delivers SIGINT to its foreground process group
        # while a start_new_session=True cleanup helper runs; helper must complete and SIGINT must propagate.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            helper_ready = root / "helper.ready"
            helper_done = root / "helper.done"
            driver_path = Path(__file__).with_name("native_qualification.py").resolve()
            supervisor_script = f"""
import importlib.util, os, pathlib, signal, sys, time

spec = importlib.util.spec_from_file_location("native_qualification", {str(driver_path)!r})
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)

helper_code = '''
import pathlib, sys, time
pathlib.Path(sys.argv[1]).write_text("ready")
time.sleep(0.2)
pathlib.Path(sys.argv[2]).write_text("done")
'''

with driver.DeferredInterrupts():
    out = driver.capture(
        sys.executable, "-c", helper_code, {str(helper_ready)!r}, {str(helper_done)!r},
        timeout=5, start_new_session=True,
    )
"""
            sup = subprocess.Popen(
                [sys.executable, "-c", supervisor_script],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not helper_ready.exists():
                    if sup.poll() is not None:
                        break
                    time.sleep(0.01)
                self.assertTrue(helper_ready.exists(), "cleanup helper did not start")
                # Deliver SIGINT to the supervisor's entire foreground process group.
                os.killpg(sup.pid, signal.SIGINT)
                _, stderr = sup.communicate(timeout=10)
                self.assertNotEqual(sup.returncode, 0)
                self.assertIn("KeyboardInterrupt", stderr)
                self.assertTrue(helper_done.exists(), "isolated cleanup helper was aborted by foreground group SIGINT")
            finally:
                if sup.poll() is None:
                    sup.kill()
                    sup.communicate(timeout=5)

    def test_first_snapshot_zombie_sudo_with_reparented_monitor_withholds_chown(self):
        # Round-2 C-003: if the very first ps snapshot already shows sudo as zombie alongside
        # a reparented monitor/workload, neither timeout nor interrupt may signal unverified
        # PIDs or run chown; both must report unconfirmed termination.
        zombie_ps = (
            "4100 1 4100 4100 Z\n"
            "4101 1 4101 4101 Ss\n"
            "4102 4101 4102 4101 S+\n"
        )
        for mode in ("timeout", "interrupt"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                fake_bin = out / "go1.26.11.test"
                fake_bin.write_text("")
                fake_proc = mock.MagicMock()
                fake_proc.pid = 4100
                fake_proc.returncode = None
                if mode == "timeout":
                    fake_proc.communicate.side_effect = [
                        subprocess.TimeoutExpired(cmd=["sudo"], timeout=0.1),
                        ("", ""),
                    ]
                else:
                    fake_proc.communicate.side_effect = KeyboardInterrupt("SIGTERM")
                    fake_proc.wait.return_value = -9

                cmds = []

                def fake_capture(*cmd, **kwargs):
                    cmds.append(cmd)
                    if cmd[:3] == ("sudo", "-n", "ps"):
                        return zombie_ps
                    return ""

                stderr_buf = io.StringIO()
                with (
                    mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                    mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                    mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                    mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                    mock.patch.object(driver, "capture", side_effect=fake_capture),
                    mock.patch.object(driver.time, "sleep"),
                    mock.patch.object(driver.sys, "stderr", stderr_buf),
                ):
                    if mode == "timeout":
                        record, failure = driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)
                        self.assertIn("cleanup_error", record)
                        self.assertIn("exited before privileged descendants could be verified", record["cleanup_error"])
                        self.assertIn("cleanup", failure)
                    else:
                        with self.assertRaisesRegex(KeyboardInterrupt, "SIGTERM"):
                            driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=30)
                        self.assertIn("exited before privileged descendants could be verified", stderr_buf.getvalue())
                        self.assertIn("withheld chown", stderr_buf.getvalue())

                self.assertEqual([c for c in cmds if c[:3] == ("sudo", "-n", "chown")], [])
                for unverified in ("4101", "-4101", "4102", "-4102"):
                    self.assertNotIn(("sudo", "-n", "kill", "-KILL", "--", unverified), cmds)

    def test_privileged_kill_uses_c_locale_env_under_non_english_caller_locale(self):
        # Round-2 C-004: _sudo_kill must pass a C locale env regardless of caller LC_*/LANG/LANGUAGE
        # while keeping ESRCH benign and authorization errors fatal.
        seen_envs = []

        def fake_capture(*cmd, **kwargs):
            seen_envs.append(kwargs.get("env"))
            if cmd[-1] == "-4002":
                raise subprocess.CalledProcessError(1, list(cmd), stderr="kill: (-4002) - No such process\n")
            if cmd[-1] == "-4003":
                raise subprocess.CalledProcessError(1, list(cmd), stderr="sudo: a password is required\n")
            return ""

        with (
            mock.patch.dict(os.environ, {"LC_ALL": "fr_FR.UTF-8", "LC_MESSAGES": "fr_FR.UTF-8", "LANG": "fr_FR.UTF-8", "LANGUAGE": "fr"}),
            mock.patch.object(driver, "capture", side_effect=fake_capture),
        ):
            self.assertIsNone(driver._sudo_kill("KILL", "-4002"))
            auth_err = driver._sudo_kill("KILL", "-4003")

        self.assertIsNotNone(auth_err)
        self.assertIn("process-group cleanup error", auth_err)
        self.assertEqual(len(seen_envs), 2)
        for env in seen_envs:
            self.assertIsInstance(env, dict)
            self.assertEqual(env.get("LC_ALL"), "C")
            self.assertEqual(env.get("LANG"), "C")
            self.assertEqual(env.get("LANGUAGE"), "C")
            self.assertNotIn("LC_MESSAGES", env)

    def test_restore_masks_signals_so_sigint_cannot_leave_sigterm_unrestored(self):
        # C-005: SIGINT arriving between restoring SIGINT and SIGTERM must not interrupt
        # restoration; both dispositions and the caller's original signal mask must be restored.
        orig_int = signal.getsignal(signal.SIGINT)
        orig_term = signal.getsignal(signal.SIGTERM)
        orig_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())

        def custom_term(signum, frame):
            pass

        try:
            signal.signal(signal.SIGINT, signal.default_int_handler)
            signal.signal(signal.SIGTERM, custom_term)
            real_signal = signal.signal
            restoring = [False]

            def interrupt_mid_restore(number, handler):
                prev = real_signal(number, handler)
                if restoring[0] and number == signal.SIGINT and handler is signal.default_int_handler:
                    os.kill(os.getpid(), signal.SIGINT)
                return prev

            with self.assertRaises(KeyboardInterrupt):
                with driver.DeferredInterrupts() as guard:
                    restoring[0] = True
                    with mock.patch.object(driver.signal, "signal", side_effect=interrupt_mid_restore):
                        guard.restore()

            self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)
            self.assertIs(signal.getsignal(signal.SIGTERM), custom_term)
            self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), orig_mask)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, orig_mask)
            signal.signal(signal.SIGINT, orig_int)
            signal.signal(signal.SIGTERM, orig_term)

    def test_deferred_sigint_preserves_signal_name_and_exception_cause(self):
        with self.assertRaisesRegex(KeyboardInterrupt, "SIGINT") as ctx:
            with driver.DeferredInterrupts():
                os.kill(os.getpid(), signal.SIGINT)
                raise OSError("launch failed")
        self.assertIsInstance(ctx.exception.__cause__, OSError)


class ReadmeArm64RecipeTests(unittest.TestCase):
    README_PATH = Path(__file__).with_name("README.md")

    def extract_recipe(self):
        text = self.README_PATH.read_text(encoding="utf-8")
        section_match = re.search(
            r"^## Native deadline qualification\s*$(.*?)(?=^## |\Z)",
            text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(section_match, "missing ## Native deadline qualification section in README.md")
        section = section_match.group(1)
        blocks = re.findall(r"```bash\n(.*?)```", section, flags=re.DOTALL)
        self.assertEqual(len(blocks), 1, f"expected exactly 1 bash recipe block, found {len(blocks)}")
        return blocks[0]

    def extract_recipe_definitions(self):
        recipe = self.extract_recipe()
        marker = "\nrun_pin go1.26.11"
        idx = recipe.find(marker)
        self.assertNotEqual(idx, -1, "recipe must invoke run_pin go1.26.11 after defining helpers")
        return recipe[:idx] + "\n"

    def run_bash(self, script, *, env=None):
        run_env = os.environ.copy()
        if env is not None:
            run_env.update(env)
        return subprocess.run(
            ["/bin/bash", "-c", script],
            env=run_env,
            capture_output=True,
            text=True,
            timeout=15,
        )

    def make_stub_pin(self, prefix, ver, *, env_overrides=None):
        goroot = prefix / ver
        go_bin = goroot / "bin" / "go"
        compile_bin = goroot / "pkg" / "tool" / "linux_arm64" / "compile"
        poll_src = goroot / "src" / "internal" / "poll" / "fd_unix.go"
        trace_log = prefix / f"{ver}.trace.log"
        overrides = dict(env_overrides or {})
        smoke_pass_lines = "\n".join(
            f"--- PASS: {name} (0.01s)"
            for name in self.parse_bash_array("SMOKE_REQUIRED")
        )
        race_pass_lines = "\n".join(
            f"--- PASS: {name} (0.01s)"
            for name in self.parse_bash_array("RACE_REQUIRED")
        )
        stub = (
            "#!/bin/sh\n"
            "set -eu\n"
            f"TRACE={shlex.quote(str(trace_log))}\n"
            'printf "ARGS=%s|GOROOT_SET=%s|GOROOT=%s|GOTOOLCHAIN=%s\\n" '
            '"$*" "${GOROOT+yes}" "${GOROOT-}" "${GOTOOLCHAIN-}" >> "$TRACE"\n'
            'if [ "$1" = "env" ]; then\n'
            '  case "$2" in\n'
            f'    GOVERSION) printf "%s\\n" {shlex.quote(overrides.get("GOVERSION", ver))} ;;\n'
            f'    GOROOT) printf "%s\\n" {shlex.quote(overrides["GOROOT"]) if "GOROOT" in overrides else chr(34) + "${GOROOT:-" + str(goroot) + "}" + chr(34)} ;;\n'
            f'    GOOS) printf "%s\\n" {shlex.quote(overrides.get("GOOS", "linux"))} ;;\n'
            f'    GOARCH) printf "%s\\n" {shlex.quote(overrides.get("GOARCH", "arm64"))} ;;\n'
            f'    GOTOOLCHAIN) printf "%s\\n" {shlex.quote(overrides["GOTOOLCHAIN"]) if "GOTOOLCHAIN" in overrides else chr(34) + "${GOTOOLCHAIN:-auto}" + chr(34)} ;;\n'
            '    *) exit 2 ;;\n'
            '  esac\n'
            '  exit 0\n'
            'fi\n'
            'if [ "$1" = "test" ]; then\n'
            '  if [ "${2-}" = "-race" ]; then\n'
            f'    cat <<\'EOF\'\n{race_pass_lines}\nPASS\nEOF\n'
            '  else\n'
            f'    cat <<\'EOF\'\n{smoke_pass_lines}\nPASS\nEOF\n'
            '  fi\n'
            '  exit 0\n'
            'fi\n'
            'exit 3\n'
        )
        for path, body in (
            (go_bin, stub.encode("utf-8")),
            (compile_bin, f"stub-compile-{ver}\n".encode("utf-8")),
            (poll_src, f"package poll // stub {ver}\n".encode("utf-8")),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
        go_bin.chmod(0o755)
        digests = {
            "go_bin_sha256": hashlib.sha256(go_bin.read_bytes()).hexdigest(),
            "compile_sha256": hashlib.sha256(compile_bin.read_bytes()).hexdigest(),
            "internal/poll/fd_unix.go": hashlib.sha256(poll_src.read_bytes()).hexdigest(),
        }
        return goroot, trace_log, digests

    def parse_bash_array(self, array_name):
        recipe = self.extract_recipe()
        match = re.search(rf"^{array_name}=\((.*?)\n\)", recipe, flags=re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match, f"missing {array_name} array in README recipe")
        return match.group(1).split()

    def test_recipe_matches_a0_prefix_and_digests_and_unsets_goroot(self):
        recipe = self.extract_recipe()
        self.assertIn("unset GOROOT\n", recipe)
        self.assertIn(f"PREFIX={driver.A0_ARM64_TOOLCHAIN_PREFIX}\n", recipe)
        self.assertGreaterEqual(recipe.count("env -u GOROOT GOTOOLCHAIN=local"), 3)
        joined = recipe.replace("\\\n", " ")
        for ver, expected in driver.A0_ARM64_TOOLCHAIN_DIGESTS.items():
            pattern = (
                rf"^run_pin\s+{re.escape(ver)}\s+"
                rf"([0-9a-f]{{64}})\s+([0-9a-f]{{64}})\s+([0-9a-f]{{64}})\s*$"
            )
            match = re.search(pattern, joined, flags=re.MULTILINE)
            self.assertIsNotNone(match, f"missing run_pin invocation with 3 SHA-256 digests for {ver}")
            self.assertEqual(match.group(1), expected["go_bin_sha256"])
            self.assertEqual(match.group(2), expected["compile_sha256"])
            self.assertEqual(match.group(3), expected["internal/poll/fd_unix.go"])

    def test_run_required_enforces_exact_once_pass_skip_and_exit(self):
        defs = self.extract_recipe_definitions()
        positive = self.run_bash(
            defs
            + 'REQ=(TestAlpha TestBeta)\n'
            + 'run_required REQ printf -- "--- PASS: TestAlpha (0.01s)\\n--- PASS: TestBeta (0.02s)\\nPASS\\n"\n'
        )
        self.assertEqual(positive.returncode, 0, positive.stderr)

        cases = (
            (
                "missing_pass",
                'printf -- "--- PASS: TestAlpha (0.01s)\\nPASS\\n"',
                "TestBeta",
            ),
            (
                "prefix_collision_not_counted",
                'printf -- "--- PASS: TestAlphaExtra (0.01s)\\n--- PASS: TestBeta (0.02s)\\nPASS\\n"',
                "TestAlpha",
            ),
            (
                "indented_subtest_pass_not_counted",
                'printf -- "    --- PASS: TestAlpha (0.01s)\\n--- PASS: TestBeta (0.02s)\\nPASS\\n"',
                "TestAlpha",
            ),
            (
                "duplicate_pass",
                'printf -- "--- PASS: TestAlpha (0.01s)\\n--- PASS: TestAlpha (0.01s)\\n--- PASS: TestBeta (0.02s)\\nPASS\\n"',
                "TestAlpha",
            ),
            (
                "top_level_skip",
                'printf -- "--- SKIP: TestAlpha (0.00s)\\n--- PASS: TestAlpha (0.01s)\\n--- PASS: TestBeta (0.02s)\\n"',
                "skipped",
            ),
            (
                "indented_subtest_skip",
                'printf -- "    --- SKIP: TestAlpha/sub (0.00s)\\n--- PASS: TestAlpha (0.01s)\\n--- PASS: TestBeta (0.02s)\\n"',
                "skipped",
            ),
            (
                "nonzero_exit_with_pass_lines",
                'sh -c \'printf -- "--- PASS: TestAlpha (0.01s)\\n--- PASS: TestBeta (0.02s)\\n"; exit 1\'',
                "",
            ),
        )
        for label, cmd, expected_stderr in cases:
            with self.subTest(label=label):
                proc = self.run_bash(defs + f"REQ=(TestAlpha TestBeta)\nrun_required REQ {cmd}\n")
                self.assertNotEqual(proc.returncode, 0, f"{label} unexpectedly succeeded")
                if expected_stderr:
                    self.assertIn(expected_stderr, proc.stderr)

    def test_run_pin_unsets_polluted_goroot_and_runs_both_suites_under_same_env(self):
        defs = self.extract_recipe_definitions()
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp).resolve() / "toolchains"
            _, trace_log, digests = self.make_stub_pin(prefix, "go1.26.11")
            script = (
                defs
                + f"PREFIX={shlex.quote(str(prefix))}\n"
                + 'export GOROOT=/usr/local/go GOTOOLCHAIN=auto\n'
                + f"run_pin go1.26.11 {digests['go_bin_sha256']} {digests['compile_sha256']} {digests['internal/poll/fd_unix.go']}\n"
            )
            proc = self.run_bash(script, env={"GOROOT": "/usr/local/go", "GOTOOLCHAIN": "auto"})
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            lines = trace_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 7, f"expected 5 go env + 2 go test calls, got: {lines}")
            for line in lines[:5]:
                self.assertIn("ARGS=env ", line)
            self.assertIn("ARGS=test -count=1", lines[5])
            self.assertIn("ARGS=test -race -count=1", lines[6])
            for line in lines:
                self.assertIn("|GOROOT_SET=|", line)
                self.assertIn("|GOTOOLCHAIN=local", line)

    def test_run_pin_rejects_polluted_go_env_before_launching_suites(self):
        defs = self.extract_recipe_definitions()
        bad_envs = (
            ("GOROOT", "/usr/local/go"),
            ("GOVERSION", "go1.27.0"),
            ("GOOS", "darwin"),
            ("GOARCH", "amd64"),
            ("GOTOOLCHAIN", "auto"),
        )
        for key, bad_val in bad_envs:
            with self.subTest(key=key, bad_val=bad_val):
                with tempfile.TemporaryDirectory() as tmp:
                    prefix = Path(tmp).resolve() / "toolchains"
                    _, trace_log, digests = self.make_stub_pin(prefix, "go1.26.11", env_overrides={key: bad_val})
                    script = (
                        defs
                        + f"PREFIX={shlex.quote(str(prefix))}\n"
                        + f"run_pin go1.26.11 {digests['go_bin_sha256']} {digests['compile_sha256']} {digests['internal/poll/fd_unix.go']}\n"
                    )
                    proc = self.run_bash(script, env={"GOROOT": "/usr/local/go"})
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(key, proc.stderr)
                    lines = trace_log.read_text(encoding="utf-8").splitlines()
                    self.assertFalse(any("ARGS=test " in line for line in lines), f"go test ran after {key} mismatch: {lines}")

    def test_run_pin_rejects_digest_mismatch_or_symlink_before_executing_go(self):
        defs = self.extract_recipe_definitions()
        for bad_field in ("go_bin_sha256", "compile_sha256", "internal/poll/fd_unix.go"):
            with self.subTest(bad_field=bad_field):
                with tempfile.TemporaryDirectory() as tmp:
                    prefix = Path(tmp).resolve() / "toolchains"
                    _, trace_log, digests = self.make_stub_pin(prefix, "go1.27.4")
                    bad_digests = dict(digests)
                    bad_digests[bad_field] = "0" * 64
                    script = (
                        defs
                        + f"PREFIX={shlex.quote(str(prefix))}\n"
                        + f"run_pin go1.27.4 {bad_digests['go_bin_sha256']} {bad_digests['compile_sha256']} {bad_digests['internal/poll/fd_unix.go']}\n"
                    )
                    proc = self.run_bash(script)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertFalse(trace_log.exists(), f"bin/go executed despite {bad_field} digest mismatch")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            real_prefix = root / "real"
            real_goroot, trace_log, digests = self.make_stub_pin(real_prefix, "go1.27.4")
            sym_prefix = root / "sym"
            sym_prefix.mkdir()
            (sym_prefix / "go1.27.4").symlink_to(real_goroot)
            script = (
                defs
                + f"PREFIX={shlex.quote(str(sym_prefix))}\n"
                + f"run_pin go1.27.4 {digests['go_bin_sha256']} {digests['compile_sha256']} {digests['internal/poll/fd_unix.go']}\n"
            )
            proc = self.run_bash(script)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(trace_log.exists(), "bin/go executed despite symlinked pin directory")


if __name__ == "__main__":
    unittest.main()
