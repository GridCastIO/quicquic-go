import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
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
        evidence = self.evidence("shutdown-join")
        evidence["facts"]["marked_group_datagrams"] = 1
        with self.assertRaisesRegex(ValueError, "marked_group_datagrams"):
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
            fake_proc.communicate.side_effect = [KeyboardInterrupt(), ("", "")]

            def record_killpg(pid, sig):
                events.append(("killpg", pid, sig))

            def record_capture(*cmd, **kwargs):
                events.append(("capture", cmd[:3]))
                raise subprocess.CalledProcessError(1, list(cmd))

            stderr_buf = io.StringIO()
            with (
                mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(driver.os, "killpg", side_effect=record_killpg),
                mock.patch.object(driver, "capture", side_effect=record_capture),
                mock.patch.object(driver.sys, "stderr", stderr_buf),
            ):
                with self.assertRaises(KeyboardInterrupt):
                    driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64")
            self.assertEqual(events[0][0], "killpg")
            self.assertEqual(events[1], ("capture", ("sudo", "-n", "chown")))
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
            fake_proc.kill.side_effect = PermissionError("sudo child owned by root")
            with (
                mock.patch.object(driver, "command_for", return_value=["sudo", "-n", "unshare", "-n", "sh", "-c", "sleep 30"]),
                mock.patch.object(driver, "with_evidence", side_effect=lambda c, _: c),
                mock.patch.object(driver, "read_loadavg", return_value="0.00 0.00 0.00"),
                mock.patch.object(driver.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(driver.os, "killpg", side_effect=PermissionError("not permitted")),
                mock.patch.object(driver, "capture", side_effect=subprocess.CalledProcessError(1, ["sudo", "-n", "kill"])) as mock_capture,
            ):
                record, failure = driver.run_instance("go1.26.11", "retry-fallback", fake_bin, out, arch="arm64", timeout=0.1)
            self.assertIsNotNone(failure)
            self.assertIn("timeout", failure)
            self.assertIn("cleanup", failure)
            self.assertIn("cleanup_error", record)
            # Confirm sudo kill fallback was attempted before falling back to recording cleanup_error
            kill_calls = [c for c in mock_capture.call_args_list if c.args[:3] == ("sudo", "-n", "kill")]
            self.assertEqual(len(kill_calls), 1)


if __name__ == "__main__":
    unittest.main()
