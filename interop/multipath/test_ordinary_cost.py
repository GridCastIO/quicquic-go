import copy
import hashlib
import struct
import time
import unittest
import tempfile
import contextlib
import io
import subprocess
import os
import select
import signal
import sys
import textwrap
import json
import re
import shutil
from pathlib import Path
from unittest import mock

import ordinary_cost as driver
import test_candidate_binding as binding_fixture
import powermetrics_wrapper
from test_powermetrics_wrapper import alive, fake_powermetrics, wait_gone, wrapper_command


def flow(label="ordinary", bytes_per_second=1000, control_p99=1000.0):
    return {
        "label": label,
        "series": [bytes_per_second] * driver.WINDOW_S,
        "useful_bytes": bytes_per_second * driver.WINDOW_S,
        "control": {"count": 6000, "p99_us": control_p99} if label == "ordinary" else None,
        "timeout_close": False,
        "close_cause": "",
        "multipath_negotiated": False,
    }


def metric(value, unit, source="fixture producer", **extra):
    return {"value": value, "unit": unit, "source": source, "available": True, **extra}


def unavailable(unit, reason="no producer", source="fixture producer"):
    return {"value": None, "unit": unit, "source": source, "available": False, "reason": reason}


# The collector strings the C1 Go producers emit, written out independently of the driver.
CPU_SOURCE = "getrusage(RUSAGE_SELF) user+system time, window end minus start"
LOST_SOURCE = "ConnectionStats().PacketsLost (recovery v1)"
USEFUL_SOURCE = "receiver-counted application bytes in the window, every flow"
RSS_SOURCE = {
    "linux-amd64": "/proc/self/status VmHWM",
    "linux-arm64": "/proc/self/status VmHWM",
    "darwin-arm64": "getrusage(RUSAGE_SELF).ru_maxrss",
}


def identity(platform):
    goos, goarch = driver.PROFILES[platform]["identity"]
    return {"profile": platform, "goos": goos, "goarch": goarch}


def observation(cell="stream-gso-on", profile="unregistered", round_=0, platform="linux-amd64", controller="reno", **changes):
    linux = platform in ("linux-amd64", "linux-arm64")
    amd64 = platform == "linux-amd64"
    negotiated = driver.PROFILES[platform]["negotiated_multipath"]
    rss_unit, scale = ("kB", 1024) if linux else ("bytes", 1)
    rss = 1000 if linux else 1024000
    connection = {"label": "ordinary", "timeout_close": False, "close_cause": "", "controller": controller,
                  "multipath_negotiated": False, "packets_lost_metric": metric(0, "packets", LOST_SOURCE), "packets_lost": 0}
    cells = list(driver.PROFILES[platform]["cells"])
    record = {
        "cell": cell,
        "profile": profile,
        "round": round_,
        "seed": driver.BASE_SEED + 100 * cells.index(cell) + round_,
        "mode": "campaign" if amd64 else "smoke",
        "platform_profile": platform,
        "controller": controller,
        "server": {
            "go": driver.GO_VERSION,
            "controller": controller,
            "platform": identity(platform),
            "granted": profile == "opted-in",
            "multipath_advertised": negotiated and profile == "opted-in",
            "gso_capable": linux and cell not in ("stream-gso-off", "datagram-batch-off"),
            "window_cpu_s": 60.0,
            "self_cpu": metric(60 * 10**9, "ns", CPU_SOURCE),
            "peak_rss_at_sample": metric(rss, rss_unit, RSS_SOURCE[platform], bytes=rss * scale),
            "peak_rss_end": metric(rss, rss_unit, RSS_SOURCE[platform], bytes=rss * scale),
            "write_errors": 0,
            "joined": profile == "opted-in",
            "application_send_call_boundary": driver.METRIC_BOUNDARIES["application_send_call"],
            "application_send_call": {"ordinary": {"count": 6000, "p99_us": 1000.0}},
            "connections": [connection],
        },
        "client": {"go": driver.GO_VERSION, "controller": controller, "platform": identity(platform),
                   "window_cpu_s": 30.0, "self_cpu": metric(30 * 10**9, "ns", CPU_SOURCE), "flows": [flow()]},
    }
    if linux:
        record["contaminated"] = False
        record["server"].update(rss_kb_at_20s=1000, rss_kb_end=1000)
    else:
        record["host_activity"] = {"status": "unavailable", "reason": "no host sampler selected"}
    if cell == "mixed-bulk":
        if profile == "opted-in":
            background = flow("background", 2000)
            background["multipath_negotiated"] = True
            background["paths"] = ["live", "live"]
            record["client"]["flows"].append(background)
        else:
            record["client"]["flows"] += [flow("background"), flow("background")]
        for background in record["client"]["flows"][1:]:
            row = copy.deepcopy(connection)
            row.update(label="background", multipath_negotiated=background["multipath_negotiated"])
            record["server"]["connections"].append(row)
    if cell == "stateless-pressure":
        record["client"]["flood"] = {"sent": 600000, "resets": 300000}
    record["client"]["useful_bytes"] = metric(sum(f["useful_bytes"] for f in record["client"]["flows"]), "bytes", USEFUL_SOURCE)
    record.update(changes)
    return record


def flows_labeled(record, label):
    return [item for item in record["client"]["flows"] if item["label"] == label]


def campaign():
    return [observation(cell, profile, round_) for cell, round_, profile, _ in driver.schedule()]


def pair_rounds(cell="stream-gso-on", opted=None):
    """Three matched rounds; opted edits each opted-in record."""
    pairs = []
    for round_ in range(driver.ROUNDS):
        control = observation(cell, "unregistered", round_)
        treated = observation(cell, "opted-in", round_)
        if opted:
            opted(treated)
        pairs.append((control, treated))
    return pairs


def idle(record, index):
    background = record["client"]["flows"][index]
    background["series"] = [0] * driver.WINDOW_S
    background["useful_bytes"] = 0
    resync_useful(record)


def resync_useful(record):
    record["client"]["useful_bytes"]["value"] = sum(f["useful_bytes"] for f in record["client"]["flows"])


def scale_goodput(record, factor):
    for item in record["client"]["flows"]:
        if item["label"] == "ordinary":
            item["series"] = [int(value * factor) for value in item["series"]]
            item["useful_bytes"] = sum(item["series"])
    resync_useful(record)


class ScheduleTests(unittest.TestCase):
    def test_thirty_six_fixed_instances(self):
        instances = driver.schedule()
        self.assertEqual(len(instances), 36)
        self.assertEqual(len({instance[:3] for instance in instances}), 36)
        self.assertEqual(len(driver.CELLS), 6)

    def test_profile_order_alternates_by_round(self):
        for round_ in range(driver.ROUNDS):
            pair = [i for i in driver.schedule() if i[0] == "mixed-bulk" and i[1] == round_]
            first = "unregistered" if round_ % 2 == 0 else "opted-in"
            self.assertEqual(pair[0][2], first)

    def test_pair_shares_its_seed_and_rounds_differ(self):
        seeds = {}
        for cell, round_, profile, seed in driver.schedule():
            seeds.setdefault((cell, round_), set()).add(seed)
        self.assertTrue(all(len(pair) == 1 for pair in seeds.values()))
        self.assertEqual(len({next(iter(pair)) for pair in seeds.values()}), 18)

    def test_only_off_arms_disable_acceleration(self):
        disabled = {name for name, cell in driver.CELLS.items() if cell["env"]}
        self.assertEqual(disabled, {"stream-gso-off", "datagram-batch-off"})


class AccountingTests(unittest.TestCase):
    def test_complete_campaign_passes(self):
        driver.check_accounting(campaign())

    def test_missing_or_duplicate_instance_fails(self):
        records = campaign()
        for bad in (records[1:], records + records[:1], []):
            with self.subTest(count=len(bad)), self.assertRaisesRegex(ValueError, "instances"):
                driver.check_accounting(bad)

    def test_wrong_toolchain_fails(self):
        record = observation()
        record["server"]["go"] = "go1.26.11"
        with self.assertRaisesRegex(ValueError, "toolchain"):
            driver.check_observation(record)

    def test_short_series_fails(self):
        record = observation()
        record["client"]["flows"][0]["series"].pop()
        with self.assertRaisesRegex(ValueError, "seconds"):
            driver.check_observation(record)

    def test_useful_bytes_must_match_series(self):
        record = observation()
        record["client"]["flows"][0]["useful_bytes"] += 1
        with self.assertRaisesRegex(ValueError, "useful bytes"):
            driver.check_observation(record)

    def test_profile_must_match_grant(self):
        record = observation(profile="opted-in")
        record["server"]["granted"] = False
        with self.assertRaisesRegex(ValueError, "grant"):
            driver.check_observation(record)
        record = observation(profile="unregistered")
        record["server"]["granted"] = True
        with self.assertRaisesRegex(ValueError, "grant"):
            driver.check_observation(record)

    def test_opted_in_must_return_write_authority(self):
        record = observation(profile="opted-in")
        record["server"]["joined"] = False
        with self.assertRaisesRegex(ValueError, "join"):
            driver.check_observation(record)

    def test_acceleration_must_match_cell(self):
        record = observation("stream-gso-on")
        record["server"]["gso_capable"] = False
        with self.assertRaisesRegex(ValueError, "acceleration"):
            driver.check_observation(record)
        record = observation("stream-gso-off")
        record["server"]["gso_capable"] = True
        with self.assertRaisesRegex(ValueError, "acceleration"):
            driver.check_observation(record)

    def test_mixed_baseline_must_represent_the_workload(self):
        record = observation("mixed-bulk", "unregistered")
        del record["client"]["flows"][2]
        resync_useful(record)
        with self.assertRaisesRegex(ValueError, "two independent"):
            driver.check_observation(record)
        record = observation("mixed-bulk", "opted-in")
        record["client"]["flows"][1]["multipath_negotiated"] = False
        with self.assertRaisesRegex(ValueError, "two-path"):
            driver.check_observation(record)
        record = observation("mixed-bulk", "opted-in")
        for paths in (["live"], ["live", "closed"]):
            record["client"]["flows"][1]["paths"] = paths
            with self.subTest(paths=paths), self.assertRaisesRegex(ValueError, "two-path"):
                driver.check_observation(record)

    def test_idle_background_is_a_workload_failure_not_a_record_error(self):
        """A valid record may show an idle background flow: the Reno thresholds judge it,
        and an unjudged smoke counts it as a failed workload."""
        for profile, index in (("opted-in", 1), ("unregistered", 2)):
            for controller in ("reno", "bbrv3"):
                record = observation("mixed-bulk", profile, controller=controller)
                idle(record, index)
                with self.subTest(profile=profile, controller=controller):
                    driver.check_observation(record)
                    self.assertEqual(driver.workload_failures(record),
                                     [f"{profile}: background delivered no useful bytes"])

    def test_stateless_cell_must_apply_pressure(self):
        record = observation("stateless-pressure")
        record["client"]["flood"]["sent"] = 0
        with self.assertRaisesRegex(ValueError, "pressure"):
            driver.check_observation(record)

    def test_missing_latency_samples_fail(self):
        record = observation()
        record["client"]["flows"][0]["control"]["count"] = 0
        with self.assertRaisesRegex(ValueError, "control"):
            driver.check_observation(record)
        record = observation()
        record["server"]["application_send_call"]["ordinary"]["count"] = 0
        with self.assertRaisesRegex(ValueError, "application send-call"):
            driver.check_observation(record)


class JudgmentTests(unittest.TestCase):
    def test_equal_profiles_pass(self):
        verdict = driver.judge_cell("stream-gso-on", pair_rounds())
        self.assertTrue(verdict["passed"], verdict["failures"])
        self.assertEqual(verdict["goodput_ratio"]["median"], 1.0)

    def test_goodput_floor_is_ninety_five_percent(self):
        for factor, passes in ((0.95, True), (0.94, False)):
            verdict = driver.judge_cell("stream-gso-on", pair_rounds(opted=lambda r: scale_goodput(r, factor)))
            with self.subTest(factor=factor):
                self.assertEqual(verdict["passed"], passes)

    def test_cpu_ceiling_is_one_hundred_ten_percent(self):
        def cpu(value):
            return lambda record: record["server"].update(window_cpu_s=value)

        self.assertTrue(driver.judge_cell("stream-gso-on", pair_rounds(opted=cpu(66.0)))["passed"])
        self.assertFalse(driver.judge_cell("stream-gso-on", pair_rounds(opted=cpu(66.5)))["passed"])

    def test_cpu_counts_all_useful_bytes_of_the_endpoint(self):
        def more_background(record):
            record["client"]["flows"][1]["series"] = [4000] * driver.WINDOW_S
            record["client"]["flows"][1]["useful_bytes"] = 4000 * driver.WINDOW_S

        verdict = driver.judge_cell("mixed-bulk", pair_rounds("mixed-bulk", more_background))
        # Control delivers 3,000 B/s and opted-in 5,000 B/s for the same CPU.
        self.assertAlmostEqual(verdict["cpu_per_useful_byte_ratio"]["median"], 0.6)

    def test_latency_limit_is_the_larger_allowance(self):
        def latency(value):
            def apply(record):
                record["client"]["flows"][0]["control"]["p99_us"] = value
            return apply

        # A 1,000 us baseline allows baseline + 1 ms, which is the larger.
        self.assertTrue(driver.judge_cell("stream-gso-on", pair_rounds(opted=latency(2000.0)))["passed"])
        self.assertFalse(driver.judge_cell("stream-gso-on", pair_rounds(opted=latency(2001.0)))["passed"])

        def slow_base(rounds):
            for control, _ in rounds:
                control["client"]["flows"][0]["control"]["p99_us"] = 20000.0
            return rounds

        # A 20 ms baseline allows 110%, which is the larger.
        self.assertTrue(driver.judge_cell("stream-gso-on", slow_base(pair_rounds(opted=latency(22000.0))))["passed"])
        self.assertFalse(driver.judge_cell("stream-gso-on", slow_base(pair_rounds(opted=latency(22001.0))))["passed"])

    def test_application_send_call_is_judged_separately(self):
        def slow(record):
            record["server"]["application_send_call"]["ordinary"]["p99_us"] = 5000.0

        verdict = driver.judge_cell("stream-gso-on", pair_rounds(opted=slow))
        self.assertFalse(verdict["passed"])
        self.assertIn("application send-call p99", verdict["failures"][0])

    def test_median_decides_and_range_reports(self):
        rounds = pair_rounds()
        scale_goodput(rounds[0][1], 0.5)
        scale_goodput(rounds[2][1], 1.1)
        verdict = driver.judge_cell("stream-gso-on", rounds)
        self.assertTrue(verdict["passed"], verdict["failures"])
        self.assertEqual(verdict["goodput_ratio"]["range"], [0.5, 1.1])

    def test_timeout_close_fails_in_any_round(self):
        rounds = pair_rounds()
        rounds[1][1]["client"]["flows"][0]["timeout_close"] = True
        verdict = driver.judge_cell("stream-gso-on", rounds)
        self.assertFalse(verdict["passed"])
        self.assertIn("timeout", verdict["failures"][0])
        rounds = pair_rounds()
        rounds[1][1]["server"]["connections"][0]["timeout_close"] = True
        self.assertFalse(driver.judge_cell("stream-gso-on", rounds)["passed"])

    def test_unbounded_memory_fails_in_any_round(self):
        rounds = pair_rounds()
        rounds[0][1]["server"]["rss_kb_end"] = 1101
        verdict = driver.judge_cell("stream-gso-on", rounds)
        self.assertFalse(verdict["passed"])
        self.assertIn("memory", verdict["failures"][0])
        rounds = pair_rounds()
        rounds[0][1]["server"]["rss_kb_end"] = 1100
        self.assertTrue(driver.judge_cell("stream-gso-on", rounds)["passed"])

    def test_empty_second_breaks_fair_progress(self):
        rounds = pair_rounds("mixed-bulk")
        background = rounds[2][1]["client"]["flows"][1]
        background["series"][30] = 0
        background["useful_bytes"] = sum(background["series"])
        verdict = driver.judge_cell("mixed-bulk", rounds)
        self.assertFalse(verdict["passed"])
        self.assertIn("fair progress", verdict["failures"][0])

    def test_control_starvation_is_reported_not_judged(self):
        rounds = pair_rounds()
        control = rounds[0][0]["client"]["flows"][0]
        control["series"][3] = 0
        control["useful_bytes"] = sum(control["series"])
        verdict = driver.judge_cell("stream-gso-on", rounds)
        self.assertTrue(verdict["passed"], verdict["failures"])
        self.assertEqual(verdict["empty_seconds"]["unregistered"], [1, 0, 0])

    def test_ordinary_and_background_are_reported_separately(self):
        verdict = driver.judge_cell("mixed-bulk", pair_rounds("mixed-bulk"))
        self.assertEqual(verdict["background_bytes"]["unregistered"], [2000 * driver.WINDOW_S] * 3)
        self.assertEqual(verdict["background_bytes"]["opted-in"], [2000 * driver.WINDOW_S] * 3)

    def test_stateless_share_is_reported(self):
        rounds = pair_rounds("stateless-pressure")
        verdict = driver.judge_cell("stateless-pressure", rounds)
        self.assertEqual(verdict["stateless_reset_share"]["opted-in"], [0.5, 0.5, 0.5])

    def test_summary_lists_every_cell(self):
        summary = driver.summarize(campaign())
        self.assertEqual(sorted(summary["cells"]), sorted(driver.CELLS))
        self.assertTrue(summary["passed"])

    def test_one_failed_cell_fails_the_summary(self):
        records = copy.deepcopy(campaign())
        for record in records:
            if record["cell"] == "mixed-bulk" and record["profile"] == "opted-in":
                scale_goodput(record, 0.5)
        summary = driver.summarize(records)
        self.assertFalse(summary["passed"])
        self.assertEqual(summary["failed_cells"], ["mixed-bulk"])


class ContaminationTests(unittest.TestCase):
    def test_limit_scales_with_the_observation(self):
        self.assertAlmostEqual(driver.foreign_limit_s(70), 3.5)

    def test_contaminated_pair_reruns_once(self):
        clean, dirty = {"contaminated": False}, {"contaminated": True}
        self.assertFalse(driver.rerun_due([clean, clean], attempt=0, reruns_used=0))
        self.assertTrue(driver.rerun_due([clean, dirty], attempt=0, reruns_used=0))
        self.assertFalse(driver.rerun_due([clean, dirty], attempt=1, reruns_used=1))

    def test_rerun_budget_is_finite(self):
        dirty = {"contaminated": True}
        self.assertFalse(driver.rerun_due([dirty, dirty], attempt=0, reruns_used=driver.MAX_RERUN_PAIRS))

    def test_rerun_never_reads_a_result(self):
        # The rule sees only the contamination flag, whatever the goodput says.
        slow = {"contaminated": False, "client": {"flows": [{"useful_bytes": 0}]}}
        self.assertFalse(driver.rerun_due([slow, slow], attempt=0, reruns_used=0))

    def test_flagged_observation_is_reported(self):
        records = campaign()
        records[0]["contaminated"] = True
        summary = driver.summarize(records)
        self.assertEqual(summary["contaminated_observations"], 1)
        self.assertFalse(summary["passed"], "unreplaced contamination cannot qualify")


class ExecutionTests(unittest.TestCase):
    def invoke(self, root, extra=(), failure=None, edit=None, platform="linux-amd64", sampler=None, role_s=0):
        binary = root / "fixture"
        binary.write_bytes(b"fixture identity")
        real_popen = subprocess.Popen
        output = root / "output"
        processes = []

        class Process:
            returncode = None

            def wait(self, timeout=None):
                time.sleep(role_s)
                if failure == "timeout" and timeout is not None:
                    raise subprocess.TimeoutExpired("fixture", timeout)
                self.returncode = 7 if failure == "exit" else 0
                return self.returncode

            def kill(self):
                self.returncode = -9

        def launch(command, env=None, stdout=None, **kwargs):
            if env is None or "ORDINARY_COST_SPEC" not in env:
                return real_popen(command, stdout=stdout, **kwargs)
            if failure == "launch" and processes:
                raise OSError("second child launch failed")
            spec = json.loads(env["ORDINARY_COST_SPEC"])
            process = Process()
            processes.append(process)
            stdout.write("--- PASS: TestOrdinaryCostRole (0.01s)\n")
            record = observation(spec["cell"], spec["profile"], platform=platform, controller=spec["controller"])
            for argument in command:
                if argument.startswith("-test.cpuprofile=") and failure != "missing-profile":
                    Path(argument.split("=", 1)[1]).write_bytes(b"profile")
            if edit:
                edit(record)
            if failure != "missing":
                Path(spec["output"]).write_text(json.dumps(record[spec["role"]]))
            return process

        with contextlib.ExitStack() as stack:
            for name, value in (("wait_quiet", {}), ("schedstat_running_ns", dict.fromkeys(driver.FIXTURE_CPUS, 0)),
                                ("softirqd_ns", 0)):
                stack.enter_context(mock.patch.object(driver, name, return_value=value))
            system, machine = driver.PROFILES[platform]["host"]
            stack.enter_context(mock.patch.object(driver.platform, "platform", return_value=f"{system}-test"))
            stack.enter_context(mock.patch.object(driver.platform, "system", return_value=system))
            stack.enter_context(mock.patch.object(driver.platform, "machine", return_value=machine))
            if sampler is not None:
                stack.enter_context(mock.patch.object(driver, "powermetrics_command", return_value=sampler))
            # Stand-in binaries: the binding itself is exercised by NativeBindingTests, and a
            # Linux profile must never reach it.
            stack.enter_context(mock.patch.object(driver.candidate_binding, "bind", side_effect=(
                stub_binding if platform == driver.DARWIN else AssertionError("bound off Darwin"))))
            stack.enter_context(mock.patch.object(driver.shutil, "which", return_value="taskset"))
            stack.enter_context(mock.patch.object(driver.subprocess, "run", return_value=mock.Mock(stdout=f"fixture: {driver.GO_VERSION}\n")))
            stack.enter_context(mock.patch.object(driver.subprocess, "Popen", side_effect=launch))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            code = driver.main(["--candidate", "a" * 40, "--binary", str(binary), "--output", str(output),
                                "--remaining-instances", "42", "--remaining-host-seconds", "6000",
                                "--timeout-seconds", "135", *extra])
        return code, json.loads((output / "summary.json").read_text()), processes

    def exercise_sigterm_during_roles(self, native=False):
        """Real process ownership, fake workload: interrupt only after main starts waiting.
        The native profile also owns a host sampler, which must be reaped too."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "fixture").write_bytes(b"fake-role fixture")
            bootstrap = textwrap.dedent("""
                import json, os, subprocess, sys
                from pathlib import Path
                from types import SimpleNamespace
                sys.path.insert(0, sys.argv[3])
                import ordinary_cost as driver
                root, ready = Path(sys.argv[1]), int(sys.argv[2])
                pids = []
                class FakeRole(subprocess.Popen):
                    def __init__(self, command, **kwargs):
                        # Roles wait for a signal; the sampler stops when its stdin closes.
                        child = "import sys; sys.stdin.read()" if command == ["sampler"] else "import signal; signal.pause()"
                        super().__init__([sys.executable, "-c", child], **kwargs)
                        pids.append(self.pid)
                        (root / "pids.json").write_text(json.dumps(pids))
                    def wait(self, timeout=None):
                        if timeout is not None:
                            os.write(ready, b"waiting")
                        code = super().wait(timeout=timeout)
                        with (root / "reaped.txt").open("a") as file:
                            file.write(str(self.pid) + "\\n")
                        return code
                driver.subprocess.Popen = FakeRole
                driver.subprocess.run = lambda *a, **kw: SimpleNamespace(stdout="fixture: " + driver.GO_VERSION + "\\n")
                native = sys.argv[4] == "native"
                driver.platform.system = lambda: "Darwin" if native else "Linux"
                driver.platform.machine = lambda: "arm64" if native else "x86_64"
                driver.platform.platform = lambda: "test"
                driver.powermetrics_command = lambda: ["sampler"]
                driver.shutil.which = lambda _: "taskset"
                driver.wait_quiet = lambda _: {}
                driver.schedstat_running_ns = lambda: dict.fromkeys(driver.FIXTURE_CPUS, 0)
                driver.softirqd_ns = lambda: 0
                driver.candidate_binding.bind = lambda source, candidate, binaries, tree=None: {
                    "source": {"commit": candidate, "tree": "b" * 40, "head_tree": "b" * 40, "clean": True},
                    "bindings": {name: {"method": "stub"} for name in binaries}}
                extra = ["--platform-profile", "darwin-arm64", "--smoke-cell", "stream", "--host-sampler", "powermetrics"] if native else []
                sys.exit(driver.main([
                    "--candidate", "a" * 40, "--binary", str(root / "fixture"), "--output", str(root / "output"),
                    "--remaining-instances", "36", "--remaining-host-seconds", "5000", "--timeout-seconds", "135", *extra,
                ]))
            """)
            read_fd, write_fd = os.pipe()
            process = subprocess.Popen([sys.executable, "-c", bootstrap, str(root), str(write_fd),
                                        str(Path(driver.__file__).parent), "native" if native else "linux"], pass_fds=(write_fd,),
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            os.close(write_fd)
            pids = []
            try:
                ready, _, _ = select.select([read_fd], [], [], 10)
                self.assertTrue(ready, "driver did not reach the role wait")
                self.assertEqual(os.read(read_fd, 7), b"waiting")
                pids = json.loads((root / "pids.json").read_text())
                self.assertEqual(len(pids), 3 if native else 2)
                process.send_signal(signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 1, stderr.decode())
                summary = json.loads((root / "output" / "summary.json").read_text())
                self.assertFalse(summary["passed"])
                self.assertEqual(summary["instances_charged"], 1)
                self.assertEqual(summary["attempts"][0]["status"], "failed")
                self.assertIn("SIGTERM", summary["attempts"][0]["error"])
                self.assertGreater(summary["host_seconds_charged"], 0)
                self.assertCountEqual([int(pid) for pid in (root / "reaped.txt").read_text().splitlines()], pids)
                for pid in pids:
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)
            finally:
                os.close(read_fd)
                if process.poll() is None:
                    process.kill()
                process.communicate()
                # Also clean up a deliberately failing pre-fix driver reproduction.
                for pid in pids:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_failed_child_or_check_retains_charge_and_reaps_peers(self):
        for failure in ("launch", "exit", "timeout", "missing", "invalid", "baseline-write", "baseline-close", "baseline-timeout"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                def invalidate(record):
                    if failure == "invalid":
                        record["server"]["application_send_call"]["ordinary"]["p99_us"] = float("nan")
                    elif failure == "baseline-write":
                        record["server"]["write_errors"] = 1
                    else:
                        record["client"]["flows"][0].update(close_cause="failed connection", timeout_close=failure == "baseline-timeout")
                code, summary, processes = self.invoke(Path(temporary), failure=failure,
                                                       edit=invalidate if failure == "invalid" or failure.startswith("baseline-") else None)
                self.assertEqual(code, 1)
                self.assertEqual(summary["instances_charged"], 1)
                self.assertGreater(summary["host_seconds_charged"], 0)
                self.assertEqual(summary["attempts"][0]["status"], "failed")
                self.assertTrue(summary["attempts"][0]["error"])
                self.assertTrue(all(process.returncode is not None for process in processes))
                self.assertFalse(summary["campaign_complete"])
        self.exercise_sigterm_during_roles()

    def test_insufficient_allowance_launches_nothing(self):
        for extra in (("--remaining-instances", "35"), ("--remaining-host-seconds", "100")):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as temporary:
                code, summary, processes = self.invoke(Path(temporary), extra)
                self.assertEqual(code, 1)
                self.assertEqual(processes, [])
                self.assertEqual(summary["instances_charged"], 0)
                self.assertIn("insufficient", summary["error"])

    def test_campaign_tolerance_failure_exits_nonzero(self):
        for failure in ("goodput", "idle background", "write", "close", "timeout"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                def fail(record):
                    if record["cell"] != "mixed-bulk" or record["profile"] != driver.OPTED_IN:
                        return
                    if failure == "goodput":
                        scale_goodput(record, 0.5)
                    elif failure == "idle background":
                        idle(record, 1)  # judged by the existing fair-progress rule
                    elif failure == "write":
                        record["server"]["write_errors"] = 1
                    else:
                        record["server"]["connections"][0].update(close_cause="failed connection", timeout_close=failure == "timeout")
                code, summary, _ = self.invoke(Path(temporary), edit=fail)
                self.assertEqual(code, 1)
                self.assertEqual(summary["failed_cells"], ["mixed-bulk"])
                self.assertEqual(summary["instances_charged"], 36)
                self.assertTrue(summary["campaign_complete"])
                self.assertEqual(sorted(driver.CELLS), sorted(summary["cells"]))
                self.assertFalse(summary["cells"]["mixed-bulk"]["passed"])

    def test_bbr_diagnostic_selects_and_records_both_roles(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            code, summary, processes = self.invoke(root, ("--diagnostic-cell", "stateless-pressure", "--controller", "bbrv3"))
            self.assertEqual(code, 0)
            self.assertEqual(len(processes), 4)
            self.assertEqual(summary["controller"], "bbrv3")
            self.assertTrue(summary["timing_eligible"])
            records = [json.loads(line) for line in (root / "output" / "diagnostic.jsonl").read_text().splitlines()]
            for record in records:
                self.assertEqual(record["controller"], "bbrv3")
                for role in ("server", "client"):
                    self.assertEqual(record[role]["controller"], "bbrv3")
            with self.assertRaises(ValueError):
                driver.check_accounting(records)

    def test_controller_mismatch_keeps_failed_attempt(self):
        with tempfile.TemporaryDirectory() as temporary:
            def mismatch(record):
                record["client"]["controller"] = "reno"
            code, summary, _ = self.invoke(Path(temporary),
                ("--diagnostic-cell", "stateless-pressure", "--controller", "bbrv3"), edit=mismatch)
            self.assertEqual(code, 1)
            self.assertEqual(summary["instances_charged"], 1)
            self.assertIn("controller", summary["error"])

    def test_profiling_requires_both_profiles_and_is_not_timing_evidence(self):
        for failure in (None, "missing-profile"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                code, summary, _ = self.invoke(root,
                    ("--diagnostic-cell", "stateless-pressure", "--controller", "bbrv3", "--cpu-profile"), failure=failure)
                self.assertEqual(code, int(failure is not None))
                self.assertTrue(summary["cpu_profile"])
                self.assertFalse(summary["timing_eligible"])
                if failure:
                    self.assertIn("missing CPU profile", summary["error"])
                    self.assertEqual(summary["instances_charged"], 1)
                else:
                    records = [json.loads(line) for line in (root / "output" / "diagnostic.jsonl").read_text().splitlines()]
                    for record in records:
                        self.assertFalse(record["timing_eligible"])
                        self.assertEqual(set(record["cpu_profiles"]), {"server", "client"})
                        for path in record["cpu_profiles"].values():
                            self.assertTrue(Path(path).is_file())

    def test_bbr_runs_every_linux_workload_outside_the_campaign(self):
        for cell in ("stream-gso-on", "datagram-batch-on", "mixed-bulk"):
            with self.subTest(cell=cell), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                code, summary, processes = self.invoke(root, ("--smoke-cell", cell, "--controller", "bbrv3"))
                self.assertEqual(code, 0, summary.get("error"))
                self.assertEqual(len(processes), 4)
                records = [json.loads(line) for line in (root / "output" / "smoke.jsonl").read_text().splitlines()]
                for record in records:
                    for connection in record["server"]["connections"]:
                        self.assertTrue(connection["packets_lost_metric"]["available"])
                self.assertEqual(summary["observations"]["packets_lost"], {"unregistered": [0], "opted-in": [0]})

    def test_only_reno_and_the_historical_bbr_diagnostic_are_judged(self):
        def slow(record):
            if record["profile"] == driver.OPTED_IN:
                scale_goodput(record, 0.5)

        for controller, cell, judged in (("bbrv3", "mixed-bulk", False), ("bbrv3", "stream-gso-on", False),
                                         ("bbrv3", "stateless-pressure", True), ("reno", "mixed-bulk", True)):
            with self.subTest(controller=controller, cell=cell), tempfile.TemporaryDirectory() as temporary:
                code, summary, _ = self.invoke(Path(temporary), ("--smoke-cell", cell, "--controller", controller), edit=slow)
                self.assertEqual(summary["judged"], judged)
                self.assertEqual(code, int(judged), summary.get("error"))
                self.assertEqual(summary["passed"], not judged)
                if judged:
                    self.assertFalse(summary["diagnostic"]["passed"])
                else:
                    self.assertIn("observations", summary["judgment"])
                    self.assertNotIn("diagnostic", summary)
                    self.assertEqual(summary["workload_failures"], [])
                    self.assertTrue({"passed", "failures"}.isdisjoint(summary["observations"]))
                    self.assertLess(summary["observations"]["goodput_ratio"]["median"], 0.95, "the ratio is still reported")

    def test_unjudged_bbr_smoke_fails_on_a_failed_transfer(self):
        def broken(failure):
            def edit(record):
                if record["profile"] != driver.OPTED_IN:
                    return
                if failure == "write":
                    record["server"]["write_errors"] = 1
                elif failure == "timeout":
                    record["client"]["flows"][0]["timeout_close"] = True
                else:
                    record["server"]["connections"][0]["close_cause"] = "failed connection"
            return edit

        for failure in ("write", "close", "timeout"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                code, summary, _ = self.invoke(Path(temporary), ("--smoke-cell", "stream-gso-on", "--controller", "bbrv3"),
                                               edit=broken(failure))
                self.assertEqual(code, 1, summary.get("error"))
                self.assertFalse(summary["judged"])
                self.assertTrue(summary["workload_failures"])

    def test_unjudged_bbr_mixed_bulk_fails_on_an_idle_background_flow(self):
        def edit(record):
            if record["profile"] == driver.OPTED_IN:
                idle(record, 1)

        with tempfile.TemporaryDirectory() as temporary:
            code, summary, _ = self.invoke(Path(temporary), ("--smoke-cell", "mixed-bulk", "--controller", "bbrv3"),
                                           edit=edit)
        self.assertEqual(code, 1, summary)
        self.assertFalse(summary["passed"])
        self.assertNotIn("error", summary)
        self.assertEqual(summary["workload_failures"], ["opted-in: background delivered no useful bytes"])

    def test_unsupported_bbr_or_profiling_campaign_launches_nothing(self):
        for extra in (("--controller", "bbrv3"),
                      ("--cpu-profile",),
                      ("--smoke-cell", "stream"),
                      ("--host-sampler", "powermetrics", "--smoke-cell", "stream-gso-on")):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                    self.invoke(root, extra)
                self.assertEqual(caught.exception.code, 2)
                self.assertFalse((root / "output").exists())

    def test_diagnostic_is_charged_and_cannot_complete_campaign(self):
        for option in ("--smoke-cell", "--diagnostic-cell"):
            with self.subTest(option=option), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                code, summary, _ = self.invoke(root, (option, "stateless-pressure"))
                self.assertEqual(code, 0)
                self.assertEqual(summary["instances_charged"], 2)
                self.assertFalse(summary["campaign_complete"])
                self.assertNotEqual(summary["mode"], "campaign")
                self.assertIn("neither native return nor peer delivery", summary["metric_boundaries"]["application_send_call"])
                self.assertEqual(summary["diagnostic"]["stateless_offered_packets"][driver.OPTED_IN], [600000])
                records = [json.loads(line) for line in (root / "output" / f"{summary['mode']}.jsonl").read_text().splitlines()]
                with self.assertRaises(ValueError):
                    driver.check_accounting(records)



class RevalidationTests(unittest.TestCase):
    """An affected-cell rerun of the Reno inventory, as B5 reran mixed bulk (#1044)."""

    def test_affected_cell_revalidation_reruns_only_that_cell(self):
        instances = driver.schedule(["mixed-bulk"])
        self.assertEqual(6, len(instances))
        self.assertEqual({"mixed-bulk"}, {cell for cell, _, _, _ in instances})
        records = [observation(cell, profile, round_) for cell, round_, profile, _ in instances]
        summary = driver.summarize(records, ["mixed-bulk"])
        self.assertEqual(["mixed-bulk"], sorted(summary["cells"]))
        with self.assertRaisesRegex(ValueError, "do not match"):
            driver.check_accounting(records)
        with self.assertRaisesRegex(ValueError, "not in the inventory"):
            driver.schedule(["no-such-cell"])


class MetricRecordTests(unittest.TestCase):
    """Every metric names its unit and producer, and an unavailable one has no value."""

    def test_empty_server_cannot_supply_a_zero_loss_count(self):
        record = observation()
        record["server"]["connections"] = []
        with self.assertRaisesRegex(ValueError, "connections"):
            driver.check_observation(record)

    def test_loss_requires_the_complete_connection_population(self):
        for profile in (driver.CONTROL, driver.OPTED_IN):
            record = observation("mixed-bulk", profile)
            rows = record["server"]["connections"]
            rows.reverse()  # Accept order need not match the order of client dials.
            rows[0]["packets_lost"] = rows[0]["packets_lost_metric"]["value"] = 9
            driver.check_observation(record)
            for name, edit in (("missing positive row", lambda r: r.pop(0)),
                               ("wrong label", lambda r: r[0].update(label="ordinary")),
                               ("extra row", lambda r: r.append(r[0]))):
                with self.subTest(profile=profile, case=name):
                    altered = copy.deepcopy(record)
                    edit(altered["server"]["connections"])
                    with self.assertRaisesRegex(ValueError, "connections"):
                        driver.check_observation(altered)

    def test_mixed_role_must_match_server_negotiation(self):
        record = observation("mixed-bulk", driver.OPTED_IN)
        ordinary, background = record["server"]["connections"]
        background["packets_lost"] = background["packets_lost_metric"]["value"] = 9
        driver.check_observation(record)
        for index, value in enumerate((0, 1)):
            altered = copy.deepcopy(record)
            altered["server"]["connections"][index]["multipath_negotiated"] = value
            with self.assertRaisesRegex(ValueError, "multipath_negotiated"):
                driver.check_observation(altered)
        ordinary["label"], background["label"] = "background", "ordinary"
        with self.assertRaisesRegex(ValueError, "multipath_negotiated"):
            driver.check_observation(record)
        ordinary["label"] = "ordinary"
        record["server"]["connections"][1] = dict(ordinary, label="background")
        with self.assertRaisesRegex(ValueError, "multipath_negotiated"):
            driver.check_observation(record)

    def test_reno_zero_is_a_counted_zero(self):
        record = observation()
        driver.check_observation(record)
        rounds = pair_rounds()
        self.assertEqual(driver.judge_cell("stream-gso-on", rounds)["packets_lost"]["opted-in"], [0, 0, 0])

    def test_bbr_loss_is_measured(self):
        record = observation(cell="stateless-pressure", controller="bbrv3")
        driver.check_observation(record)
        self.assertIn("packets_lost", record["server"]["connections"][0])
        verdict = driver.judge_cell("stateless-pressure", [(record, observation("stateless-pressure", "opted-in", controller="bbrv3"))])
        self.assertEqual(verdict["packets_lost"], {"unregistered": [0], "opted-in": [0]})

    def test_fabricated_or_missing_loss_fails(self):
        record = observation(controller="bbrv3")
        record["server"]["connections"][0]["packets_lost_metric"] = metric(0, "packets", "ConnectionStats().PacketsLost")
        with self.assertRaisesRegex(ValueError, "lost"):
            driver.check_observation(record)
        record = observation(controller="bbrv3")
        record["server"]["connections"][0]["packets_lost"] = 1
        with self.assertRaisesRegex(ValueError, "lost"):
            driver.check_observation(record)
        record = observation()
        record["server"]["connections"][0]["packets_lost_metric"] = unavailable("packets", source=LOST_SOURCE)
        with self.assertRaisesRegex(ValueError, "lost"):
            driver.check_observation(record)

    def test_malformed_metric_fails(self):
        cases = {
            "missing": lambda r: r["server"].pop("self_cpu"),
            "value without availability": lambda r: r["server"]["self_cpu"].update(available=False),
            "unavailable without reason": lambda r: r["server"].update(self_cpu=unavailable("ns", "", CPU_SOURCE)),
            "no source": lambda r: r["client"]["self_cpu"].update(source=""),
            "negative": lambda r: r["client"]["self_cpu"].update(value=-1),
            "float": lambda r: r["client"]["self_cpu"].update(value=1.5),
            "wrong unit": lambda r: r["client"]["self_cpu"].update(unit="s"),
        }
        for name, edit in cases.items():
            record = observation()
            edit(record)
            with self.subTest(name), self.assertRaisesRegex(ValueError, "metric|self_cpu"):
                driver.check_observation(record)

    def test_both_representations_of_a_reading_agree(self):
        cases = {
            "rss alias": lambda r: r["server"].update(rss_kb_end=2000),
            "cpu seconds": lambda r: r["server"].update(window_cpu_s=1.0),
            "client cpu seconds": lambda r: r["client"].update(window_cpu_s=31.0),
            "non-string source": lambda r: r["server"]["self_cpu"].update(source=["getrusage"]),
        }
        for name, edit in cases.items():
            record = observation()
            edit(record)
            with self.subTest(name), self.assertRaisesRegex(ValueError, "alias|window_cpu_s|metric"):
                driver.check_observation(record)
        # Go's Duration.Seconds() of the same nanoseconds is the same reading.
        record = observation()
        record["server"]["self_cpu"]["value"] = 123_456_789_123
        record["server"]["window_cpu_s"] = 123_456_789_123 / 1e9
        driver.check_observation(record)

    def test_unavailable_cpu_is_not_window_evidence(self):
        """The producer marks only a negative CPU interval unavailable; window_cpu_s is a
        required positive reading of that same interval, so no record can carry both."""
        for platform in ("linux-amd64", "darwin-arm64"):
            for role in ("server", "client"):
                for seconds in (60.0, -0.5):
                    record = observation("stream" if platform == "darwin-arm64" else "stream-gso-on", platform=platform)
                    record[role]["self_cpu"] = unavailable("ns", "negative CPU interval", CPU_SOURCE)
                    record[role]["window_cpu_s"] = seconds
                    with self.subTest(platform=platform, role=role, seconds=seconds), \
                            self.assertRaisesRegex(ValueError, "self_cpu is unavailable"):
                        driver.check_observation(record)

    def test_useful_bytes_metric_matches_the_flows(self):
        record = observation("mixed-bulk")
        record["client"]["useful_bytes"]["value"] += 1
        with self.assertRaisesRegex(ValueError, "useful"):
            driver.check_observation(record)

    def test_rss_units_and_normalization(self):
        for platform, unit, scale in (("linux-amd64", "kB", 1024), ("darwin-arm64", "bytes", 1)):
            cell = driver.PROFILES[platform]["cells"]
            record = observation(next(iter(cell)), platform=platform)
            driver.check_observation(record)
            self.assertEqual(record["server"]["peak_rss_end"]["bytes"], record["server"]["peak_rss_end"]["value"] * scale)
            for edit in (lambda r: r["server"]["peak_rss_end"].update(bytes=r["server"]["peak_rss_end"]["bytes"] + 1),
                         lambda r: r["server"]["peak_rss_end"].update(unit="bytes" if unit == "kB" else "kB")):
                record = observation(next(iter(cell)), platform=platform)
                edit(record)
                with self.subTest(platform=platform), self.assertRaisesRegex(ValueError, "RSS"):
                    driver.check_observation(record)

    def test_c1_sources_are_the_profile_collectors(self):
        def first_cell(platform):
            return next(iter(driver.PROFILES[platform]["cells"]))
        for platform in ("linux-amd64", "darwin-arm64"):
            for controller in ("reno", "bbrv3"):
                driver.check_observation(observation(first_cell(platform), platform=platform, controller=controller))

        def rejects(record, field, expected):
            with self.assertRaisesRegex(ValueError, f"{field}: source must be {re.escape(repr(expected))}"):
                driver.check_observation(record)

        # Each profile names its own RSS collector; the other profile's is no reading here.
        foreign = {"linux-amd64": RSS_SOURCE["darwin-arm64"], "darwin-arm64": RSS_SOURCE["linux-amd64"]}
        for platform, other in foreign.items():
            for field in ("peak_rss_at_sample", "peak_rss_end"):
                record = observation(first_cell(platform), platform=platform)
                record["server"][field]["source"] = other
                with self.subTest(platform=platform, field=field):
                    rejects(record, field, RSS_SOURCE[platform])
        fields = {
            "server self_cpu": (lambda r: r["server"]["self_cpu"], "self_cpu", CPU_SOURCE),
            "client self_cpu": (lambda r: r["client"]["self_cpu"], "self_cpu", CPU_SOURCE),
            "packets_lost_metric": (lambda r: r["server"]["connections"][0]["packets_lost_metric"], "packets_lost_metric", LOST_SOURCE),
            "useful_bytes": (lambda r: r["client"]["useful_bytes"], "useful_bytes", USEFUL_SOURCE),
        }
        for platform in ("linux-amd64", "darwin-arm64"):
            for controller in ("reno", "bbrv3"):
                for name, (get, field, expected) in fields.items():
                    record = observation(first_cell(platform), platform=platform, controller=controller)
                    get(record)["source"] = "fixture producer"
                    with self.subTest(platform=platform, controller=controller, metric=name):
                        rejects(record, field, expected)
            for role in ("server", "client"):
                record = observation(first_cell(platform), platform=platform)
                record[role]["self_cpu"] = unavailable("ns", "negative CPU interval", "fixture producer")
                with self.subTest(platform=platform, unavailable=role):
                    rejects(record, "self_cpu", CPU_SOURCE)

    def test_generic_metric_check_keeps_consumer_sources(self):
        """Consumers with their own producers pin their own sources; the shared check does not."""
        self.assertEqual(driver.check_metric("relay_cpu", metric(5, "ns", "a consumer-owned producer"), "ns"), 5)
        self.assertIsNone(driver.check_metric("relay_cpu", unavailable("ns", "not sampled", "another producer"), "ns"))


class ProducerSourceTests(unittest.TestCase):
    """The readback's expected sources are the named constants the Go producers emit."""

    ROOT = Path(__file__).resolve().parents[2]

    def go_const(self, file, name):
        found = re.findall(rf'^const {name} = ("(?:[^"\\]|\\.)*")$', (self.ROOT / file).read_text(), re.M)
        self.assertEqual(len(found), 1, f"{file} declares const {name} once")
        return json.loads(found[0])

    def test_readback_expects_what_the_producers_emit(self):
        common = {"self_cpu": "ordinaryCostCPUSource", "packets_lost_metric": "ordinaryCostLostSource",
                  "useful_bytes": "ordinaryCostUsefulSource"}
        for platform, file in (("linux-amd64", "ordinary_cost_linux_test.go"),
                               ("linux-arm64", "ordinary_cost_linux_test.go"),
                               ("darwin-arm64", "ordinary_cost_darwin_test.go")):
            expected = {field: self.go_const("ordinary_cost_test.go", name) for field, name in common.items()}
            expected["peak_rss"] = self.go_const(file, "ordinaryCostRSSSource")
            with self.subTest(platform=platform):
                self.assertEqual(driver.PROFILES[platform]["sources"], expected)


class NativeRecordTests(unittest.TestCase):
    def test_native_observation_is_valid(self):
        for cell in driver.NATIVE_CELLS:
            for profile in ("unregistered", "opted-in"):
                for controller in ("reno", "bbrv3"):
                    driver.check_observation(observation(cell, profile, platform="darwin-arm64", controller=controller))

    def test_missing_or_mismatched_native_identity_fails(self):
        for role in ("server", "client"):
            for edit in (lambda r: r[role].pop("platform"),
                         lambda r: r[role].update(platform=identity("linux-amd64")),
                         lambda r: r[role]["platform"].update(goarch="amd64")):
                record = observation("stream", platform="darwin-arm64")
                edit(record)
                with self.subTest(role=role), self.assertRaisesRegex(ValueError, "identity"):
                    driver.check_observation(record)
        record = observation()
        record["server"].pop("platform")
        with self.assertRaisesRegex(ValueError, "identity"):
            driver.check_observation(record)

    def test_native_never_claims_linux_counters(self):
        cases = {
            "gso": lambda r: r["server"].update(gso_capable=True),
            "legacy rss": lambda r: r["server"].update(rss_kb_end=1000),
            "quiet host": lambda r: r.update(host_activity={"status": "quiet"}),
        }
        for name, edit in cases.items():
            record = observation("stream", "opted-in", platform="darwin-arm64")
            edit(record)
            with self.subTest(name), self.assertRaises(ValueError):
                driver.check_observation(record)

    def test_native_advertisement_follows_public_admission(self):
        # D14: the Darwin profile grants through the public interface, so its opted-in
        # server advertises multipath and its control server does not, as on Linux.
        self.assertTrue(driver.PROFILES[driver.DARWIN]["negotiated_multipath"])
        for profile, advertised in (("opted-in", False), ("unregistered", True)):
            record = observation("stream", profile, platform="darwin-arm64")
            record["server"]["multipath_advertised"] = advertised
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "advertisement"):
                driver.check_observation(record)

    def test_native_mixed_bulk_opted_in_negotiates_two_paths(self):
        driver.check_observation(observation("mixed-bulk", "unregistered", platform="darwin-arm64"))
        driver.check_observation(observation("mixed-bulk", "opted-in", platform="darwin-arm64"))
        for name, edit in (("unnegotiated", lambda background: background.update(multipath_negotiated=False)),
                           ("one path", lambda background: background.update(paths=["live"]))):
            record = observation("mixed-bulk", "opted-in", platform="darwin-arm64")
            edit(flows_labeled(record, "background")[0])
            with self.subTest(name), self.assertRaisesRegex(ValueError, "one negotiated two-path connection"):
                driver.check_observation(record)


FIXTURE = Path(__file__).parent / "testdata" / "powermetrics" / "cpu_power.plist"
# The fixture holds two contiguous samples of 1.00025 s. This sampler ran 2.2 s around a
# window from 0.3 s to 1.9 s after launch, so the samples certainly cover it.
COVERAGE = {"launched": 100.0, "stopped": 102.2, "window_start": 100.3, "window_end": 101.9}


class PowermetricsTests(unittest.TestCase):
    """Recorded producer-shaped plist fixtures; no privileged sampling."""

    def test_recorded_records_attribute_both_cluster_kinds(self):
        raw = FIXTURE.read_bytes()
        records, tail = driver.parse_powermetrics(raw)
        self.assertEqual(len(records), 2)
        self.assertEqual(tail, 0)
        activity = driver.cluster_activity(records, COVERAGE)
        self.assertEqual(activity["status"], "observed")
        self.assertEqual(activity["records"], 2)
        by_name = {cluster["name"]: cluster for cluster in activity["clusters"]}
        self.assertEqual({name: c["class"] for name, c in by_name.items()},
                         {"E-Cluster": "efficiency", "P0-Cluster": "performance", "P1-Cluster": "performance"})
        self.assertAlmostEqual(by_name["E-Cluster"]["active_ratio"], 0.25)
        self.assertAlmostEqual(by_name["P0-Cluster"]["active_ratio"], 0.075)

    def test_separator_or_terminator_both_parse_and_a_cut_tail_is_not_evidence(self):
        raw = FIXTURE.read_bytes()
        records, tail = driver.parse_powermetrics(raw.rstrip(b"\0"))
        self.assertEqual((len(records), tail), (2, 0))
        records, tail = driver.parse_powermetrics(raw + raw[:200])
        self.assertEqual(len(records), 4 - 2)
        self.assertEqual(tail, 200)

    def test_malformed_record_fails(self):
        first, second = FIXTURE.read_bytes().split(b"\0")[:2]
        for bad in (first + b"\0<plist><dict><key>x</key></plist>\0" + second + b"\0",
                    b"<?xml version='1.0'?><plist version='1.0'><array/></plist>\0" + second + b"\0"):
            with self.subTest(bad=bad[:20]), self.assertRaisesRegex(ValueError, "powermetrics"):
                driver.parse_powermetrics(bad)
        # Separators alone hold no record, which the adapter classifies as inconclusive.
        records, tail = driver.parse_powermetrics(b"\0\0")
        self.assertEqual((records, tail), ([], 0))
        with self.assertRaises(driver.HostObservationError) as caught:
            driver.cluster_activity(records, COVERAGE)
        self.assertEqual(caught.exception.status, "inconclusive")

    def test_unsupported_or_incomplete_records_are_inconclusive(self):
        records, _ = driver.parse_powermetrics(FIXTURE.read_bytes())

        def edited(edit):
            copied = copy.deepcopy(records)
            edit(copied)
            return copied

        cases = {
            "unknown cluster": edited(lambda r: r[0]["processor"]["clusters"][0].update(name="X-Cluster")),
            "missing idle": edited(lambda r: r[1]["processor"]["clusters"][1].pop("idle_ratio")),
            "idle out of range": edited(lambda r: r[1]["processor"]["clusters"][1].update(idle_ratio=1.5)),
            "no processor": edited(lambda r: r[0].pop("processor")),
            "no elapsed": edited(lambda r: r[0].pop("elapsed_ns")),
            "changed cluster set": edited(lambda r: r[1]["processor"]["clusters"].pop()),
            "absolute sample": edited(lambda r: r[0].update(is_delta=False)),
        }
        for name, case in cases.items():
            with self.subTest(name), self.assertRaises(driver.HostObservationError) as caught:
                driver.cluster_activity(case, COVERAGE)
            self.assertEqual(caught.exception.status, "inconclusive")

    def test_repeated_cluster_name_is_inconclusive(self):
        records, _ = driver.parse_powermetrics(FIXTURE.read_bytes())
        doubled = copy.deepcopy(records)
        for record in doubled:
            clusters = record["processor"]["clusters"]
            clusters.append(copy.deepcopy(clusters[0]))
        with self.assertRaises(driver.HostObservationError) as caught:
            driver.cluster_activity(doubled, COVERAGE)
        self.assertEqual(caught.exception.status, "inconclusive")
        self.assertIn("repeated", str(caught.exception))
        by_name = {c["name"]: c for c in driver.cluster_activity(records, COVERAGE)["clusters"]}
        self.assertAlmostEqual(by_name["E-Cluster"]["active_ratio"], 0.25)

    def test_down_residency_is_not_activity(self):
        records, _ = driver.parse_powermetrics(FIXTURE.read_bytes())
        for record in records:
            record["processor"]["clusters"][0].update(idle_ratio=0.2, down_ratio=0.7)
        activity = driver.cluster_activity(records, COVERAGE)
        self.assertAlmostEqual(activity["clusters"][0]["active_ratio"], 0.1)
        records[1]["processor"]["clusters"][0].update(idle_ratio=0.5, down_ratio=0.6)
        with self.assertRaisesRegex(driver.HostObservationError, "residency"):
            driver.cluster_activity(records, COVERAGE)
        records[1]["processor"]["clusters"][0].pop("down_ratio")
        with self.assertRaisesRegex(driver.HostObservationError, "residency"):
            driver.cluster_activity(records, COVERAGE)

    def test_samples_must_certainly_cover_the_window(self):
        records, _ = driver.parse_powermetrics(FIXTURE.read_bytes())
        cases = {
            # Enough total time, but emitted at launch: the window starts 3 s later.
            "before the window": dict(COVERAGE, stopped=105.0, window_start=103.0, window_end=104.0),
            # The samples could all have finished before the window's end.
            "short of the end": dict(COVERAGE, window_end=102.1),
            # They could have started after the window began.
            "after the start": dict(COVERAGE, window_start=100.1),
            # More elapsed time than the sampler lived.
            "impossible": dict(COVERAGE, stopped=101.0, window_start=100.1, window_end=100.9),
        }
        for name, coverage in cases.items():
            with self.subTest(name), self.assertRaises(driver.HostObservationError) as caught:
                driver.cluster_activity(records, coverage)
            self.assertEqual(caught.exception.status, "inconclusive")

    def run_sampler(self, root, script, window=(0.3, 1.9), lifetime=2.2):
        sampler = driver.HostSampler([sys.executable, "-c", script], root)
        sampler.start()
        launched = sampler.started
        time.sleep(lifetime)
        return sampler.finish(launched + window[0], launched + window[1])

    def test_sampler_route_is_the_owner_installed_wrapper_under_sudo(self):
        wrapper_path = "/usr/local/libexec/quicquic-powermetrics"
        self.assertEqual(driver.powermetrics_command(), ["/usr/bin/sudo", "-n", wrapper_path, "driver-stopped"])
        self.assertEqual(driver.powermetrics_command("bounded"), ["/usr/bin/sudo", "-n", wrapper_path, "bounded"])
        self.assertLessEqual({"driver-stopped", "bounded"}, set(powermetrics_wrapper.MODES))
        # The driver's bounded wait covers the wrapper's own grace before SIGKILL.
        self.assertLess(powermetrics_wrapper.STOP_GRACE_S + 1, driver.SAMPLER_STOP_S)

    def test_killed_driver_leaves_no_sampler_running(self):
        """The real wrapper with a sampler that ignores SIGTERM, under a driver killed by
        SIGKILL while a role it launched afterwards is still alive: the role must not hold
        the sampler's stdin open, so the wrapper sees EOF and reaps the sampler."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake = fake_powermetrics(root, payload=FIXTURE.read_bytes(), ignore_term=True, linger_s=60)
            command = wrapper_command(fake, ["driver-stopped"], "w.STOP_GRACE_S = 0.3")
            bootstrap = textwrap.dedent("""
                import json, subprocess, sys, time
                from pathlib import Path
                sys.path.insert(0, sys.argv[2])
                import ordinary_cost as driver
                root = Path(sys.argv[1])
                sampler = driver.HostSampler(json.loads(sys.argv[3]), root)
                sampler.start()
                role = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
                (root / "pids.json").write_text(json.dumps({"wrapper": sampler.process.pid, "role": role.pid}))
                time.sleep(60)
            """)
            driver_process = subprocess.Popen([sys.executable, "-c", bootstrap, str(root), str(Path(driver.__file__).parent),
                                               json.dumps(command)])
            self.addCleanup(driver_process.wait)
            self.addCleanup(lambda: driver_process.poll() is None and driver_process.kill())
            deadline = time.monotonic() + 15
            while not ((root / "pids.json").exists() and (root / "invoked.json").exists()):
                self.assertLess(time.monotonic(), deadline, "the driver did not start its sampler and role")
                time.sleep(0.05)
            time.sleep(0.1)  # let both files finish writing
            pids = json.loads((root / "pids.json").read_text())
            sampler_pid = json.loads((root / "invoked.json").read_text())["pid"]
            self.addCleanup(lambda: alive(pids["role"]) and os.kill(pids["role"], signal.SIGKILL))
            self.addCleanup(lambda: alive(pids["wrapper"]) and os.kill(pids["wrapper"], signal.SIGKILL))
            self.addCleanup(lambda: alive(sampler_pid) and os.kill(sampler_pid, signal.SIGKILL))
            driver_process.kill()
            driver_process.wait()
            self.assertTrue(wait_gone(sampler_pid), "the sampler outlived its killed driver")
            self.assertTrue(wait_gone(pids["wrapper"]), "the wrapper outlived its killed driver")
            self.assertTrue(alive(pids["role"]), "the role was still running, holding whatever it inherited")

    def test_window_bounds_bracket_the_clock_conversion(self):
        # The driver is preempted for 0.5 s between its two monotonic reads.
        readings = iter((10.0, 10.5))
        start, end = driver.window_bounds(1002 * 10**9, 1, 1, monotonic=lambda: next(readings),
                                          wall_ns=lambda: 1000 * 10**9)
        self.assertEqual((start, end), (13.0, 14.5))
        # 2.0005 s of samples ending at 14.2005 at the latest: past an estimate taken from
        # the first read alone (14.0), short of the latest possible window end.
        records, _ = driver.parse_powermetrics(FIXTURE.read_bytes())
        coverage = {"launched": 12.2, "stopped": 14.3, "window_start": start}
        self.assertEqual(driver.cluster_activity(records, dict(coverage, window_end=14.0))["status"], "observed")
        with self.assertRaises(driver.HostObservationError) as caught:
            driver.cluster_activity(records, dict(coverage, window_end=end))
        self.assertEqual(caught.exception.status, "inconclusive")

    def test_missing_grant_is_unavailable_never_quiet(self):
        """sudo -n refuses at once rather than prompting; the refusal is the record."""
        with tempfile.TemporaryDirectory() as temporary:
            activity = self.run_sampler(Path(temporary),
                "import sys; sys.stderr.write('sudo: a password is required\\n'); sys.exit(1)")
            self.assert_confirmed_record(activity, Path(temporary))
        self.assertEqual(activity["status"], "unavailable")
        self.assertIn("a password is required", activity["reason"])
        self.assertEqual(activity["exit"], 1)
        self.assertTrue(activity["joined"])

    def test_sampler_output_is_preserved_and_parsed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = textwrap.dedent(f"""
                import os, signal, sys
                signal.signal(signal.SIGTERM, signal.SIG_IGN)  # only standard input stops it
                print(os.getsid(0) == os.getpid(), file=sys.stderr, flush=True)
                sys.stdout.buffer.write(open({str(FIXTURE)!r}, 'rb').read()); sys.stdout.flush()
                sys.stdin.read()
            """)
            activity = self.run_sampler(root, script)
            self.assertEqual(activity["status"], "observed", activity)
            self.assertEqual((root / "host.log").read_text().strip(), "True", "the sampler leads its own session")
            self.assertEqual((root / "host.plist").read_bytes(), FIXTURE.read_bytes())
            self.assertEqual(activity["raw_sha256"], hashlib.sha256(FIXTURE.read_bytes()).hexdigest())
            self.assertTrue(activity["joined"])
            self.assert_confirmed_record(activity, root)

    def assert_confirmed_record(self, activity, root):
        """A confirmed stop keeps its digest on host.plist and writes no snapshot."""
        self.assertEqual(activity["raw_path"], str(root / "host.plist"))
        self.assertNotIn("live_raw_path", activity)
        self.assertNotIn("live_raw_note", activity)
        self.assertFalse((root / "host.snapshot.plist").exists())

    def test_missing_sampler_is_unavailable(self):
        with tempfile.TemporaryDirectory() as temporary:
            sampler = driver.HostSampler([str(Path(temporary) / "no-such-powermetrics")], Path(temporary))
            sampler.start()
            activity = sampler.finish(0, 0)
        self.assertEqual(activity["status"], "unavailable")
        self.assertIn("never launched", activity["reason"])
        self.assertFalse(activity["joined"])

    def test_sampler_that_ends_early_is_incomplete(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            activity = self.run_sampler(root, f"import sys; sys.stdout.buffer.write(open({str(FIXTURE)!r}, 'rb').read())")
        self.assertEqual(activity["status"], "inconclusive")
        self.assertIn("before the window ended", activity["reason"])

    def test_interrupted_stop_has_already_closed_the_samplers_stdin(self):
        """Standard input closes before the wait, so a failed wait still stops the sampler."""
        with tempfile.TemporaryDirectory() as temporary:
            sampler = driver.HostSampler([sys.executable, "-c", "import sys; sys.stdin.read(); sys.exit(0)"],
                                         Path(temporary))
            sampler.start()
            process, real_wait = sampler.process, sampler.process.wait

            def interrupted(timeout=None):
                if timeout is not None:
                    raise KeyboardInterrupt("SIGTERM")
                return real_wait()

            with mock.patch.object(process, "wait", side_effect=interrupted), self.assertRaises(KeyboardInterrupt):
                sampler.finish(0, 0)
            self.assertTrue(process.stdin.closed)
            self.assertEqual(real_wait(timeout=10), 0, "the sampler stopped on its own")

    def test_operator_signal_waits_until_the_sampler_is_reaped(self):
        with tempfile.TemporaryDirectory() as temporary:
            sampler = driver.HostSampler([sys.executable, "-c", "import sys, time; sys.stdin.read(); time.sleep(0.3)"],
                                         Path(temporary))
            sampler.start()
            process, real_wait = sampler.process, sampler.process.wait

            def signaled_wait(timeout=None):
                # A SIGINT while the driver waits on the stopping sampler.
                os.kill(os.getpid(), signal.SIGINT)
                return real_wait(timeout)

            with mock.patch.object(process, "wait", side_effect=signaled_wait), self.assertRaises(KeyboardInterrupt):
                sampler.stop()
            self.assertEqual(process.returncode, 0, "the interrupt was delivered after the sampler was reaped")
            with self.assertRaises(ProcessLookupError):
                os.kill(process.pid, 0)

    def test_coverage_bounds_bracket_the_sampler_process(self):
        """Launch is read before the child can exist, and stop after it is reaped, so
        neither bound can fall inside the child's lifetime."""
        marks, real_popen = {}, subprocess.Popen

        class Process(real_popen):
            def __init__(self, *args, **kwargs):
                marks["entered"] = time.monotonic()
                super().__init__(*args, **kwargs)
                time.sleep(0.2)  # the parent is descheduled while the child samples

            def wait(self, timeout=None):
                code = super().wait(timeout)
                marks["reaped"] = time.monotonic()
                return code

        seen = {}

        def capture(records, coverage):
            seen.update(coverage)
            return {"status": "observed"}

        script = textwrap.dedent(f"""
            import signal, sys, time
            sys.stdout.buffer.write(open({str(FIXTURE)!r}, 'rb').read()); sys.stdout.flush()
            sys.stdin.read()
            time.sleep(0.2)  # the sampler takes a moment to stop after its stdin closes
        """)
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(driver.subprocess, "Popen", Process), \
                mock.patch.object(driver, "cluster_activity", side_effect=capture):
            sampler = driver.HostSampler([sys.executable, "-c", script], Path(temporary))
            sampler.start()
            self.assertLessEqual(sampler.started, marks["entered"])
            time.sleep(0.3)
            activity = sampler.finish(sampler.started, sampler.started + 0.1)
        self.assertEqual(activity["status"], "observed", activity)
        self.assertGreaterEqual(seen["stopped"], marks["reaped"])

    def test_sampler_not_stopped_by_its_stdin_is_unavailable_and_never_signaled(self):
        """The driver cannot signal the privileged sampler, so a sampler still running after
        the bounded wait is left alone and recorded unavailable."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = textwrap.dedent(f"""
                import signal, time
                from pathlib import Path
                def note(number, frame):
                    with (Path({str(root)!r}) / "signals.txt").open("a") as file:
                        file.write(str(number) + "\\n")
                for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                    signal.signal(number, note)
                time.sleep(60)  # never reads standard input
            """)
            with mock.patch.object(driver, "SAMPLER_STOP_S", 0.3):
                sampler = driver.HostSampler([sys.executable, "-c", script], root)
                sampler.start()
                self.addCleanup(lambda: sampler.process.poll() is None and (sampler.process.kill(), sampler.process.wait()))
                launched = sampler.started
                time.sleep(2.2)
                activity = sampler.finish(launched + 0.3, launched + 1.9)
            self.assertEqual(activity["status"], "unavailable")
            self.assertIn("not confirmed stopped", activity["reason"])
            self.assertFalse(activity["joined"])
            self.assertIsNone(sampler.process.poll(), "the sampler was left running")
            self.assertFalse((root / "signals.txt").exists(), "the driver sent the sampler no signal")

    def test_unconfirmed_stop_retains_a_snapshot_its_digest_describes(self):
        """A sampler still writing after the bounded wait keeps host.plist as its stdout, so
        the record's digest describes a snapshot of the bytes read, and the live file is
        named apart, never replaced."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = textwrap.dedent(f"""
                import signal, sys, time
                from pathlib import Path
                def note(number, frame):
                    with (Path({str(root)!r}) / "signals.txt").open("a") as file:
                        file.write(str(number) + "\\n")
                for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                    signal.signal(number, note)
                for _ in range(600):  # never reads standard input; keeps appending
                    sys.stdout.buffer.write(b"chunk"); sys.stdout.flush()
                    time.sleep(0.1)
            """)
            with mock.patch.object(driver, "SAMPLER_STOP_S", 0.3):
                sampler = driver.HostSampler([sys.executable, "-c", script], root)
                sampler.start()
                self.addCleanup(lambda: sampler.process.poll() is None and (sampler.process.kill(), sampler.process.wait()))
                live = root / "host.plist"
                inode = live.stat().st_ino
                launched = sampler.started
                deadline = time.monotonic() + 10
                while live.stat().st_size == 0:  # its handlers are installed before it first writes
                    self.assertLess(time.monotonic(), deadline, "the sampler never wrote")
                    time.sleep(0.05)
                activity = sampler.finish(launched + 0.1, launched + 0.2)
            snapshot = root / "host.snapshot.plist"
            self.assertEqual(activity["status"], "unavailable")
            self.assertIn("not confirmed stopped", activity["reason"])
            self.assertFalse(activity["joined"])
            self.assertEqual(activity["raw_path"], str(snapshot))
            self.assertEqual(activity["live_raw_path"], str(live))
            self.assertIn("may still", activity["live_raw_note"])
            retained = snapshot.read_bytes()
            self.assertGreater(len(retained), 0)
            self.assertEqual(activity["raw_bytes"], len(retained))
            self.assertEqual(activity["raw_sha256"], hashlib.sha256(retained).hexdigest())
            deadline = time.monotonic() + 10
            while live.stat().st_size <= len(retained):
                self.assertLess(time.monotonic(), deadline, "the live file never grew past the snapshot")
                time.sleep(0.05)
            self.assertEqual(snapshot.read_bytes(), retained, "the snapshot is not rewritten")
            self.assertEqual(activity["raw_sha256"], hashlib.sha256(snapshot.read_bytes()).hexdigest())
            self.assertTrue(live.read_bytes().startswith(retained), "the snapshot holds the bytes read from the live file")
            self.assertEqual(live.stat().st_ino, inode, "the live file was not replaced or renamed")
            self.assertIsNone(sampler.process.poll(), "the sampler was left running")
            self.assertFalse((root / "signals.txt").exists(), "the driver sent the sampler no signal")


class NativeExecutionTests(unittest.TestCase):
    invoke = ExecutionTests.invoke
    exercise_sigterm_during_roles = ExecutionTests.exercise_sigterm_during_roles

    def test_native_smoke_records_without_a_verdict(self):
        for cell in driver.NATIVE_CELLS:
            for controller in ("reno", "bbrv3"):
                with self.subTest(cell=cell, controller=controller), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    code, summary, processes = self.invoke(root, ("--platform-profile", "darwin-arm64", "--smoke-cell", cell,
                                                                  "--controller", controller), platform="darwin-arm64")
                    self.assertEqual(code, 0, summary.get("error"))
                    self.assertFalse(summary["judged"])
                    self.assertNotIn("diagnostic", summary)
                    records = [json.loads(line) for line in (root / "output" / "smoke.jsonl").read_text().splitlines()]
                    self.assertEqual([record["profile"] for record in records], ["unregistered", "opted-in"])
                    self.assertEqual(len(processes), 4)
                    self.assertNotIn("not_run", summary)
                    for record in records:
                        self.assertEqual(record["host_activity"]["status"], "unavailable")
                        self.assertNotIn("contaminated", record)
                    identity_record = json.loads((root / "output" / "identity.json").read_text())
                    self.assertEqual(identity_record["platform_profile"], "darwin-arm64")
                    self.assertNotIn("server_cpus", identity_record)
                    with self.assertRaises(ValueError):
                        driver.check_accounting(records)

    def test_native_mixed_bulk_diagnostic_runs_both_arms(self):
        # X11: each pair executes both arms; the opted-in arm negotiates multipath (D14).
        for controller in ("reno", "bbrv3"):
            with self.subTest(controller=controller), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                code, summary, processes = self.invoke(root, ("--platform-profile", "darwin-arm64", "--diagnostic-cell",
                                                              "mixed-bulk", "--controller", controller), platform="darwin-arm64")
                self.assertEqual(code, 0, summary.get("error"))
                self.assertEqual((summary["mode"], summary["judged"], summary["observations"]), ("diagnostic", False, 2))
                self.assertNotIn("not_run", summary)
                self.assertEqual((summary["instances_charged"], len(processes)), (2, 4))
                records = [json.loads(line) for line in (root / "output" / "diagnostic.jsonl").read_text().splitlines()]
                self.assertEqual([record["profile"] for record in records], [driver.CONTROL, driver.OPTED_IN])
                control, treated = records
                self.assertFalse(control["server"]["multipath_advertised"])
                self.assertEqual(len(flows_labeled(control, "background")), 2)
                self.assertTrue(treated["server"]["multipath_advertised"])
                self.assertEqual([(f["multipath_negotiated"], f["paths"]) for f in flows_labeled(treated, "background")],
                                 [(True, ["live", "live"])])

    def test_native_smoke_fails_on_a_failed_workload(self):
        def write_error(record):
            if record["profile"] == driver.OPTED_IN:
                record["server"]["write_errors"] = 1

        for cell, edit, failure in (("stream", write_error, "opted-in: 1 write errors"),
                                    ("mixed-bulk", lambda record: record["profile"] == driver.CONTROL and idle(record, 2),
                                     "unregistered: background delivered no useful bytes")):
            with self.subTest(cell=cell), tempfile.TemporaryDirectory() as temporary:
                code, summary, _ = self.invoke(Path(temporary), ("--platform-profile", "darwin-arm64", "--smoke-cell", cell),
                                               edit=edit, platform="darwin-arm64")
                self.assertEqual(code, 1, summary)
                self.assertFalse(summary["passed"])
                self.assertFalse(summary["judged"])
                self.assertEqual(summary["workload_failures"], [failure])

    def test_unjudged_pressure_smoke_fails_without_a_reset(self):
        def silent(record):
            if record["profile"] == driver.OPTED_IN:
                record["client"]["flood"]["resets"] = 0

        failure = "opted-in: 600000 pressure packets drew no stateless reset"
        with tempfile.TemporaryDirectory() as temporary:
            code, summary, _ = self.invoke(Path(temporary), ("--platform-profile", "darwin-arm64",
                                                             "--smoke-cell", "stateless-pressure"),
                                           edit=silent, platform="darwin-arm64")
        self.assertEqual(code, 1, summary)
        self.assertFalse(summary["judged"])
        self.assertEqual(summary["workload_failures"], [failure])
        # Still a valid record, so a judged Reno pair keeps reporting its reset share.
        record = observation("stateless-pressure", "opted-in")
        silent(record)
        driver.check_observation(record)
        self.assertEqual(driver.workload_failures(record), [failure])

    def test_native_campaign_launches_nothing(self):
        for extra in ((), ("--revalidate-cell", "stream", "--cause", "x")):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                    self.invoke(root, ("--platform-profile", "darwin-arm64", *extra), platform="darwin-arm64")
                self.assertEqual(caught.exception.code, 2)
                self.assertFalse((root / "output").exists())

    def test_wrong_host_for_profile_fails_before_launch(self):
        with tempfile.TemporaryDirectory() as temporary, self.assertRaisesRegex(RuntimeError, "Darwin arm64"):
            self.invoke(Path(temporary), ("--platform-profile", "darwin-arm64", "--smoke-cell", "stream"))
        with tempfile.TemporaryDirectory() as temporary, self.assertRaisesRegex(RuntimeError, "Linux amd64"):
            self.invoke(Path(temporary), ("--smoke-cell", "stream-gso-on"), platform="darwin-arm64")

    def test_native_sampler_is_launched_and_joined_per_observation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            code, summary, _ = self.invoke(root, ("--platform-profile", "darwin-arm64", "--smoke-cell", "stream",
                                                  "--host-sampler", "powermetrics"), platform="darwin-arm64", role_s=0.5,
                                           sampler=[sys.executable, "-c", "import sys; sys.stderr.write('must be invoked as the superuser'); sys.exit(1)"])
            self.assertEqual(code, 0, summary.get("error"))
            records = [json.loads(line) for line in (root / "output" / "smoke.jsonl").read_text().splitlines()]
            for record in records:
                self.assertEqual(record["host_activity"]["status"], "unavailable")
                self.assertTrue(record["host_activity"]["joined"])
                self.assertIn("superuser", record["host_activity"]["reason"])

    def test_interrupted_sampler_keeps_the_attempt_facts(self):
        def interrupted(sampler, *_):
            sampler.stop()  # the real child is still reaped
            raise KeyboardInterrupt("SIGTERM")

        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(driver.HostSampler, "finish", autospec=True, side_effect=interrupted):
            code, summary, processes = self.invoke(Path(temporary), ("--platform-profile", "darwin-arm64", "--smoke-cell", "stream",
                                                                     "--host-sampler", "powermetrics"), platform="darwin-arm64",
                                                   sampler=[sys.executable, "-c", "pass"])
        self.assertEqual(code, 1)
        attempt = summary["attempts"][0]
        self.assertEqual(attempt["status"], "failed")
        self.assertIn("SIGTERM", attempt["error"])
        self.assertEqual(attempt["platform_profile"], "darwin-arm64")
        self.assertEqual(set(attempt["exit"]), {"server", "client"})
        self.assertIn("process_cpu_s", attempt)
        self.assertTrue(all(process.returncode is not None for process in processes))

    def test_interrupt_before_sampler_stop_is_deferred_until_it_is_reaped(self):
        real_stop, stopped = driver.HostSampler.stop, []

        def signaled(sampler):
            # A SIGTERM at the teardown boundary, before the sampler's own shutdown begins.
            os.kill(os.getpid(), signal.SIGTERM)
            stopped.append(sampler)
            return real_stop(sampler)

        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(driver.HostSampler, "stop", autospec=True, side_effect=signaled):
            code, summary, processes = self.invoke(Path(temporary), ("--platform-profile", "darwin-arm64", "--smoke-cell", "stream",
                                                                     "--host-sampler", "powermetrics"), platform="darwin-arm64",
                                                   sampler=[sys.executable, "-c", "import sys; sys.stdin.read()"])
        self.assertEqual(code, 1, summary)
        attempt = summary["attempts"][0]
        self.assertEqual(attempt["status"], "failed")
        self.assertIn("SIGTERM", attempt["error"])
        self.assertEqual(set(attempt["exit"]), {"server", "client"})
        self.assertIn("occupied_s", attempt)
        self.assertEqual(len(stopped), 1)
        self.assertIsNotNone(stopped[0].process.returncode, "the sampler was reaped before the interrupt was honored")
        with self.assertRaises(ProcessLookupError):
            os.kill(stopped[0].process.pid, 0)
        self.assertTrue(all(process.returncode is not None for process in processes))

    def test_interrupt_gate_keeps_inherited_ignores_for_children(self):
        previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            with driver.DeferredInterrupts():
                self.assertIs(signal.getsignal(signal.SIGINT), signal.SIG_IGN)
                child = subprocess.run([sys.executable, "-c",
                                        "import signal; print(signal.getsignal(signal.SIGINT) is signal.SIG_IGN)"],
                                       capture_output=True, text=True, check=True)
            self.assertEqual(child.stdout.strip(), "True")
            self.assertIs(signal.getsignal(signal.SIGINT), signal.SIG_IGN)
        finally:
            signal.signal(signal.SIGINT, previous)

    def test_interrupt_gate_is_ready_before_its_handler_can_run(self):
        real_signal, before = signal.signal, {n: signal.getsignal(n) for n in driver.DeferredInterrupts.SIGNALS}

        def delivered_at_install(number, handler):
            previous = real_signal(number, handler)
            if getattr(handler, "__self__", None).__class__ is driver.DeferredInterrupts and number == signal.SIGINT:
                handler(number, None)  # a SIGINT the instant the gate's handler is installed
            return previous

        with mock.patch.object(driver.signal, "signal", side_effect=delivered_at_install), \
                self.assertRaises(KeyboardInterrupt):
            with driver.DeferredInterrupts():
                pass  # nothing is interruptible here; the interrupt is honored on exit
        self.assertEqual({n: signal.getsignal(n) for n in before}, before)

    def test_output_parsing_is_cancellable_after_every_child_is_reaped(self):
        real_finish, continued = driver.HostSampler.finish, []

        def signaled(sampler, *args):
            self.assertIsNotNone(sampler.process.returncode, "the sampler is reaped before parsing")
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(1)  # an honored interrupt ends this wait
            continued.append(True)
            return real_finish(sampler, *args)

        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(driver.HostSampler, "finish", autospec=True, side_effect=signaled):
            code, summary, _ = self.invoke(Path(temporary), ("--platform-profile", "darwin-arm64", "--smoke-cell", "stream",
                                                             "--host-sampler", "powermetrics"), platform="darwin-arm64",
                                           sampler=[sys.executable, "-c", "import sys; sys.stdin.read()"])
        self.assertEqual(code, 1)
        self.assertIn("SIGTERM", summary["attempts"][0]["error"])
        self.assertEqual(continued, [])

    def test_sigterm_reaps_roles_and_sampler(self):
        self.exercise_sigterm_during_roles(native=True)


def path_state(wire_id, lifecycle="live", local_use="active", primary=False, validated=True, tuple_generation=0):
    return {"wire_id": wire_id, "tuple_generation": tuple_generation, "lifecycle": lifecycle,
            "local_use": local_use, "primary": primary, "validated": validated}


def lifecycle_record(controller="reno", retired="closed", heap=(4_000_000, 4_100_000, 4_010_000), platform="linux-amd64"):
    """A producer-shaped lifecycle-memory record, as ordinary_cost_lifecycle_test.go writes it
    on the platform: Linux reads VmHWM in kB, Darwin ru_maxrss in bytes."""
    rss = (metric(20_000, "kB", RSS_SOURCE[platform], bytes=20_000 * 1024) if driver.is_linux(platform)
           else metric(20_480_000, "bytes", RSS_SOURCE[platform], bytes=20_480_000))
    states = (path_state(0, primary=True), path_state(1, local_use="backup", tuple_generation=1),
              path_state(1, lifecycle=retired, local_use="backup", tuple_generation=1))
    samples = []
    for phase, state, value in zip(driver.LIFECYCLE_PHASES, states, heap):
        samples.append({
            "phase": phase, "role": "client", "path_id": state["wire_id"], "multipath_negotiated": True,
            "baseline": None if phase == "negotiated-idle" else "negotiated-idle",
            "state_before": dict(state), "state_after": dict(state),
            "go_heap_live": metric(value, "bytes", driver.LIFECYCLE_BOUNDARY_SOURCES["go_heap_live"]),
            "peak_rss": dict(rss),
        })
    joins = driver.LIFECYCLE_BOUNDARY_SOURCES["grant_joins"]
    return {
        "workload": driver.LIFECYCLE, "controller": controller, "platform_profile": platform,
        "retired_lifecycle": retired, "exit": {"server": 0, "client": 0}, "status": "succeeded",
        "server": {"format": driver.LIFECYCLE_FORMAT, "role": "server", "controller": controller, "go": driver.GO_VERSION, "platform": identity(platform),
                   "multipath_negotiated": True, "peer_closed": True, "close_cause": "Application error 0x0 (remote)",
                   "grant_joins": {"origin": True}, "grant_join_source": joins},
        "client": {"format": driver.LIFECYCLE_FORMAT, "role": "client", "controller": controller, "go": driver.GO_VERSION, "platform": identity(platform),
                   "retired_lifecycle": retired, "multipath_negotiated": True, "samples": samples,
                   "transport_detachment": {"transport": "backup", "detached": True,
                                            "source": driver.LIFECYCLE_BOUNDARY_SOURCES["transport_detachment"]},
                   "grant_joins": {"origin": True, "backup": True}, "grant_join_source": joins},
    }


class LifecycleRecordTests(unittest.TestCase):
    def rejects(self, edit, message):
        record = lifecycle_record()
        edit(record)
        with self.assertRaisesRegex(ValueError, message):
            driver.check_lifecycle(record)

    def sample(self, record, phase):
        return next(sample for sample in record["client"]["samples"] if sample["phase"] == phase)

    def test_negotiated_lifecycle_record_is_valid(self):
        for controller in ("reno", "bbrv3"):
            for retired in driver.LIFECYCLE_RETIRED:
                with self.subTest(controller=controller, retired=retired):
                    driver.check_lifecycle(lifecycle_record(controller, retired))

    def test_unnegotiated_or_ordinary_backup_control_fails(self):
        def unnegotiated(record):
            self.sample(record, "validated-backup")["multipath_negotiated"] = False
        self.rejects(unnegotiated, "unnegotiated connection is no lifecycle or backup control")
        def ordinary_client(record):
            record["client"]["multipath_negotiated"] = False
        self.rejects(ordinary_client, "unnegotiated")
        def ordinary_baseline(record):
            self.sample(record, "validated-backup")["baseline"] = "ordinary-idle"
        self.rejects(ordinary_baseline, "matched comparison is negotiated-idle")
        def baseline_of_baseline(record):
            self.sample(record, "negotiated-idle")["baseline"] = "negotiated-idle"
        self.rejects(baseline_of_baseline, "matched comparison is None")
        def no_baseline(record):
            del self.sample(record, "retired")["baseline"]
        self.rejects(no_baseline, "matched comparison")

    def test_requested_or_detached_state_is_not_retirement(self):
        for lifecycle in ("retiring", "live", "retained"):
            with self.subTest(lifecycle=lifecycle):
                def unobserved(record):
                    sample = self.sample(record, "retired")
                    for field in ("state_before", "state_after"):
                        sample[field]["lifecycle"] = lifecycle
                self.rejects(unobserved, f"needs the backup path closed, not path 1 {lifecycle}")

    def test_stale_sample_fails(self):
        def stale(record):
            self.sample(record, "retired")["state_after"]["lifecycle"] = "retained"
        self.rejects(stale, "stale sample")
        def migrated(record):
            self.sample(record, "validated-backup")["state_after"]["tuple_generation"] = 2
        self.rejects(migrated, "stale sample")

    def test_phase_path_and_role_labels(self):
        def reordered(record):
            samples = record["client"]["samples"]
            samples[0], samples[1] = samples[1], samples[0]
        self.rejects(reordered, "exactly")
        def fourth(record):
            record["client"]["samples"].append(copy.deepcopy(record["client"]["samples"][2]))
        self.rejects(fourth, "exactly")
        def server_sampled(record):
            self.sample(record, "validated-backup")["role"] = "server"
        self.rejects(server_sampled, "not the client role")
        def other_path(record):
            sample = self.sample(record, "retired")
            sample["path_id"] = 2
            for field in ("state_before", "state_after"):
                sample[field]["wire_id"] = 2
        self.rejects(other_path, "backup's path ID")
        def mislabeled_path(record):
            self.sample(record, "validated-backup")["path_id"] = 2
        self.rejects(mislabeled_path, "not of the sampled path 2")
        def idle_backup(record):
            sample = self.sample(record, "validated-backup")
            for field in ("state_before", "state_after"):
                sample[field].update(local_use="active", primary=True)
        self.rejects(idle_backup, "needs a live, validated backup")
        def unvalidated_idle(record):
            sample = self.sample(record, "negotiated-idle")
            for field in ("state_before", "state_after"):
                sample[field].update(lifecycle="validating", validated=False)
        self.rejects(unvalidated_idle, "needs live, validated, primary path zero")
        def swapped_role(record):
            record["server"]["role"] = "client"
        self.rejects(swapped_role, "server: role")

    def test_heap_and_rss_readings(self):
        def no_heap(record):
            self.sample(record, "negotiated-idle")["go_heap_live"] = unavailable("bytes", "no runtime metric")
        self.rejects(no_heap, "no live Go-heap reading")
        def other_method(record):
            self.sample(record, "retired")["go_heap_live"]["source"] = "runtime.MemStats.HeapInuse"
        self.rejects(other_method, "no live Go-heap reading")
        def unnormalized(record):
            self.sample(record, "retired")["peak_rss"]["bytes"] = 20_000
        self.rejects(unnormalized, "do not normalize")
        def darwin_unit(record):
            self.sample(record, "retired")["peak_rss"] = metric(20_000, "bytes", bytes=20_000)
        self.rejects(darwin_unit, "RSS unit must be kB")
        def foreign_collector(record):
            self.sample(record, "validated-backup")["peak_rss"]["source"] = "getrusage(RUSAGE_SELF).ru_maxrss"
        self.rejects(foreign_collector, re.escape("validated-backup peak_rss: source must be '/proc/self/status VmHWM'"))

    def test_detachment_and_grant_joins_are_separate(self):
        def unjoined(record):
            record["client"]["grant_joins"]["backup"] = False
        self.rejects(unjoined, "every grant must join")
        def undetached(record):
            record["client"]["transport_detachment"]["detached"] = False
        self.rejects(undetached, "did not detach")
        def detachment_as_join(record):
            record["client"]["grant_join_source"] = driver.LIFECYCLE_BOUNDARY_SOURCES["transport_detachment"]
        self.rejects(detachment_as_join, "grant joins come from WaitMultipathIOStoppedV1")
        def server_unjoined(record):
            record["server"]["grant_joins"] = {}
        self.rejects(server_unjoined, "server: its grant did not join")
        def server_timed_out(record):
            record["server"]["peer_closed"] = False
        self.rejects(server_timed_out, "without the client's close")

    def test_run_identity_and_qualifying_state(self):
        def unknown_state(record):
            record["retired_lifecycle"] = "retiring"
        self.rejects(unknown_state, "retained or closed")
        def client_state(record):
            record["client"]["retired_lifecycle"] = "retained"
        self.rejects(client_state, "not the run's")
        def controller(record):
            record["client"]["controller"] = "bbrv3"
        self.rejects(controller, "client: role, controller or toolchain")
        for role in ("server", "client"):
            def unobserved(record):
                record[role]["controller"] = ""
            self.rejects(unobserved, f"{role}: role, controller or toolchain")
        def platform(record):
            record["client"]["platform"] = identity("darwin-arm64")
        self.rejects(platform, "native identity")
        for role in ("server", "client"):
            def unversioned(record):
                del record[role]["format"]
            self.rejects(unversioned, f"{role}: unsupported lifecycle record format")
            def revised(record):
                record[role]["format"] = "mp-mac-c2-lifecycle-memory/2"
            self.rejects(revised, "unsupported lifecycle record format")
            def failed(record):
                record["exit"][role] = 1
            self.rejects(failed, "both roles must exit 0")

    def test_json_types_stay_apart(self):
        for label, edit in (
                ("both roles must exit 0", lambda r: r["exit"].update(client=False)),
                ("every grant must join", lambda r: r["client"]["grant_joins"].update(backup=1)),
                ("did not detach", lambda r: r["client"]["transport_detachment"].update(detached=1)),
                ("its grant did not join", lambda r: r["server"]["grant_joins"].update(origin=1)),
                ("validated-backup state_after: malformed", lambda r: self.sample(r, "validated-backup")["state_after"].update(wire_id=True)),
                ("validated-backup state_after: malformed", lambda r: self.sample(r, "validated-backup")["state_after"].update(validated=1)),
                ("retired state_after: malformed", lambda r: self.sample(r, "retired")["state_after"].pop("local_use"))):
            with self.subTest(label=label):
                self.rejects(edit, label)

    def test_path_ids_are_the_producers_uint32(self):
        for wire_id in (-1, 2**32, True):
            with self.subTest(wire_id=wire_id):
                def out_of_range(record):
                    for phase in ("validated-backup", "retired"):
                        sample = self.sample(record, phase)
                        sample["path_id"] = wire_id
                        for field in ("state_before", "state_after"):
                            sample[field]["wire_id"] = wire_id
                self.rejects(out_of_range, "uint32")

    def test_comparison_pairs_one_qualifying_state(self):
        pairs = driver.match_lifecycle(lifecycle_record("reno"), lifecycle_record("bbrv3", heap=(5, 6, 7)))
        self.assertEqual(pairs, {"negotiated-idle": (4_000_000, 5), "validated-backup": (4_100_000, 6), "retired": (4_010_000, 7)})
        with self.assertRaisesRegex(ValueError, "one side retired to closed, the other to retained"):
            driver.match_lifecycle(lifecycle_record(retired="closed"), lifecycle_record(retired="retained"))
        relabeled = lifecycle_record()
        relabeled["client"]["samples"][1]["path_id"] = 2
        with self.assertRaises(ValueError):
            driver.match_lifecycle(lifecycle_record(), relabeled)
        for status in ("failed", "started", None):
            failed = lifecycle_record()
            failed["status"] = status
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, "pairs succeeded attempts"):
                driver.match_lifecycle(lifecycle_record(), failed)

    def test_comparison_pairs_one_platform_profile(self):
        # A Linux record and a Darwin record are each valid, but no comparison pairs them.
        for first, second in (("linux-amd64", "darwin-arm64"), ("darwin-arm64", "linux-amd64")):
            with self.subTest(first=first, second=second), self.assertRaisesRegex(
                    ValueError, re.escape(f"one side is {first}, the other {second}; a comparison pairs one platform profile")):
                driver.match_lifecycle(lifecycle_record("reno", platform=first), lifecycle_record("bbrv3", platform=second))
        for platform in ("linux-amd64", "darwin-arm64"):
            with self.subTest(platform=platform):
                pairs = driver.match_lifecycle(lifecycle_record("reno", platform=platform),
                                               lifecycle_record("bbrv3", heap=(5, 6, 7), platform=platform))
                self.assertEqual(pairs, {"negotiated-idle": (4_000_000, 5), "validated-backup": (4_100_000, 6),
                                         "retired": (4_010_000, 7)})

    def test_native_lifecycle_record_is_valid_in_darwin_units(self):
        # D14: Darwin negotiates through public admission and reads ru_maxrss in bytes.
        for controller in ("reno", "bbrv3"):
            driver.check_lifecycle(lifecycle_record(controller, platform="darwin-arm64"))
        record = lifecycle_record(platform="darwin-arm64")
        self.sample(record, "retired")["peak_rss"] = metric(20_000, "kB", RSS_SOURCE["linux-amd64"], bytes=20_000 * 1024)
        with self.assertRaisesRegex(ValueError, "RSS unit must be bytes on darwin-arm64"):
            driver.check_lifecycle(record)
        record = lifecycle_record(platform="darwin-arm64")
        self.sample(record, "validated-backup")["peak_rss"]["source"] = RSS_SOURCE["linux-amd64"]
        with self.assertRaisesRegex(ValueError, re.escape("source must be 'getrusage(RUSAGE_SELF).ru_maxrss' on darwin-arm64")):
            driver.check_lifecycle(record)
        record = lifecycle_record(platform="darwin-arm64")
        record["client"]["platform"] = identity("linux-amd64")
        with self.assertRaisesRegex(ValueError, "native identity"):
            driver.check_lifecycle(record)
        self.assertEqual(driver.match_lifecycle(lifecycle_record("reno", platform="darwin-arm64"),
                                                lifecycle_record("bbrv3", platform="darwin-arm64"))["retired"],
                         (4_010_000, 4_010_000))


class LifecycleExecutionTests(unittest.TestCase):
    def invoke(self, root, failure=None, edit=None, extra=("--retired-lifecycle", "closed"), platform="linux-amd64"):
        binary = root / "fixture"
        binary.write_bytes(b"fixture identity")
        output = root / "output"
        processes = {}

        class Process:
            returncode = None

            def __init__(self, role):
                self.role = role

            def wait(self, timeout=None):
                if failure == "timeout" and self.role == "client" and timeout is not None:
                    raise subprocess.TimeoutExpired("fixture", timeout)
                self.returncode = 7 if failure == "exit" and self.role == "client" else 0
                return self.returncode

            def kill(self):
                self.returncode = -9

        def launch(command, env=None, stdout=None, **kwargs):
            spec = json.loads(env["ORDINARY_COST_LIFECYCLE_SPEC"])
            self.assertIn("-test.run=^TestOrdinaryCostLifecycleRole$", command)
            self.assertNotIn("ORDINARY_COST_SPEC", env)
            if failure == "launch" and processes:
                raise OSError("second child launch failed")
            process = Process(spec["role"])
            processes[spec["role"]] = (process, spec, command)
            stdout.write("--- PASS: TestOrdinaryCostLifecycleRole (0.10s)\n")
            record = lifecycle_record(spec["controller"], spec["retired_lifecycle"], platform=platform)
            if edit:
                edit(record)
            Path(spec["output"]).write_text(json.dumps(record[spec["role"]]))
            return process

        with contextlib.ExitStack() as stack:
            system, machine = driver.PROFILES[platform]["host"]
            stack.enter_context(mock.patch.object(driver.platform, "platform", return_value=f"{system}-test"))
            stack.enter_context(mock.patch.object(driver.platform, "system", return_value=system))
            stack.enter_context(mock.patch.object(driver.platform, "machine", return_value=machine))
            stack.enter_context(mock.patch.object(driver.candidate_binding, "bind", side_effect=(
                stub_binding if platform == driver.DARWIN else AssertionError("bound off Darwin"))))
            stack.enter_context(mock.patch.object(driver.shutil, "which", return_value="taskset"))
            stack.enter_context(mock.patch.object(driver.subprocess, "run", return_value=mock.Mock(stdout=f"fixture: {driver.GO_VERSION}\n")))
            stack.enter_context(mock.patch.object(driver.subprocess, "Popen", side_effect=launch))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            code = driver.main(["--candidate", "a" * 40, "--binary", str(binary), "--output", str(output),
                                "--remaining-instances", "1", "--remaining-host-seconds", "60",
                                "--timeout-seconds", "40", "--lifecycle-memory", *extra])
        return code, json.loads((output / "summary.json").read_text()), output, processes

    def test_lifecycle_observation_is_charged_and_read_back(self):
        for controller in ("reno", "bbrv3"):
            with self.subTest(controller=controller), tempfile.TemporaryDirectory() as temporary:
                code, summary, output, processes = self.invoke(Path(temporary), extra=("--retired-lifecycle", "retained", "--controller", controller))
                self.assertEqual(code, 0, summary)
                self.assertTrue(summary["passed"])
                self.assertFalse(summary["judged"])
                self.assertEqual(summary["retired_lifecycle"], "retained")
                self.assertEqual(list(summary["go_heap_live"]), list(driver.LIFECYCLE_PHASES))
                self.assertEqual(summary["instances_charged"], 1)
                self.assertEqual(summary["attempts"][0]["status"], "succeeded")
                self.assertEqual(sorted(processes), ["client", "server"])
                for role, (process, spec, command) in processes.items():
                    self.assertEqual(spec["controller"], controller)
                    self.assertEqual(spec["retired_lifecycle"], "retained")
                    self.assertEqual(spec["address"], driver.SERVER_ADDRESS)
                    self.assertLess(spec["timeout_ns"], 40 * 10**9, "a role stops before the driver kills it")
                    self.assertEqual(command[:3], ["taskset", "-c", driver.SERVER_CPUS if role == "server" else driver.CLIENT_CPUS])
                identity_record = json.loads((output / "identity.json").read_text())
                self.assertEqual(identity_record["workload"], driver.LIFECYCLE)
                self.assertNotIn("comparator", identity_record)
                self.assertEqual(identity_record["lifecycle_boundaries"], driver.LIFECYCLE_BOUNDARIES)
                lines = (output / f"{driver.LIFECYCLE}.jsonl").read_text().splitlines()
                self.assertEqual(len(lines), 1)
                driver.check_lifecycle(json.loads(lines[0]))

    def test_failed_role_or_record_keeps_the_charge_and_reaps_both(self):
        def stale(record):
            record["client"]["samples"][2]["state_after"]["lifecycle"] = "retained"
        for failure, edit in (("launch", None), ("exit", None), ("timeout", None), ("invalid", stale)):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                code, summary, _, processes = self.invoke(Path(temporary), failure=failure, edit=edit)
                self.assertEqual(code, 1)
                self.assertFalse(summary["passed"])
                self.assertEqual(summary["instances_charged"], 1)
                self.assertEqual(summary["attempts"][0]["status"], "failed")
                self.assertTrue(all(process.returncode is not None for process, _, _ in processes.values()))
                if failure in ("exit", "timeout"):
                    self.assertEqual(processes["server"][0].returncode, -9, "the unsampled peer is killed, then reaped")

    def test_lifecycle_arguments(self):
        for extra, message in (((), "go together"),
                               (("--retired-lifecycle", "closed", "--cpu-profile"), "no CPU profile"),
                               (("--retired-lifecycle", "retiring"), "invalid choice")):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as temporary:
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                    self.invoke(Path(temporary), extra=extra)
                self.assertIn(message, stderr.getvalue())
                self.assertFalse((Path(temporary) / "output").exists(), "nothing ran")
        with tempfile.TemporaryDirectory() as temporary:
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                driver.main(["--candidate", "a" * 40, "--binary", "b", "--output", str(Path(temporary) / "o"),
                             "--remaining-instances", "1", "--remaining-host-seconds", "60", "--timeout-seconds", "40",
                             "--smoke-cell", "stream-gso-on", "--retired-lifecycle", "closed"])
            self.assertIn("go together", stderr.getvalue())

    def test_native_lifecycle_runs_through_public_admission(self):
        # Protocol X12: --lifecycle-memory --retired-lifecycle closed on darwin-arm64, per controller.
        for controller in ("reno", "bbrv3"):
            with self.subTest(controller=controller), tempfile.TemporaryDirectory() as temporary:
                code, summary, output, processes = self.invoke(
                    Path(temporary), extra=("--retired-lifecycle", "closed", "--controller", controller,
                                            "--platform-profile", "darwin-arm64", "--timeout-seconds", "135",
                                            "--remaining-instances", "2", "--remaining-host-seconds", "270"),
                    platform="darwin-arm64")
                self.assertEqual(code, 0, summary)
                self.assertEqual((summary["mode"], summary["passed"], summary["judged"]), (driver.LIFECYCLE, True, False))
                self.assertEqual((summary["platform_profile"], summary["instances_charged"]), ("darwin-arm64", 1))
                self.assertEqual(sorted(processes), ["client", "server"])
                for role, (_, spec, command) in processes.items():
                    self.assertEqual(spec["controller"], controller)
                    self.assertNotIn("taskset", command, "Darwin offers no CPU affinity")
                identity_record = json.loads((output / "identity.json").read_text())
                self.assertEqual((identity_record["platform_profile"], identity_record["mode"], identity_record["cells"]),
                                 ("darwin-arm64", driver.LIFECYCLE, []))
                self.assertIn("source", identity_record)
                self.assertIn("binding", identity_record["binary"])
                record = json.loads((output / f"{driver.LIFECYCLE}.jsonl").read_text())
                self.assertEqual(record["platform_profile"], "darwin-arm64")
                self.assertEqual({sample["peak_rss"]["unit"] for sample in record["client"]["samples"]}, {"bytes"})
                driver.check_lifecycle(record)
        with tempfile.TemporaryDirectory() as temporary:
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                self.invoke(Path(temporary), extra=("--retired-lifecycle", "closed", "--platform-profile", "darwin-arm64",
                                                    "--host-sampler", "powermetrics"), platform="darwin-arm64")
            self.assertIn("no CPU profile, revalidation or host sampler", stderr.getvalue())
            self.assertFalse((Path(temporary) / "output").exists())

    def test_short_timeout_launches_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            code, summary, _, processes = self.invoke(Path(temporary), extra=("--retired-lifecycle", "closed", "--timeout-seconds", "10"))
            self.assertEqual(code, 1)
            self.assertEqual(processes, {})
            self.assertIn(f"at least {driver.LIFECYCLE_TIMEOUT_S}", summary["error"])


def stub_binding(source, candidate, binaries, tree=None):
    """A binding record for stand-in binaries; real bindings are tested below and in
    test_candidate_binding."""
    return {"source": {"commit": candidate, "tree": "b" * 40, "head_tree": "b" * 40, "clean": True},
            "bindings": {name: {"method": "stub", "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest()}
                         for name, path in binaries.items()}}


class NativeBindingTests(unittest.TestCase):
    """MP-MAC #1528: on darwin-arm64 the driver refuses a test binary that is not a
    byte-identical rebuild of the clean candidate, before any output or launch."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.repo = binding_fixture.FixtureRepo(self.root)

    def run_driver(self, binary, candidate=None, profile="darwin-arm64"):
        """Run main against the fixture checkout; any role launch is recorded and fails."""
        launches, real_popen = [], subprocess.Popen

        def popen(command, *args, env=None, **kwargs):
            if env is not None and "ORDINARY_COST_SPEC" in env:
                launches.append(command)
                raise OSError("launch spy: no role runs in a binding test")
            return real_popen(command, *args, env=env, **kwargs)

        system, machine = driver.PROFILES[profile]["host"]
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(driver, "GO_VERSION", binding_fixture.GO_VERSION))
            stack.enter_context(mock.patch.object(driver.platform, "system", return_value=system))
            stack.enter_context(mock.patch.object(driver.platform, "machine", return_value=machine))
            stack.enter_context(mock.patch.object(driver.shutil, "which", return_value="taskset"))
            stack.enter_context(mock.patch.object(driver.subprocess, "Popen", side_effect=popen))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            code = driver.main(["--platform-profile", profile, "--controller", "reno", "--diagnostic-cell", "stream",
                                "--candidate", candidate or self.repo.head(), "--binary", str(binary),
                                "--source", str(self.repo.root), "--output", str(self.root / "output"),
                                "--remaining-instances", "56", "--remaining-host-seconds", "7560", "--timeout-seconds", "135"])
        return code, launches

    def refused(self, pattern, binary, candidate=None):
        with self.assertRaisesRegex(ValueError, pattern):
            self.run_driver(binary, candidate)
        self.assertFalse((self.root / "output").exists(), "refused before any output")

    def test_candidate_build_is_accepted_and_recorded(self):
        binary = self.repo.build("ordinary-cost-T27.test", tags="ordinarycost")
        code, launches = self.run_driver(binary)
        self.assertEqual(code, 1)
        self.assertEqual(len(launches), 1, "the bound binary reached its first role launch")
        identity = json.loads((self.root / "output" / "identity.json").read_text())
        self.assertEqual(identity["source"], {"commit": self.repo.head(), "tree": self.repo.tree(),
                                              "head_tree": self.repo.tree(), "clean": True})
        bound = identity["binary"]["binding"]
        self.assertEqual((bound["sha256"], bound["rebuild"]), (identity["binary"]["sha256"], "byte-identical"))
        self.assertEqual(bound["settings"]["-tags"], "ordinarycost")

    def test_stale_dirty_mismatched_or_ignored_builds_are_refused(self):
        first = self.repo.head()
        self.refused("is not the candidate's build", self.repo.stale("stale.test", tags="ordinarycost"))
        self.refused("not the candidate", self.repo.build("current.test", tags="ordinarycost"), candidate=first)
        self.repo.write("extra_ignored.go", "package bindingfixture\n\nconst Extra = 1\n")
        self.refused("recorded tree omits", self.repo.build("ignored.test", tags="ordinarycost"))
        (self.repo.root / "extra_ignored.go").unlink()
        binary = self.repo.build("dirty.test", tags="ordinarycost")
        self.repo.write("fixture.go", 'package bindingfixture\n\nconst Version = "edited"\n')
        self.refused("not clean", binary)

    def test_linux_profile_never_binds(self):
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(driver.candidate_binding, "bind", side_effect=AssertionError("bound on Linux")):
            code, summary, _ = ExecutionTests().invoke(Path(temporary), ("--smoke-cell", "stream-gso-on"))
        self.assertEqual(code, 0, summary)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.run_driver(self.repo.build("linux.test"), profile="linux-amd64")


VERDICT_CANDIDATE = "c" * 40


def set_cpu(record, seconds):
    record["server"]["window_cpu_s"] = seconds
    record["server"]["self_cpu"]["value"] = int(seconds * 10**9)


def empty_second(record):
    ordinary = flows(record, "ordinary")[0]
    ordinary["series"][7] = 0
    ordinary["useful_bytes"] = sum(ordinary["series"])
    resync_useful(record)


def flows(record, label):
    return [item for item in record["client"]["flows"] if item["label"] == label]


class DarwinVerdictTests(unittest.TestCase):
    """MP-MAC #1569 (protocol D12 A): the X11 verdict over the accepted attempt of rounds
    1-3, read only from each attempt's diagnostic.jsonl and identity.json."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def attempt(self, n, controller="reno", cell="stream", opted=None, record_edit=None, identity_edit=None):
        """One accepted $N/a1 directory as the driver writes it: two arm records, identity
        and a summary.json whose embedded figures contradict them."""
        directory = self.root / "cost" / controller / cell / str(n) / "a1"
        directory.mkdir(parents=True)
        records = []
        for profile in (driver.CONTROL, driver.OPTED_IN):
            record = observation(cell, profile, platform=driver.DARWIN, controller=controller)
            record.update(mode="diagnostic", candidate=VERDICT_CANDIDATE, attempt=0, round=0, seed=driver.BASE_SEED,
                          status="succeeded", occupied_s=80.0, cpu_profile=False, timing_eligible=True)
            if profile == driver.OPTED_IN and opted:
                opted(record)
            if record_edit:
                record_edit(record)
            records.append(record)
        (directory / "diagnostic.jsonl").write_text("".join(json.dumps(record) + "\n" for record in records))
        identity_record = {
            "candidate": VERDICT_CANDIDATE, "controller": controller, "platform_profile": driver.DARWIN,
            "mode": "diagnostic", "cells": [cell], "cpu_profile": False,
            "binary": {"path": "/bin/ordinary-cost-T27.test", "sha256": "9" * 64,
                       "binding": binding_fixture.binding_record("9" * 64, "github.com/GridCastIO/quicquic-go")},
            "source": binding_fixture.source_record(VERDICT_CANDIDATE),
        }
        if identity_edit:
            identity_edit(identity_record)
        (directory / "identity.json").write_text(json.dumps(identity_record))
        (directory / "summary.json").write_text(json.dumps({"passed": False, "attempts": [{"server": {"window_cpu_s": 1e9}}]}))
        return directory

    def verdict(self, attempts, extra=()):
        output = self.root / "verdict"
        argv = ["--verdict", "--platform-profile", driver.DARWIN, "--output", str(output), *extra]
        for n, directory in attempts.items():
            argv += ["--attempt", f"{n}={directory}"]
        with contextlib.redirect_stdout(io.StringIO()):
            code = driver.main(argv)
        return code, json.loads((output / "verdict.json").read_text())

    def rounds(self, **attempt):
        per_round = attempt.pop("per_round", {})
        return {n: self.attempt(n, **(attempt | per_round.get(n, {}))) for n in (1, 2, 3)}

    def refused(self, pattern, attempts, extra=()):
        with self.assertRaisesRegex(ValueError, pattern):
            self.verdict(attempts, extra)
        self.assertFalse((self.root / "verdict").exists(), "a refusal writes no verdict")

    def test_reno_cell_passes_and_names_its_inputs(self):
        attempts = self.rounds()
        before = {path: path.read_bytes() for directory in attempts.values() for path in directory.iterdir()}
        code, verdict = self.verdict(attempts)
        self.assertEqual(code, 0)
        self.assertEqual(verdict["schema"], "mp-mac-x11-verdict/1")
        self.assertEqual((verdict["judged"], verdict["passed"], verdict["failures"]), (True, True, []))
        self.assertEqual((verdict["controller"], verdict["cell"], verdict["candidate"], verdict["binary_sha256"]),
                         ("reno", "stream", VERDICT_CANDIDATE, "9" * 64))
        self.assertEqual(verdict["diagnostic"]["goodput_ratio"]["rounds"], [1.0, 1.0, 1.0])
        self.assertEqual([item["round"] for item in verdict["inputs"]], [1, 2, 3])
        for item, directory in zip(verdict["inputs"], attempts.values()):
            self.assertEqual(set(item["files"]), {"diagnostic.jsonl", "identity.json"})
            for name, entry in item["files"].items():
                self.assertEqual(entry, {"path": str(directory / name),
                                         "sha256": hashlib.sha256((directory / name).read_bytes()).hexdigest()})
        self.assertEqual(verdict["host_activity"]["2"], {driver.CONTROL: "unavailable", driver.OPTED_IN: "unavailable"})
        self.assertEqual(before, {path: path.read_bytes() for directory in attempts.values() for path in directory.iterdir()},
                         "the verdict never rewrites an input")

    def test_summary_json_is_not_an_input(self):
        attempts = self.rounds()
        _, expected = self.verdict(attempts)
        shutil.rmtree(self.root / "verdict")
        for directory in attempts.values():
            (directory / "summary.json").write_text("{not json")
        _, verdict = self.verdict(attempts)
        self.assertEqual(verdict, expected)

    def test_each_reno_rule_fails_on_its_own(self):
        def slower(record):
            scale_goodput(record, 0.9)
            set_cpu(record, 54.0)  # the same CPU per useful byte

        def control_latency(record):
            flows(record, "ordinary")[0]["control"]["p99_us"] = 2001.0

        def send_latency(record):
            record["server"]["application_send_call"]["ordinary"]["p99_us"] = 2001.0

        def timeout_close(record):
            record["client"]["flows"][0]["timeout_close"] = True

        def write_error(record):
            record["server"]["write_errors"] = 1

        def memory(record):
            end = record["server"]["peak_rss_end"]
            end["value"] = end["bytes"] = 1_126_401  # just above 1.10 × 1,024,000 bytes

        every = lambda edit: {"opted": edit}
        once = lambda edit: {"per_round": {2: {"opted": edit}}}
        for edit, failure in ((every(slower), "goodput ratio 0.900 below 0.95"),
                              (every(lambda record: set_cpu(record, 66.6)), "CPU per useful byte ratio 1.110 above 1.1"),
                              (every(control_latency), "control p99 1 us over its limit"),
                              (every(send_latency), "application send-call p99 1 us over its limit"),
                              (once(timeout_close), "timeout-only close in rounds [2]"),
                              (once(write_error), "write error or non-timeout close in rounds [2]"),
                              (once(empty_second), "fair progress: an empty second in rounds [2]"),
                              (once(memory), "memory kept growing in rounds [2]")):
            with self.subTest(failure=failure):
                shutil.rmtree(self.root, ignore_errors=True)
                self.root.mkdir()
                code, verdict = self.verdict(self.rounds(**edit))
                self.assertEqual(code, 1)
                self.assertEqual((verdict["judged"], verdict["passed"], verdict["failures"]), (True, False, [failure]))

    def test_darwin_memory_rule_reads_normalized_peak_rss_bytes(self):
        def at_ceiling(record):
            end = record["server"]["peak_rss_end"]
            end["value"] = end["bytes"] = 1_126_400  # exactly 1.10 × the sample: bounded

        code, verdict = self.verdict(self.rounds(opted=at_ceiling))
        self.assertEqual((code, verdict["failures"]), (0, []))
        self.assertEqual(verdict["diagnostic"]["peak_rss_bytes"][driver.OPTED_IN], [1_126_400] * 3)
        self.assertNotIn("peak_rss_kb", verdict["diagnostic"])

    def test_reno_mixed_bulk_reads_both_arms(self):
        # D14: the opted-in mixed-bulk arm negotiates, so the cell has a verdict like the others.
        code, verdict = self.verdict(self.rounds(cell="mixed-bulk"))
        self.assertEqual(code, 0)
        self.assertEqual((verdict["cell"], verdict["judged"], verdict["passed"]), ("mixed-bulk", True, True))

    def test_bbr_is_reported_unjudged_on_every_cell(self):
        for cell in driver.NATIVE_CELLS:
            with self.subTest(cell=cell):
                shutil.rmtree(self.root, ignore_errors=True)
                self.root.mkdir()
                code, verdict = self.verdict(self.rounds(controller="bbrv3", cell=cell, opted=lambda r: set_cpu(r, 90.0)))
                self.assertEqual(code, 0)
                self.assertEqual((verdict["judged"], verdict["passed"]), (False, None))
                self.assertNotIn("diagnostic", verdict)
                self.assertEqual(verdict["observations"]["cpu_per_useful_byte_ratio"]["median"], 1.5)

    def test_identity_that_differs_across_rounds_is_refused(self):
        def identity(**changes):
            return {"per_round": {3: {"identity_edit": lambda record: record.update(changes)}}}

        def records(**changes):
            return {"per_round": {3: {"record_edit": lambda record: record.update(changes)}}}

        # Round 3 is self-consistent and bound; it differs from rounds 1 and 2 only.
        other_candidate = {"per_round": {3: {
            "identity_edit": lambda record: record.update(candidate="d" * 40, source=dict(record["source"], commit="d" * 40)),
            "record_edit": lambda record: record.update(candidate="d" * 40)}}}
        for attempt, pattern in (
                (other_candidate, "do not share one candidate"),
                (identity(binary={"sha256": "7" * 64, "binding": binding_fixture.binding_record("7" * 64)}), "do not share one binary"),
                (identity(controller="bbrv3"), "controller"),
                (identity(cells=["datagram"]), "cell"),
                (identity(mode="smoke"), "diagnostic"),
                (identity(cpu_profile=True), "CPU profil"),
                (identity(platform_profile=driver.LINUX), "darwin-arm64"),
                (records(candidate="d" * 40), "candidate"),
                ({"per_round": {3: {"controller": "bbrv3"}}}, "controller"),
                ({"per_round": {3: {"cell": "datagram"}}}, "cell"),
                (identity(binary={"sha256": "9" * 64}), "binding"),
                (identity(source={"commit": "d" * 40}), "binding")):
            with self.subTest(pattern=pattern, attempt=attempt):
                shutil.rmtree(self.root, ignore_errors=True)
                self.root.mkdir()
                self.refused(pattern, self.rounds(**attempt))

    def test_a_missing_digest_is_not_a_binding(self):
        def unbound(record):
            record["binary"] = {"path": "/bin/ordinary-cost-T27.test", "sha256": None, "binding": {}}

        self.refused("binding", self.rounds(identity_edit=unbound))
        shutil.rmtree(self.root)
        self.root.mkdir()
        self.refused("binding", self.rounds(identity_edit=lambda record: record["binary"].update(sha256="9" * 63)))

    def test_an_incomplete_or_foreign_binding_is_refused_before_output(self):
        # #1576: the full #1528 record, through candidate_binding's one validator.
        def edited(edit):
            return lambda record: edit(record["source"], record["binary"]["binding"])

        cases = binding_fixture.refusals() + [
            ("another commit", lambda source, record: source.update(commit="d" * 40)),
            ("another binary", lambda source, record: record.update(sha256="7" * 64))]
        for label, edit in cases:
            with self.subTest(label=label):
                shutil.rmtree(self.root, ignore_errors=True)
                self.root.mkdir()
                attempts = self.rounds(per_round={2: {"identity_edit": edited(edit)}})
                self.refused(rf"^round 2 attempt {re.escape(str(attempts[2]))} identity\.json: .*(binding|candidate)", attempts)

    def test_one_attempt_cannot_stand_for_two_rounds(self):
        attempts = self.rounds()
        self.refused("round 2.* is round 1's attempt", attempts | {2: attempts[1]})
        self.refused("round 3.* is round 1's attempt", attempts | {3: attempts[1].parent / "." / "a1"})
        # A case-insensitive volume (the APFS default) names one directory many ways.
        alias = attempts[1].parent / "A1"
        if alias.exists() and os.path.samefile(alias, attempts[1]):
            self.refused("round 3.* is round 1's attempt", attempts | {3: alias})

    def test_malformed_input_shapes_name_their_file(self):
        for n, name, malform in ((2, "identity.json", lambda text: "[]"), (3, "diagnostic.jsonl", lambda text: "[]\n[]\n"),
                                 (1, "identity.json", lambda text: json.dumps(json.loads(text) | {"binary": []}))):
            with self.subTest(n=n, name=name):
                shutil.rmtree(self.root, ignore_errors=True)
                self.root.mkdir()
                attempts = self.rounds()
                path = attempts[n] / name
                path.write_text(malform(path.read_text()))
                self.refused(f"round {n} attempt .*{name}", attempts)

    def test_malformed_input_sets_are_refused(self):
        attempts = self.rounds()
        self.refused("rounds 1, 2 and 3", {1: attempts[1], 2: attempts[2]})
        self.refused("rounds 1, 2 and 3", attempts | {4: attempts[3]})
        self.refused("darwin-arm64", attempts, ("--platform-profile", driver.LINUX))
        lines = (attempts[2] / "diagnostic.jsonl").read_text().splitlines()
        (attempts[2] / "diagnostic.jsonl").write_text(lines[0] + "\n")
        self.refused("exactly one unregistered and one opted-in", attempts)
        (attempts[2] / "diagnostic.jsonl").write_text("\n".join(lines + lines[:1]) + "\n")
        self.refused("exactly one unregistered and one opted-in", attempts)
        record = json.loads(lines[1])
        record["server"]["granted"] = False  # fails the existing readback
        (attempts[2] / "diagnostic.jsonl").write_text(lines[0] + "\n" + json.dumps(record) + "\n")
        self.refused("grant does not match", attempts)
        (attempts[2] / "diagnostic.jsonl").unlink()
        self.refused("diagnostic.jsonl", attempts)


def fake_elf(e_machine=183, ei_class=2, ei_data=1):
    """Minimal 64-byte ELF header (e_machine 183 = EM_AARCH64, 62 = EM_X86_64)."""
    return struct.pack("<4sBB10xHH", b"\x7fELF", ei_class, ei_data, 2, e_machine) + b"\x00" * 44


class LinuxArm64ProfileTests(unittest.TestCase):
    """MP-ARM-C1 (#1508) / MP-ARM-Q2 (#1510): explicit linux-arm64 profile, prepared toolchain
    attribution, validated A0 CPU sets and scheduler-counter propagation, and public admission."""

    def test_profile_inventory_identity_gso_and_public_admission(self):
        profile = driver.PROFILES[driver.LINUX_ARM64]
        self.assertEqual(profile["host"], ("Linux", "aarch64"))
        self.assertEqual(profile["identity"], ("linux", "arm64"))
        self.assertEqual(profile["cells"], driver.CELLS)
        self.assertEqual(profile["rss_unit"], "kB")
        self.assertTrue(profile["gso"])
        self.assertTrue(profile["negotiated_multipath"])

        for cell in driver.CELLS:
            for controller in ("reno", "bbrv3"):
                for arm in ("unregistered", "opted-in"):
                    record = observation(cell, arm, platform=driver.LINUX_ARM64, controller=controller)
                    driver.check_observation(record)
                    # GSO is required on every cell without disable override, including mixed and pressure.
                    flipped = copy.deepcopy(record)
                    flipped["server"]["gso_capable"] = not flipped["server"]["gso_capable"]
                    with self.subTest(gso_flip=cell, controller=controller, arm=arm), self.assertRaisesRegex(ValueError, "acceleration"):
                        driver.check_observation(flipped)

        # Opted-in mixed-bulk requires a genuine negotiated two-live-path background flow.
        mixed_opted = observation("mixed-bulk", "opted-in", platform=driver.LINUX_ARM64)
        driver.check_observation(mixed_opted)
        bad_mixed = copy.deepcopy(mixed_opted)
        bad_mixed["client"]["flows"][1]["multipath_negotiated"] = False
        with self.assertRaisesRegex(ValueError, "negotiated two-path"):
            driver.check_observation(bad_mixed)

        # Wrong platform identity, RSS unit, or Linux campaign admission must fail.
        for role in ("server", "client"):
            bad = observation("stream-gso-on", "unregistered", platform=driver.LINUX_ARM64)
            bad[role]["platform"] = identity(driver.LINUX)
            with self.subTest(bad_identity=role), self.assertRaisesRegex(ValueError, "identity"):
                driver.check_observation(bad)
        bad_rss = observation("stream-gso-on", "unregistered", platform=driver.LINUX_ARM64)
        bad_rss["server"]["peak_rss_end"]["unit"] = "bytes"
        with self.assertRaisesRegex(ValueError, "RSS"):
            driver.check_observation(bad_rss)
        bad_alias = observation("stream-gso-on", "unregistered", platform=driver.LINUX_ARM64)
        bad_alias["server"]["rss_kb_end"] += 1
        with self.assertRaisesRegex(ValueError, "rss_kb_end"):
            driver.check_observation(bad_alias)
        with self.assertRaisesRegex(ValueError, "campaign inventory"):
            driver.check_accounting([observation("stream-gso-on", "unregistered", platform=driver.LINUX_ARM64, mode="campaign")])

    def test_prerequisites_require_native_aarch64_non_linuxkit_and_taskset(self):
        driver.check_prerequisites("Linux", "aarch64", lambda name: "/usr/bin/taskset",
                                   driver.LINUX_ARM64, release="6.8.0-142-generic")
        for system, machine, which, release, pattern in (
            ("Linux", "x86_64", lambda _: "/usr/bin/taskset", "6.8.0-142-generic", "Linux aarch64"),
            ("Darwin", "arm64", lambda _: "/usr/bin/taskset", "27.2.0", "Linux aarch64"),
            ("Linux", "aarch64", lambda _: None, "6.8.0-142-generic", "taskset"),
            ("Linux", "aarch64", lambda _: "/usr/bin/taskset", "7.0.14-linuxkit", "LinuxKit"),
        ):
            with self.subTest(system=system, machine=machine, release=release), self.assertRaisesRegex(RuntimeError, pattern):
                driver.check_prerequisites(system, machine, which, driver.LINUX_ARM64, release=release)

    def test_cpu_list_parsing_and_placement_validation(self):
        self.assertEqual(driver.parse_cpu_list("0-3"), (0, 1, 2, 3))
        self.assertEqual(driver.parse_cpu_list("0,2,4-5"), (0, 2, 4, 5))
        for bad in ("", " ", "-1", "5-2", "1,1", "0-2,2", "a-b", "0-1-2"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                driver.parse_cpu_list(bad)

        available = tuple(range(12))
        placement = driver.validate_linux_placement("0-3", "4-7", None, available)
        self.assertEqual(placement["server_cpus"], "0-3")
        self.assertEqual(placement["client_cpus"], "4-7")
        self.assertEqual(placement["server_cpu_ids"], [0, 1, 2, 3])
        self.assertEqual(placement["client_cpu_ids"], [4, 5, 6, 7])
        self.assertEqual(placement["counter_cpus"], [0, 1, 2, 3, 4, 5, 6, 7])
        self.assertEqual(placement["available_cpus"], list(available))
        self.assertIn("host", placement["host_core_attribution"].lower())

        # Historical amd64 masks (8-11 / 12-15 / 24-31), overlapping roles, and uncovered counters fail.
        for server, client, counters, pattern in (
            ("8-11", "12-15", None, "available"),
            ("0-3", "4-7", "8-15,24-31", "available"),
            ("0-3", "3-6", None, "overlap"),
            ("0-3", "4-7", "0-5", "cover"),
            ("0-3", "4-7", "0-7,12", "available"),
        ):
            with self.subTest(server=server, client=client, counters=counters), self.assertRaisesRegex(ValueError, pattern):
                driver.validate_linux_placement(server, client, counters, available)

    def test_scheduler_counters_use_validated_cpu_set(self):
        running = {cpu: (cpu + 1) * 100 for cpu in range(12)}
        self.assertEqual(driver.schedstat_sum_ns(running, [0, 1, 2, 3]), 1000)
        with self.assertRaisesRegex(ValueError, "missing from /proc/schedstat"):
            driver.schedstat_sum_ns(running, [0, 12])

        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            # C-003: empty /proc or missing ksoftirqd/N must fail when require_all=True.
            with mock.patch.object(driver, "PROC_ROOT", proc), mock.patch.object(driver.os, "sysconf", return_value=100):
                with self.assertRaisesRegex(ValueError, r"missing or unreadable.*\[0, 1, 2, 3\]"):
                    driver.softirqd_ns([0, 1, 2, 3], require_all=True)

            # Complete zero-tick counters for 0..3 are valid, and extraneous ksoftirqd/8 is ignored.
            for pid, cpu, ticks in ((10, 0, 0), (11, 1, 0), (12, 2, 0), (13, 3, 0), (14, 8, 999)):
                (proc / str(pid)).mkdir()
                fields = ["S"] + ["0"] * 10 + [str(ticks), "0"]
                (proc / str(pid) / "stat").write_text(f"{pid} (ksoftirqd/{cpu}) " + " ".join(fields) + "\n")
            with mock.patch.object(driver, "PROC_ROOT", proc), mock.patch.object(driver.os, "sysconf", return_value=100):
                self.assertEqual(driver.softirqd_ns([0, 1, 2, 3], require_all=True), 0.0)

            # Nonzero ticks on CPU 0 with complete coverage across 0..3.
            fields = ["S"] + ["0"] * 10 + ["10", "0"]
            (proc / "10" / "stat").write_text("10 (ksoftirqd/0) " + " ".join(fields) + "\n")
            with mock.patch.object(driver, "PROC_ROOT", proc), mock.patch.object(driver.os, "sysconf", return_value=100):
                self.assertAlmostEqual(driver.softirqd_ns([0, 1, 2, 3], require_all=True), 10 * 1e9 / 100)

            # Removing ksoftirqd/2 fails naming [2].
            (proc / "12" / "stat").unlink()
            with mock.patch.object(driver, "PROC_ROOT", proc), mock.patch.object(driver.os, "sysconf", return_value=100):
                with self.assertRaisesRegex(ValueError, r"missing or unreadable.*\[2\]"):
                    driver.softirqd_ns([0, 1, 2, 3], require_all=True)

    def test_prepared_toolchain_and_arm64_binary_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            goroot = root / "go1.27.4"
            go_bin = goroot / "bin" / "go"
            compiler = goroot / "pkg" / "tool" / "linux_arm64" / "compile"
            poll = goroot / "src" / "internal" / "poll" / "fd_unix.go"
            for path, content in ((go_bin, b"fake-go"), (compiler, b"fake-compile"), (poll, b"package poll\n")):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            pin = {
                "goroot": str(goroot.resolve()),
                "go_bin": str(go_bin.resolve()),
                "go_bin_sha256": hashlib.sha256(b"fake-go").hexdigest(),
                "compile_sha256": hashlib.sha256(b"fake-compile").hexdigest(),
                "poll_fd_unix_sha256": hashlib.sha256(b"package poll\n").hexdigest(),
            }
            env_json = json.dumps({"GOVERSION": "go1.27.4", "GOROOT": str(goroot.resolve()), "GOOS": "linux", "GOARCH": "arm64"})
            seen_env = {}

            def fake_run(cmd, **kwargs):
                seen_env.update(kwargs.get("env") or {})
                return mock.Mock(stdout=env_json)

            # C-005: conflicting ambient GOROOT/GOOS/GOARCH/GOFLAGS are cleared by _isolated_go_env.
            ambient = {"GOROOT": "/wrong/root", "GOOS": "darwin", "GOARCH": "amd64", "GOFLAGS": "-mod=readonly"}
            with mock.patch.dict(os.environ, ambient), \
                    mock.patch.object(driver.subprocess, "run", side_effect=fake_run), \
                    mock.patch.dict(driver.A0_ARM64_TOOLCHAINS, {"go1.27.4": pin}):
                info = driver.prepared_toolchain_identity(go_bin, driver.LINUX_ARM64, expected_version="go1.27.4")
            self.assertEqual(seen_env.get("GOTOOLCHAIN"), "local")
            self.assertEqual(seen_env.get("GOENV"), "off")
            self.assertEqual(seen_env.get("GOWORK"), "off")
            for forbidden in ("GOROOT", "GOOS", "GOARCH", "GOFLAGS"):
                self.assertNotIn(forbidden, seen_env)
            self.assertEqual(info["goversion"], "go1.27.4")
            self.assertEqual(info["goroot"], str(goroot.resolve()))
            self.assertEqual(info["go_bin"], str(go_bin.resolve()))
            self.assertEqual(info["poll_fd_unix_sha256"], pin["poll_fd_unix_sha256"])

            # C-004: alternate installation path and symlink-relocated A0 pin are refused BEFORE executing.
            alt_go = root / "alt" / "bin" / "go"
            alt_go.parent.mkdir(parents=True)
            alt_go.write_bytes(b"fake-go")
            with mock.patch.dict(driver.A0_ARM64_TOOLCHAINS, {"go1.27.4": pin}), \
                    mock.patch.object(driver.subprocess, "run", side_effect=AssertionError("must refuse before exec")), \
                    self.assertRaisesRegex(ValueError, "refusing alternate installation"):
                driver.prepared_toolchain_identity(alt_go, driver.LINUX_ARM64, expected_version="go1.27.4")

            linked_root = root / "linked-go1.27.4"
            linked_root.symlink_to(goroot.resolve())
            linked_pin = dict(pin, goroot=str(linked_root), go_bin=str(linked_root / "bin" / "go"))
            with mock.patch.dict(driver.A0_ARM64_TOOLCHAINS, {"go1.27.4": linked_pin}), \
                    mock.patch.object(driver.subprocess, "run", side_effect=AssertionError("must refuse relocated pin before exec")), \
                    self.assertRaisesRegex(ValueError, "refusing alternate installation"):
                driver.prepared_toolchain_identity(linked_root / "bin" / "go", driver.LINUX_ARM64, expected_version="go1.27.4")

            # C-004: tampered bin/go, compile, or fd_unix.go digest fails BEFORE execution.
            for field in ("go_bin_sha256", "compile_sha256", "poll_fd_unix_sha256"):
                bad_pin = dict(pin, **{field: "0" * 64})
                with self.subTest(bad_digest=field), \
                        mock.patch.dict(driver.A0_ARM64_TOOLCHAINS, {"go1.27.4": bad_pin}), \
                        mock.patch.object(driver.subprocess, "run", side_effect=AssertionError("must refuse before exec")), \
                        self.assertRaisesRegex(ValueError, "does not match A0"):
                    driver.prepared_toolchain_identity(go_bin, driver.LINUX_ARM64, expected_version="go1.27.4")

            # Unknown Go pin is refused.
            with self.assertRaisesRegex(ValueError, "unsupported prepared Go pin"):
                driver.prepared_toolchain_identity(go_bin, driver.LINUX_ARM64, expected_version="go1.27.0")

            # Clean source checkout succeeds; dirty checkout or wrong commit is refused.
            repo = root / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "test"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "test@local"], cwd=repo, check=True)
            (repo / ".gitignore").write_text("mockgen_tmp.go\n")
            (repo / "go.mod").write_text("module github.com/GridCastIO/quicquic-go\n\ngo 1.27\n")
            (repo / "fixture.go").write_text("package quic\n")
            (repo / "fixture_test.go").write_text("package quic\n")
            (repo / "cmd" / "udprelay").mkdir(parents=True)
            (repo / "cmd" / "udprelay" / "main.go").write_text("package main\n")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
            head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()
            src_ident = driver.linux_source_identity(repo, head)
            self.assertTrue(src_ident["clean"])
            self.assertEqual(src_ident["commit"], head)
            with self.assertRaisesRegex(ValueError, "not candidate"):
                driver.linux_source_identity(repo, "0" * 40)
            (repo / "fixture.go").write_text("package quic // dirty\n")
            with self.assertRaisesRegex(ValueError, "not clean"):
                driver.linux_source_identity(repo, head)
            # Even when hidden from git status via assume-unchanged, private-index snapshot catches it.
            subprocess.run(["git", "update-index", "--assume-unchanged", "fixture.go"], cwd=repo, check=True)
            self.assertEqual(subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True, text=True, check=True).stdout, "")
            with self.assertRaisesRegex(ValueError, "not clean"):
                driver.linux_source_identity(repo, head)
            subprocess.run(["git", "update-index", "--no-assume-unchanged", "fixture.go"], cwd=repo, check=True)
            (repo / "fixture.go").write_text("package quic\n")

            # C-002 / C-010 / C-015: candidate build binding verifies selected sources against
            # the recorded tree (rejecting gitignored Go files on both test and build forms),
            # rebuilds byte-identically, and stages the verified executable into stage_dir.
            arm_bin = root / "ordinary.test"
            arm_bin.write_bytes(fake_elf(183))
            build_out = (
                f"{arm_bin}: go1.27.4\n"
                "\tpath\tgithub.com/GridCastIO/quicquic-go.test\n"
                "\tmod\tgithub.com/GridCastIO/quicquic-go\t(devel)\n"
                "\tbuild\t-tags=ordinarycost\n"
                "\tbuild\tCGO_ENABLED=0\n"
                "\tbuild\tGOOS=linux\n"
                "\tbuild\tGOARCH=arm64\n"
            )
            relay_bin = root / "udprelay"
            relay_bin.write_bytes(fake_elf(183))
            relay_build_out = (
                f"{relay_bin}: go1.27.4\n"
                "\tpath\tgithub.com/GridCastIO/quicquic-go/cmd/udprelay\n"
                "\tmod\tgithub.com/GridCastIO/quicquic-go\t(devel)\n"
                "\tbuild\tCGO_ENABLED=0\n"
                "\tbuild\tGOOS=linux\n"
                "\tbuild\tGOARCH=arm64\n"
                "\tbuild\tvcs=git\n"
            )
            real_run = subprocess.run
            rebuilt_bytes = arm_bin.read_bytes()
            include_ignored = [False]
            rebuilt_outputs = []

            def fake_bind_run(cmd, **kwargs):
                if cmd[0] == "git":
                    return real_run(cmd, **kwargs)
                self.assertEqual(cmd[0], str(go_bin.resolve()), "must reuse verified absolute go_bin")
                if cmd[1] == "list" and "-m" in cmd:
                    return mock.Mock(stdout=f"github.com/GridCastIO/quicquic-go\t{repo.resolve()}\n")
                if cmd[1] == "list" and "-json" in cmd:
                    cwd_dir = Path(kwargs["cwd"]).resolve()
                    is_relay = cwd_dir == (repo / "cmd" / "udprelay").resolve()
                    go_files = ["main.go"] if is_relay else ["fixture.go"]
                    if include_ignored[0]:
                        go_files.append("mockgen_tmp.go")
                    pkg_obj = {
                        "Dir": str(cwd_dir),
                        "Module": {"Main": True, "GoMod": str((repo / "go.mod").resolve())},
                        "GoFiles": go_files,
                        "TestGoFiles": [] if is_relay else ["fixture_test.go"],
                    }
                    return mock.Mock(stdout=json.dumps(pkg_obj) + "\n")
                if cmd[1] in ("test", "build"):
                    out_idx = cmd.index("-o") + 1
                    rebuilt_outputs.append(cmd[out_idx])
                    Path(cmd[out_idx]).write_bytes(rebuilt_bytes)
                    return mock.Mock(stdout="")
                raise AssertionError(f"unexpected command {cmd}")

            bin_record = {"path": str(arm_bin.resolve()), "sha256": hashlib.sha256(arm_bin.read_bytes()).hexdigest(),
                          "build_info": build_out, "elf_machine": 183}
            relay_record = {"path": str(relay_bin.resolve()), "sha256": hashlib.sha256(relay_bin.read_bytes()).hexdigest(),
                            "build_info": relay_build_out, "elf_machine": 183}
            stage_dir = root / "staged-bin"
            with mock.patch.object(driver.subprocess, "run", side_effect=fake_bind_run):
                bound = driver.bind_linux_arm64_binary(repo, head, bin_record, info, stage_dir=stage_dir)
            self.assertIsInstance(bound, driver.BoundArm64Binary)
            self.assertEqual(
                set(bound.binding),
                {"method", "package", "form", "toolchain", "go_bin", "settings", "sha256", "rebuild"},
            )
            self.assertEqual(bound.binding["method"], driver.ARM64_BIND_METHOD)
            self.assertEqual(bound.binding["form"], "test")
            self.assertEqual(bound.binding["go_bin"], str(go_bin.resolve()))
            self.assertEqual(bound.binding["sha256"], bin_record["sha256"])
            self.assertEqual(bound.launch_path, rebuilt_outputs[-1])
            staged_output = Path(bound.launch_path)
            self.assertTrue(staged_output.is_relative_to(stage_dir.resolve()))
            self.assertTrue(staged_output.is_file(), "reported staged executable must stay live in caller-owned staging")
            self.assertEqual(staged_output.read_bytes(), arm_bin.read_bytes())

            # Git-ignored source compiled into either test or build form is refused even when git status is clean.
            (repo / "mockgen_tmp.go").write_text("package quic\n")
            (repo / "cmd" / "udprelay" / "mockgen_tmp.go").write_text("package main\n")
            self.assertEqual(driver.linux_source_identity(repo, head)["clean"], True)
            include_ignored[0] = True
            for form_name, rec in (("test", bin_record), ("build", relay_record)):
                with self.subTest(ignored_form=form_name), \
                        mock.patch.object(driver.subprocess, "run", side_effect=fake_bind_run), \
                        self.assertRaisesRegex(ValueError, "recorded tree omits"):
                    driver.bind_linux_arm64_binary(repo, head, rec, info)
            include_ignored[0] = False
            (repo / "mockgen_tmp.go").unlink()
            (repo / "cmd" / "udprelay" / "mockgen_tmp.go").unlink()

            rebuilt_bytes = fake_elf(183) + b"different-revision"
            bad_stage = root / "bad-staged-bin"
            with mock.patch.object(driver.subprocess, "run", side_effect=fake_bind_run), \
                    self.assertRaisesRegex(ValueError, "does not match a clean candidate rebuild"):
                driver.bind_linux_arm64_binary(repo, head, bin_record, info, stage_dir=bad_stage)
            self.assertFalse((bad_stage / arm_bin.name).exists(), "failed rebuild must not leave staged binary")

            # C-009 / C-017: venue applicability distinguishes bound, guest-only-unbound-host, and
            # drift across host config digests AND live A0 guest package versions (python3, git, etc.).
            host_ok = {
                "lima_yaml_sha256": driver.A0_VENUE_IDENTITY["lima_yaml_sha256"],
                "cloud_config_yaml_sha256": driver.A0_VENUE_IDENTITY["cloud_config_yaml_sha256"],
            }
            fake_os_release = 'PRETTY_NAME="Ubuntu 24.04.4 LTS"\nVERSION_ID="24.04"\n'
            fake_build_info = "build_name: server\nserial: 20260814\n"

            orig_exists, orig_read = Path.exists, Path.read_text
            with mock.patch.object(driver.platform, "release", return_value="6.8.0-142-generic"), \
                    mock.patch.object(driver.platform, "machine", return_value="aarch64"), \
                    mock.patch.object(driver, "linux_kernel_package", return_value="installed 6.8.0-142.142"), \
                    mock.patch.object(driver, "linux_package_versions", return_value=dict(driver.A0_VENUE_PACKAGES)), \
                    mock.patch.object(Path, "exists", lambda p: True if str(p) in ("/etc/os-release", "/etc/cloud/build.info") else orig_exists(p)), \
                    mock.patch.object(Path, "read_text", lambda p, *a, **kw: fake_os_release if str(p) == "/etc/os-release" else (fake_build_info if str(p) == "/etc/cloud/build.info" else orig_read(p, *a, **kw))):
                v_unbound = driver.linux_venue_identity(available_cpus=tuple(range(12)))
                self.assertEqual(v_unbound["a0_applicability"], "guest-only-unbound-host")
                self.assertTrue(v_unbound["a0_guest_match"])
                self.assertFalse(v_unbound["a0_host_match"])

                v_bound = driver.linux_venue_identity(available_cpus=tuple(range(12)), host_venue=host_ok)
                self.assertEqual(v_bound["a0_applicability"], "bound")
                self.assertTrue(v_bound["a0_guest_match"])
                self.assertTrue(v_bound["a0_host_match"])
                self.assertEqual(v_bound["a0_drift"], [])
                self.assertEqual(v_bound["packages"], driver.A0_VENUE_PACKAGES)

                v_drift = driver.linux_venue_identity(available_cpus=tuple(range(12)),
                                                      host_venue=dict(host_ok, lima_yaml_sha256="0" * 64))
                self.assertEqual(v_drift["a0_applicability"], "drift")
                self.assertTrue(any("lima_yaml_sha256" in d for d in v_drift["a0_drift"]))

                for drifted_pkg in ("python3", "git"):
                    drifted = dict(driver.A0_VENUE_PACKAGES, **{drifted_pkg: "installed 9.9.9-drifted"})
                    with self.subTest(drifted_pkg=drifted_pkg), \
                            mock.patch.object(driver, "linux_package_versions", return_value=drifted):
                        v_pkg_drift = driver.linux_venue_identity(available_cpus=tuple(range(12)), host_venue=host_ok)
                    self.assertEqual(v_pkg_drift["a0_applicability"], "drift")
                    self.assertFalse(v_pkg_drift["a0_guest_match"])
                    self.assertTrue(any(f"package {drifted_pkg}" in d for d in v_pkg_drift["a0_drift"]))

            # Wrong GOVERSION (e.g. /usr/local/go go1.27.0) or wrong GOARCH fails.
            for bad_env, pattern in (
                ({"GOVERSION": "go1.27.0", "GOROOT": str(goroot.resolve()), "GOOS": "linux", "GOARCH": "arm64"}, "go1.27.4"),
                ({"GOVERSION": "go1.27.4", "GOROOT": str(goroot.resolve()), "GOOS": "linux", "GOARCH": "amd64"}, "linux/arm64"),
                ({"GOVERSION": "go1.27.4", "GOROOT": str(root / "other"), "GOOS": "linux", "GOARCH": "arm64"}, "GOROOT"),
            ):
                with self.subTest(bad_env=bad_env), \
                        mock.patch.dict(driver.A0_ARM64_TOOLCHAINS, {"go1.27.4": pin}), \
                        mock.patch.object(driver.subprocess, "run", return_value=mock.Mock(stdout=json.dumps(bad_env))), \
                        self.assertRaisesRegex(ValueError, pattern):
                    driver.prepared_toolchain_identity(go_bin, driver.LINUX_ARM64, expected_version="go1.27.4")

            # Binary ELF + go version -m checks on linux-arm64.
            amd_bin = root / "ordinary-amd64.test"
            amd_bin.write_bytes(fake_elf(62))
            with mock.patch.object(driver.subprocess, "run", return_value=mock.Mock(stdout=build_out)):
                ident = driver.binary_identity(arm_bin, go_bin=go_bin, platform_profile=driver.LINUX_ARM64, expected_version="go1.27.4")
            self.assertEqual(ident["elf_machine"], 183)
            with mock.patch.object(driver.subprocess, "run", return_value=mock.Mock(stdout=build_out)), \
                    self.assertRaisesRegex(ValueError, "ELF64 little-endian"):
                driver.binary_identity(amd_bin, go_bin=go_bin, platform_profile=driver.LINUX_ARM64, expected_version="go1.27.4")
            bad_arch = build_out.replace("GOARCH=arm64", "GOARCH=amd64")
            with mock.patch.object(driver.subprocess, "run", return_value=mock.Mock(stdout=bad_arch)), \
                    self.assertRaisesRegex(ValueError, "linux/arm64"):
                driver.binary_identity(arm_bin, go_bin=go_bin, platform_profile=driver.LINUX_ARM64, expected_version="go1.27.4")

    def test_linux_arm64_ordinary_launch_seam_propagates_cpus_counters_and_runs_both_arms(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "fixture.test"
            binary.write_bytes(fake_elf(183))
            launched_commands, launched_envs, seen_softirq = [], [], []
            staged_paths, launch_exists, wait_exists = [], [], []

            class Process:
                returncode = 0

                def __init__(self, executable):
                    self.executable = executable

                def wait(self, timeout=None):
                    wait_exists.append((self.executable, Path(self.executable).is_file()))
                    return 0

                def kill(self):
                    self.returncode = -9

            real_popen = subprocess.Popen

            def launch(command, env=None, stdout=None, **kwargs):
                if env is None or ("ORDINARY_COST_SPEC" not in env and "ORDINARY_COST_LIFECYCLE_SPEC" not in env):
                    return real_popen(command, env=env, stdout=stdout, **kwargs)
                launched_commands.append(command)
                launched_envs.append(env)
                executable = command[3]
                launch_exists.append((executable, Path(executable).is_file()))
                if "ORDINARY_COST_LIFECYCLE_SPEC" in env:
                    spec = json.loads(env["ORDINARY_COST_LIFECYCLE_SPEC"])
                    stdout.write("--- PASS: TestOrdinaryCostLifecycleRole (0.01s)\n")
                    record = lifecycle_record(spec["controller"], spec["retired_lifecycle"], platform=driver.LINUX_ARM64)
                    Path(spec["output"]).write_text(json.dumps(record[spec["role"]]))
                    return Process(executable)
                spec = json.loads(env["ORDINARY_COST_SPEC"])
                stdout.write("--- PASS: TestOrdinaryCostRole (0.01s)\n")
                record = observation(spec["cell"], spec["profile"], platform=driver.LINUX_ARM64, controller=spec["controller"])
                Path(spec["output"]).write_text(json.dumps(record[spec["role"]]))
                return Process(executable)

            def softirq_spy(counter_cpus=driver.FIXTURE_CPUS, require_all=False):
                self.assertTrue(require_all, "linux-arm64 must require complete per-CPU softirq counters")
                seen_softirq.append(list(counter_cpus))
                return 0.0

            sched_calls = [0]

            def high_schedstat():
                sched_calls[0] += 1
                # Above-threshold guest CPU delta (20s across CPUs 0..7) to verify C-006.
                base = 0 if sched_calls[0] % 2 == 1 else 20 * 10**9
                return {cpu: base if cpu == 0 else 0 for cpu in range(12)}

            expected_binary_keys = {"path", "sha256", "build_info", "elf_machine", "binding"}
            expected_binding_keys = {"method", "package", "form", "toolchain", "go_bin", "settings", "sha256", "rebuild"}

            def invoke(output, *extra, bind_side_effect=None):
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(driver.platform, "system", return_value="Linux"))
                    stack.enter_context(mock.patch.object(driver.platform, "machine", return_value="aarch64"))
                    stack.enter_context(mock.patch.object(driver.platform, "release", return_value="6.8.0-142-generic"))
                    stack.enter_context(mock.patch.object(driver.platform, "platform", return_value="Linux-6.8.0-142-generic-aarch64"))
                    stack.enter_context(mock.patch.object(driver.shutil, "which", return_value="/usr/bin/taskset"))
                    stack.enter_context(mock.patch.object(driver, "available_linux_cpus", return_value=tuple(range(12))))
                    stack.enter_context(mock.patch.object(driver, "wait_quiet", side_effect=AssertionError("historical quiet wait must not run on linux-arm64")))
                    stack.enter_context(mock.patch.object(driver, "schedstat_running_ns", side_effect=high_schedstat))
                    stack.enter_context(mock.patch.object(driver, "softirqd_ns", side_effect=softirq_spy))
                    stack.enter_context(mock.patch.object(driver, "prepared_toolchain_identity", return_value={
                        "go_bin": "/prepared/go1.27.4/bin/go", "goroot": "/prepared/go1.27.4",
                        "goversion": "go1.27.4", "goos": "linux", "goarch": "arm64", "gotoolchain": "local",
                        "go_bin_sha256": "1" * 64, "compile_sha256": "2" * 64, "poll_fd_unix_sha256": "3" * 64,
                    }))
                    stack.enter_context(mock.patch.object(driver, "linux_venue_identity", return_value={
                        "uname": "Linux lima-infra-garm-warm-linux-arm64 6.8.0-142-generic aarch64",
                        "kernel_release": "6.8.0-142-generic", "os_pretty_name": "Ubuntu 24.04.4 LTS",
                        "available_cpus": list(range(12)), "a0_applicability": "guest-only-unbound-host",
                    }))
                    stack.enter_context(mock.patch.object(driver, "linux_source_identity", return_value={
                        "commit": "a" * 40, "tree": "b" * 40, "clean": True,
                    }))
                    stack.enter_context(mock.patch.object(driver, "binary_identity", return_value={
                        "path": str(binary), "sha256": "c" * 64, "build_info": f"{binary}: go1.27.4\n", "elf_machine": 183,
                    }))

                    def fake_stage_bind(src, cand, b, tc, source_identity=None, stage_dir=None):
                        launch_path = None
                        if stage_dir is not None:
                            Path(stage_dir).mkdir(parents=True, exist_ok=True)
                            dest = Path(stage_dir) / "verified-renamed-fixture.test"
                            dest.write_bytes(Path(b["path"]).read_bytes())
                            launch_path = str(dest)
                            staged_paths.append(launch_path)
                        return driver.BoundArm64Binary(
                            binding={
                                "method": driver.ARM64_BIND_METHOD, "package": "github.com/GridCastIO/quicquic-go",
                                "form": "test", "toolchain": tc["goversion"], "go_bin": tc["go_bin"],
                                "settings": {}, "sha256": b["sha256"], "rebuild": "byte-identical",
                            },
                            launch_path=launch_path,
                        )

                    stack.enter_context(mock.patch.object(
                        driver, "bind_linux_arm64_binary", side_effect=bind_side_effect or fake_stage_bind,
                    ))
                    stack.enter_context(mock.patch.object(driver.candidate_binding, "bind", side_effect=AssertionError("Darwin bind must not run on linux-arm64")))
                    stack.enter_context(mock.patch.object(driver.subprocess, "Popen", side_effect=launch))
                    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    return driver.main([
                        "--platform-profile", driver.LINUX_ARM64, "--candidate", "a" * 40, "--binary", str(binary),
                        "--output", str(output), "--remaining-instances", "2", "--remaining-host-seconds", "300",
                        "--timeout-seconds", "135", *extra,
                    ])

            out1 = root / "out1"
            code = invoke(out1, "--smoke-cell", "stream-gso-on", "--controller", "bbrv3")
            self.assertEqual(code, 0)
            summary = json.loads((out1 / "summary.json").read_text())
            self.assertTrue(summary["passed"])
            self.assertFalse(summary["judged"])
            self.assertEqual(summary["observations"], 2, "both unregistered and opted-in arms run after activation")
            self.assertNotIn("not_run", summary)
            recs = [json.loads(line) for line in (out1 / "smoke.jsonl").read_text().splitlines()]
            self.assertEqual([r["profile"] for r in recs], [driver.CONTROL, driver.OPTED_IN])
            rec1 = recs[0]
            self.assertGreater(rec1["foreign_cpu_s"], 10.0)
            self.assertNotIn("contaminated", rec1, "C-006: amd64 contamination threshold must not apply to linux-arm64")
            self.assertEqual([cmd[:3] for cmd in launched_commands], [["taskset", "-c", "0-3"], ["taskset", "-c", "4-7"]] * 2)
            smoke_staged = staged_paths[-1]
            self.assertTrue(smoke_staged.endswith("/verified-renamed-fixture.test"))
            for cmd in launched_commands:
                self.assertEqual(cmd[3], smoke_staged, "must launch verifier-reported staged binary without reconstructing input filename")
                self.assertNotEqual(cmd[3], str(binary), "must launch verified run-owned staged binary, not caller path")
                self.assertFalse(Path(cmd[3]).exists(), "run-owned staged binary directory cleaned up after join")
            self.assertEqual(launch_exists, [(smoke_staged, True)] * 4, "reported staged executable must exist at smoke launch")
            self.assertEqual(wait_exists, [(smoke_staged, True)] * 4, "reported staged executable must exist during smoke child wait")
            self.assertEqual([env["GOMAXPROCS"] for env in launched_envs], ["4", "4", "4", "4"])
            self.assertEqual(seen_softirq, [[0, 1, 2, 3, 4, 5, 6, 7]] * 4)
            ident = json.loads((out1 / "identity.json").read_text())
            self.assertEqual(ident["server_cpus"], "0-3")
            self.assertEqual(ident["client_cpus"], "4-7")
            self.assertEqual(ident["counter_cpus"], [0, 1, 2, 3, 4, 5, 6, 7])
            self.assertIn("toolchain", ident)
            self.assertIn("venue", ident)
            self.assertIn("source", ident)
            self.assertEqual(set(ident["binary"]), expected_binary_keys)
            self.assertEqual(ident["binary"]["path"], str(binary))
            self.assertEqual(set(ident["binary"]["binding"]), expected_binding_keys)
            self.assertEqual(ident["binary"]["binding"]["method"], driver.ARM64_BIND_METHOD)
            self.assertIn("host_core_attribution", ident["cpu_placement"])

            # Custom valid CPU sets propagate cleanly across both mixed-bulk arms.
            launched_commands.clear()
            launched_envs.clear()
            seen_softirq.clear()
            launch_exists.clear()
            wait_exists.clear()
            out2 = root / "out2"
            code = invoke(out2, "--smoke-cell", "mixed-bulk", "--server-cpus", "0-1", "--client-cpus", "2-3")
            self.assertEqual(code, 0)
            self.assertEqual([cmd[:3] for cmd in launched_commands], [["taskset", "-c", "0-1"], ["taskset", "-c", "2-3"]] * 2)
            self.assertEqual([env["GOMAXPROCS"] for env in launched_envs], ["2", "2", "2", "2"])
            self.assertEqual(seen_softirq, [[0, 1, 2, 3]] * 4)

            # Lifecycle memory runs cleanly on linux-arm64 after activation with validated CPU sets
            # and shares the verifier-reported staged launch path.
            launched_commands.clear()
            launched_envs.clear()
            launch_exists.clear()
            wait_exists.clear()
            out_life = root / "out-life"
            code = invoke(out_life, "--lifecycle-memory", "--retired-lifecycle", "closed", "--controller", "bbrv3")
            self.assertEqual(code, 0)
            life_summary = json.loads((out_life / "summary.json").read_text())
            self.assertTrue(life_summary["passed"])
            self.assertEqual(life_summary["mode"], driver.LIFECYCLE)
            self.assertEqual(life_summary["retired_lifecycle"], "closed")
            self.assertEqual([cmd[:3] for cmd in launched_commands], [["taskset", "-c", "0-3"], ["taskset", "-c", "4-7"]])
            life_staged = staged_paths[-1]
            self.assertTrue(life_staged.endswith("/verified-renamed-fixture.test"))
            for cmd in launched_commands:
                self.assertEqual(cmd[3], life_staged, "lifecycle mode must launch verifier-reported staged binary")
                self.assertFalse(Path(cmd[3]).exists(), "lifecycle staged binary directory cleaned up after join")
            self.assertEqual(launch_exists, [(life_staged, True)] * 2, "reported staged executable must exist at lifecycle launch")
            self.assertEqual(wait_exists, [(life_staged, True)] * 2, "reported staged executable must exist during lifecycle child wait")
            life_ident = json.loads((out_life / "identity.json").read_text())
            self.assertEqual(set(life_ident["binary"]), expected_binary_keys)
            self.assertEqual(set(life_ident["binary"]["binding"]), expected_binding_keys)
            self.assertEqual([env["GOMAXPROCS"] for env in launched_envs], ["4", "4"])

            # Binding rejection in the ordinary-cost driver fails before output creation or role launch.
            launched_commands.clear()
            launched_envs.clear()
            launch_exists.clear()
            wait_exists.clear()
            bad_bind_out = root / "out-bad-bind"
            with self.assertRaisesRegex(ValueError, "does not match a clean candidate rebuild"):
                invoke(
                    bad_bind_out,
                    "--smoke-cell", "stream-gso-on",
                    bind_side_effect=ValueError("fixture.test does not match a clean candidate rebuild"),
                )
            self.assertFalse(bad_bind_out.exists(), "binding rejection must fail before creating output directory")
            self.assertEqual(launched_commands, [], "binding rejection must not launch any role")

            # Partial launch failure on linux-arm64 kills and reaps the launched server and keeps the charge.
            partial_procs = []

            class PartialProc:
                returncode = None

                def wait(self, timeout=None):
                    return self.returncode

                def kill(self):
                    self.returncode = -9

            def partial_launch(command, env=None, stdout=None, **kwargs):
                if env is None or "ORDINARY_COST_SPEC" not in env:
                    return real_popen(command, env=env, stdout=stdout, **kwargs)
                if partial_procs:
                    raise OSError("client launch failed")
                proc = PartialProc()
                partial_procs.append(proc)
                return proc

            def partial_stage_bind(src, cand, b, tc, source_identity=None, stage_dir=None):
                Path(stage_dir).mkdir(parents=True, exist_ok=True)
                dest = Path(stage_dir) / "verified-renamed-fixture.test"
                dest.write_bytes(Path(b["path"]).read_bytes())
                return driver.BoundArm64Binary(
                    binding={
                        "method": driver.ARM64_BIND_METHOD, "package": "github.com/GridCastIO/quicquic-go",
                        "form": "test", "toolchain": "go1.26.11", "go_bin": "/prepared/go1.26.11/bin/go",
                        "settings": {}, "sha256": "c" * 64, "rebuild": "byte-identical",
                    },
                    launch_path=str(dest),
                )

            out_partial = root / "out-partial"
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(driver.platform, "system", return_value="Linux"))
                stack.enter_context(mock.patch.object(driver.platform, "machine", return_value="aarch64"))
                stack.enter_context(mock.patch.object(driver.platform, "release", return_value="6.8.0-142-generic"))
                stack.enter_context(mock.patch.object(driver.platform, "platform", return_value="Linux-6.8.0-142-generic-aarch64"))
                stack.enter_context(mock.patch.object(driver.shutil, "which", return_value="/usr/bin/taskset"))
                stack.enter_context(mock.patch.object(driver, "available_linux_cpus", return_value=tuple(range(12))))
                stack.enter_context(mock.patch.object(driver, "schedstat_running_ns", return_value=dict.fromkeys(range(12), 0)))
                stack.enter_context(mock.patch.object(driver, "softirqd_ns", return_value=0.0))
                stack.enter_context(mock.patch.object(driver, "prepared_toolchain_identity", return_value={
                    "go_bin": "/prepared/go1.26.11/bin/go", "goroot": "/prepared/go1.26.11",
                    "goversion": "go1.26.11", "goos": "linux", "goarch": "arm64", "gotoolchain": "local",
                    "go_bin_sha256": "1" * 64, "compile_sha256": "2" * 64, "poll_fd_unix_sha256": "3" * 64,
                }))
                stack.enter_context(mock.patch.object(driver, "linux_venue_identity", return_value={
                    "uname": "Linux lima-infra-garm-warm-linux-arm64 6.8.0-142-generic aarch64",
                    "kernel_release": "6.8.0-142-generic", "available_cpus": list(range(12)),
                }))
                stack.enter_context(mock.patch.object(driver, "linux_source_identity", return_value={
                    "commit": "a" * 40, "tree": "b" * 40, "clean": True,
                }))
                stack.enter_context(mock.patch.object(driver, "binary_identity", return_value={
                    "path": str(binary), "sha256": "c" * 64, "build_info": f"{binary}: go1.26.11\n", "elf_machine": 183,
                }))
                stack.enter_context(mock.patch.object(driver, "bind_linux_arm64_binary", side_effect=partial_stage_bind))
                stack.enter_context(mock.patch.object(driver.subprocess, "Popen", side_effect=partial_launch))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                code = driver.main([
                    "--platform-profile", driver.LINUX_ARM64, "--go-version", "go1.26.11",
                    "--candidate", "a" * 40, "--binary", str(binary), "--output", str(out_partial),
                    "--remaining-instances", "2", "--remaining-host-seconds", "300",
                    "--timeout-seconds", "135", "--smoke-cell", "stream-gso-on",
                ])
            self.assertEqual(code, 1)
            self.assertEqual(len(partial_procs), 1)
            self.assertEqual(partial_procs[0].returncode, -9, "first child killed and reaped on partial launch")
            partial_summary = json.loads((out_partial / "summary.json").read_text())
            self.assertEqual(partial_summary["instances_charged"], 1)
            self.assertEqual(partial_summary["attempts"][0]["status"], "failed")
            self.assertEqual(json.loads((out_partial / "identity.json").read_text())["go"], "go1.26.11")

            # Out-of-range CPU sets, campaign mode, and powermetrics fail before output/launch.
            for extra, pattern in (
                (("--smoke-cell", "stream-gso-on", "--server-cpus", "8-11", "--client-cpus", "12-15"), "available"),
                ((), "smoke, diagnostic or lifecycle-memory"),
                (("--smoke-cell", "stream-gso-on", "--host-sampler", "powermetrics"), "host-sampler"),
            ):
                bad_out = root / f"bad-{abs(hash(extra))}"
                stderr = io.StringIO()
                with self.subTest(extra=extra), contextlib.redirect_stderr(stderr):
                    with self.assertRaises((SystemExit, ValueError)) as raised:
                        invoke(bad_out, *extra)
                    detail = stderr.getvalue() if isinstance(raised.exception, SystemExit) else str(raised.exception)
                    self.assertRegex(detail, pattern)
                self.assertFalse(bad_out.exists(), "refused before creating output or launching roles")

            # linux-amd64 keeps historical fixed CPU placement and refuses linux-arm64-only CPU override flags.
            amd64_out = root / "bad-amd64-cpus"
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                driver.main([
                    "--platform-profile", driver.LINUX, "--candidate", "a" * 40, "--binary", str(binary),
                    "--output", str(amd64_out), "--remaining-instances", "2", "--remaining-host-seconds", "300",
                    "--timeout-seconds", "135", "--smoke-cell", "stream-gso-on", "--server-cpus", "0-3",
                ])
            self.assertIn("linux-arm64", stderr.getvalue())
            self.assertFalse(amd64_out.exists())

    def test_linux_arm64_lifecycle_admission_and_cpu_propagation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            commands = []

            class Process:
                returncode = 0

                def wait(self, timeout=None):
                    return 0

                def kill(self):
                    self.returncode = -9

            def launch(command, env=None, stdout=None, **kwargs):
                commands.append(command)
                spec = json.loads(env["ORDINARY_COST_LIFECYCLE_SPEC"])
                stdout.write("--- PASS: TestOrdinaryCostLifecycleRole (0.01s)\n")
                rec = lifecycle_record(spec["controller"], spec["retired_lifecycle"], platform=driver.LINUX_ARM64)
                Path(spec["output"]).write_text(json.dumps(rec[spec["role"]]))
                return Process()

            placement = driver.validate_linux_placement("0-3", "4-7", None, tuple(range(12)))
            with mock.patch.object(driver.subprocess, "Popen", side_effect=launch):
                driver.run_lifecycle(str(root / "bin"), root / "life-ok", "reno", "closed", 40, {},
                                     platform_profile=driver.LINUX_ARM64, placement=placement)
            self.assertEqual([cmd[:3] for cmd in commands], [["taskset", "-c", "0-3"], ["taskset", "-c", "4-7"]])

    def test_arm64_binding_isolates_gocache_and_strips_gocacheprog(self):
        with mock.patch.dict(os.environ, {"GOCACHEPROG": "/ambient/cacheprog", "GOCACHE": "/ambient/gocache"}):
            isolated = driver._isolated_go_env()
        self.assertNotIn("GOCACHEPROG", isolated)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo = root / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "test"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "test@local"], cwd=repo, check=True)
            (repo / "go.mod").write_text("module github.com/GridCastIO/quicquic-go\n\ngo 1.27\n")
            (repo / "fixture.go").write_text("package quic\n")
            (repo / "fixture_test.go").write_text("package quic\n")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
            head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()

            arm_bin = root / "ordinary.test"
            arm_bin.write_bytes(fake_elf(183))
            build_out = (
                f"{arm_bin}: go1.27.4\n"
                "\tpath\tgithub.com/GridCastIO/quicquic-go.test\n"
                "\tmod\tgithub.com/GridCastIO/quicquic-go\t(devel)\n"
                "\tbuild\t-tags=ordinarycost\n"
                "\tbuild\tCGO_ENABLED=0\n"
                "\tbuild\tGOOS=linux\n"
                "\tbuild\tGOARCH=arm64\n"
            )
            bin_record = {
                "path": str(arm_bin.resolve()),
                "sha256": hashlib.sha256(arm_bin.read_bytes()).hexdigest(),
                "build_info": build_out,
                "elf_machine": 183,
            }
            toolchain = {"go_bin": "/opt/go1.27.4/bin/go", "goversion": "go1.27.4"}
            real_run = subprocess.run
            ambient_gocache = str(root / "ambient-gocache")

            def make_fake_run(recorded_calls, *, rebuild_bytes=None, fail_rebuild=False, rebuild_outputs=None):
                def fake_run(cmd, **kwargs):
                    if cmd[0] == "git":
                        return real_run(cmd, **kwargs)
                    env = kwargs.get("env") or {}
                    gocache = env.get("GOCACHE")
                    recorded_calls.append((tuple(cmd[:3]), gocache, "GOCACHEPROG" in env, bool(gocache and Path(gocache).is_dir())))
                    if cmd[1] == "list" and "-m" in cmd:
                        return mock.Mock(stdout=f"github.com/GridCastIO/quicquic-go\t{repo.resolve()}\n")
                    if cmd[1] == "list" and "-json" in cmd:
                        pkg_obj = {
                            "Dir": str(repo.resolve()),
                            "Module": {"Main": True, "GoMod": str((repo / "go.mod").resolve())},
                            "GoFiles": ["fixture.go"],
                            "TestGoFiles": ["fixture_test.go"],
                        }
                        return mock.Mock(stdout=json.dumps(pkg_obj) + "\n")
                    if cmd[1] == "test":
                        if fail_rebuild:
                            raise subprocess.CalledProcessError(1, cmd, stderr="build failed")
                        out_path = cmd[cmd.index("-o") + 1]
                        if rebuild_outputs is not None:
                            rebuild_outputs.append(out_path)
                        Path(out_path).write_bytes(rebuild_bytes)
                        return mock.Mock(stdout="")
                    raise AssertionError(f"unexpected command {cmd}")
                return fake_run

            ambient = {"GOCACHE": ambient_gocache, "GOCACHEPROG": "/ambient/cacheprog"}
            # Success path: all 3 Go commands share one fresh temp GOCACHE, drop GOCACHEPROG, remove temp GOCACHE,
            # and expose no live launch path in verification-only mode (stage_dir=None).
            success_calls = []
            success_outputs = []
            with mock.patch.dict(os.environ, ambient), \
                    mock.patch.object(driver.subprocess, "run", side_effect=make_fake_run(
                        success_calls, rebuild_bytes=arm_bin.read_bytes(), rebuild_outputs=success_outputs,
                    )):
                bound = driver.bind_linux_arm64_binary(repo, head, bin_record, toolchain)
            self.assertIsInstance(bound, driver.BoundArm64Binary)
            self.assertIsNone(bound.launch_path, "verification-only mode must expose no launch path")
            self.assertEqual(
                set(bound.binding),
                {"method", "package", "form", "toolchain", "go_bin", "settings", "sha256", "rebuild"},
            )
            self.assertEqual(bound.binding["method"], driver.ARM64_BIND_METHOD)
            self.assertEqual(bound.binding["sha256"], bin_record["sha256"])
            self.assertEqual(len(success_outputs), 1)
            self.assertFalse(Path(success_outputs[0]).exists(), "verification-only rebuild output must not remain live")
            self.assertEqual(len(success_calls), 3)
            caches = {cache for _, cache, _, _ in success_calls}
            self.assertEqual(len(caches), 1, "go list -m, selected sources, and rebuild must share one GOCACHE")
            shared_cache = next(iter(caches))
            self.assertIsNotNone(shared_cache)
            self.assertNotEqual(shared_cache, ambient_gocache)
            self.assertTrue(all(not has_prog for _, _, has_prog, _ in success_calls))
            self.assertTrue(all(existed for _, _, _, existed in success_calls))
            self.assertFalse(Path(shared_cache).exists(), "temporary GOCACHE must be cleaned up after binding succeeds")

            # Failure paths (rebuild error and SHA mismatch): temp GOCACHE is still cleaned up.
            for label, kwargs, pattern in (
                ("rebuild-error", {"fail_rebuild": True}, "candidate rebuild .* failed"),
                ("sha-mismatch", {"rebuild_bytes": fake_elf(183) + b"mismatch"}, "does not match a clean candidate rebuild"),
            ):
                fail_calls = []
                with self.subTest(failure=label), mock.patch.dict(os.environ, ambient), \
                        mock.patch.object(driver.subprocess, "run", side_effect=make_fake_run(fail_calls, **kwargs)), \
                        self.assertRaisesRegex(ValueError, pattern):
                    driver.bind_linux_arm64_binary(repo, head, bin_record, toolchain)
                self.assertEqual(len(fail_calls), 3)
                fail_caches = {cache for _, cache, _, _ in fail_calls}
                self.assertEqual(len(fail_caches), 1)
                fail_cache = next(iter(fail_caches))
                self.assertNotEqual(fail_cache, ambient_gocache)
                self.assertFalse(Path(fail_cache).exists(), f"temporary GOCACHE must be cleaned up after {label}")

    def test_cpu_list_and_placement_bound_oversized_ranges_before_expansion(self):
        # Standalone parse_cpu_list rejects huge ranges and IDs promptly with concise diagnostics.
        for bad in ("0-150000", "0-100000000", "150000", "0-\u00b2"):
            with self.subTest(parse_bad=bad):
                started = time.monotonic()
                with self.assertRaises(ValueError) as raised:
                    driver.parse_cpu_list(bad)
                self.assertLess(time.monotonic() - started, 0.5)
                self.assertLess(len(str(raised.exception)), 256)

        # validate_linux_placement rejects out-of-bounds/oversized ranges across roles and counters promptly.
        available = tuple(range(12))
        for server, client, counters, relay in (
            ("0-150000", "4-7", None, None),
            ("0-100000000", "4-7", None, None),
            ("0-3", "0-100000000", None, None),
            ("0-3", "4-7", "0-100000000", None),
            ("0-3", "4-7", None, "0-100000000"),
            ("0-3", "4-7", range(0, 100000000), None),
        ):
            with self.subTest(server=server, client=client, counters=counters, relay=relay):
                started = time.monotonic()
                with self.assertRaisesRegex(ValueError, "available") as raised:
                    driver.validate_linux_placement(server, client, counters, available, relay_cpus=relay)
                self.assertLess(time.monotonic() - started, 0.5)
                self.assertLess(len(str(raised.exception)), 256)

        # Sparse wide-span available set allows valid sparse selections while refusing gap-spanning ranges in O(1).
        sparse_wide = (0, 1000000)
        placement = driver.validate_linux_placement("0", "1000000", None, sparse_wide)
        self.assertEqual(placement["server_cpu_ids"], [0])
        self.assertEqual(placement["client_cpu_ids"], [1000000])
        started = time.monotonic()
        with self.assertRaisesRegex(ValueError, "available") as raised:
            driver.validate_linux_placement("0-1000000", "1000000", None, sparse_wide)
        self.assertLess(time.monotonic() - started, 0.5)
        self.assertLess(len(str(raised.exception)), 256)

        # Sparse available set still rejects an in-bounds range containing a missing CPU.
        sparse = (0, 2, 4, 6, 8)
        valid_sparse = driver.validate_linux_placement("0,2", "4,6", None, sparse)
        self.assertEqual(valid_sparse["counter_cpus"], [0, 2, 4, 6])
        with self.assertRaisesRegex(ValueError, "available"):
            driver.validate_linux_placement("0-2", "4,6", None, sparse)

        # C-005: large sparse available sets (4,096 even CPUs) still emit concise <256-char errors
        # across parse_cpu_list, role validation, counter range, and unavailable singleton checks.
        large_sparse = tuple(range(0, 8192, 2))
        with self.assertRaisesRegex(ValueError, "available") as raised:
            driver.parse_cpu_list("0-150000", available=large_sparse)
        self.assertLess(len(str(raised.exception)), 256)
        self.assertIn("0-150000", str(raised.exception))
        for label, server, client, counters in (
            ("role-range", "0-150000", "4,6", None),
            ("counter-range", "0,2", "4,6", range(0, 150000)),
            ("unavailable-singleton", "0,2", "4,6", "0,2,4,6,1"),
        ):
            with self.subTest(large_sparse_case=label):
                with self.assertRaisesRegex(ValueError, "available") as raised:
                    driver.validate_linux_placement(server, client, counters, large_sparse)
                self.assertLess(len(str(raised.exception)), 256)

    def test_softirqd_ns_tolerates_non_utf8_proc_stat_entries(self):
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            for pid, cpu, utime, stime in ((10, 0, 7, 3), (11, 1, 0, 5), (12, 2, 0, 0), (13, 3, 0, 0)):
                (proc / str(pid)).mkdir()
                fields = ["S"] + ["0"] * 10 + [str(utime), str(stime)]
                (proc / str(pid) / "stat").write_bytes(f"{pid} (ksoftirqd/{cpu}) {' '.join(fields)}\n".encode("ascii"))

            # Unrelated entries containing truncated multi-byte UTF-8, raw 0xff/0xfe with parens,
            # reversed parens, and non-ASCII ksoftirqd suffix must be skipped without error.
            for pid, raw in (
                (200, b"200 (app\xe2\x82) S 0 0 0 0 0 0 0 0 0 0 99 99\n"),
                (201, b"201 (bad (\xff\xfe) name) S 0 0 0 0 0 0 0 0 0 0 99 99\n"),
                (202, b"202 ) ( S 0\n"),
                (203, b"203 (ksoftirqd/0\xff) S 0 0 0 0 0 0 0 0 0 0 99 99\n"),
            ):
                (proc / str(pid)).mkdir()
                (proc / str(pid) / "stat").write_bytes(raw)

            with mock.patch.object(driver, "PROC_ROOT", proc), mock.patch.object(driver.os, "sysconf", return_value=100):
                self.assertAlmostEqual(driver.softirqd_ns([0, 1, 2, 3], require_all=True), 15 * 1e9 / 100)

            # Removing a required ksoftirqd entry still raises ValueError naming missing CPU (never UnicodeDecodeError).
            (proc / "13" / "stat").unlink()
            with mock.patch.object(driver, "PROC_ROOT", proc), mock.patch.object(driver.os, "sysconf", return_value=100):
                with self.assertRaisesRegex(ValueError, r"missing or unreadable.*\[3\]"):
                    driver.softirqd_ns([0, 1, 2, 3], require_all=True)

    def test_linux_source_identity_refuses_dirty_checkouts_without_mutating_git_objects(self):
        def object_files(repo_path):
            raw = subprocess.run(["git", "rev-parse", "--git-path", "objects"], cwd=repo_path, check=True,
                                 capture_output=True, text=True).stdout.strip()
            obj_dir = Path(raw)
            if not obj_dir.is_absolute():
                obj_dir = Path(repo_path) / obj_dir
            obj_dir = obj_dir.resolve()
            return sorted(str(p.relative_to(obj_dir)) for p in obj_dir.rglob("*") if p.is_file())

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo = root / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "test"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "test@local"], cwd=repo, check=True)
            (repo / "fixture.go").write_text("package quic\n")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
            head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()
            baseline = object_files(repo)

            # Modified tracked file, untracked file, and assume-unchanged edit are refused with zero object growth.
            (repo / "fixture.go").write_text("package quic // dirty\n")
            (repo / "untracked.go").write_text("package quic\n")
            with self.assertRaisesRegex(ValueError, "not clean"):
                driver.linux_source_identity(repo, head)
            self.assertEqual(object_files(repo), baseline)
            (repo / "untracked.go").unlink()

            subprocess.run(["git", "update-index", "--assume-unchanged", "fixture.go"], cwd=repo, check=True)
            with self.assertRaisesRegex(ValueError, "not clean"):
                driver.linux_source_identity(repo, head)
            self.assertEqual(object_files(repo), baseline)
            subprocess.run(["git", "update-index", "--no-assume-unchanged", "fixture.go"], cwd=repo, check=True)
            (repo / "fixture.go").write_text("package quic\n")

            # Linked worktree: clean succeeds, dirty refusal leaves shared object store untouched.
            worktree = root / "wt"
            subprocess.run(["git", "worktree", "add", "-q", "--detach", str(worktree), "HEAD"], cwd=repo, check=True)
            wt_baseline = object_files(worktree)
            self.assertTrue(driver.linux_source_identity(worktree, head)["clean"])
            self.assertEqual(object_files(worktree), wt_baseline)
            (worktree / "fixture.go").write_text("package quic // wt dirty\n")
            with self.assertRaisesRegex(ValueError, "not clean"):
                driver.linux_source_identity(worktree, head)
            self.assertEqual(object_files(worktree), wt_baseline)
            self.assertEqual(object_files(repo), wt_baseline)

            # C-001: treeless partial clone refusal must not trigger promisor fetches into real .git/objects.
            bare = root / "upstream.git"
            subprocess.run(["git", "clone", "--bare", "-q", str(repo), str(bare)], check=True)
            subprocess.run(["git", "-C", str(bare), "config", "uploadpack.allowFilter", "true"], check=True)
            treeless = root / "treeless-clone"
            subprocess.run(
                ["git", "clone", "-q", "--filter=tree:0", "--no-checkout", f"file://{bare}", str(treeless)],
                check=True,
            )
            treeless_baseline = object_files(treeless)
            with self.assertRaisesRegex(ValueError, "not clean"):
                driver.linux_source_identity(treeless, head)
            self.assertEqual(object_files(treeless), treeless_baseline)


if __name__ == "__main__":
    unittest.main()
