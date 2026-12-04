import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from score import MS, SECOND, compare, insert_range, records, score_drop_ranges, validate_startup_probes


def probes_with_gaps():
    base = 11 * SECOND
    delay = 42 * MS
    return base, [
        (sent + delay, delay)
        for sent in range(base + 10 * MS, base + 5 * SECOND, 20 * MS)
        if not base + 510 * MS <= sent < base + 650 * MS
    ]


class StartupEvidenceTest(unittest.TestCase):
    def test_accepts_ordinary_gaps_and_uses_send_time(self):
        bulk, intact = probes_with_gaps()
        coverage = validate_startup_probes(intact, bulk)
        self.assertEqual(coverage["samples_per_second"], [43, 50, 50, 50, 50])
        self.assertEqual(coverage["max_gap_ms"], 160)

    def test_rejects_reverse_log_that_stops_after_one_second(self):
        bulk, intact = probes_with_gaps()
        truncated = [row for row in intact if row[0] < bulk + SECOND]
        with self.assertRaisesRegex(ValueError, "both five-second boundaries"):
            validate_startup_probes(truncated, bulk)

    def test_rejects_an_empty_interior_second(self):
        bulk, intact = probes_with_gaps()
        gap = [(received, delay) for received, delay in intact if not bulk + 2 * SECOND <= received - delay < bulk + 3 * SECOND]
        with self.assertRaisesRegex(ValueError, "a startup second"):
            validate_startup_probes(gap, bulk)

    def test_bracket_ambiguity_is_inconclusive(self):
        self.assertEqual(score_drop_ranges([0, 1], [0, 2]), "inconclusive")
        self.assertEqual(score_drop_ranges([2, 3], [0, 2]), "pass")
        self.assertEqual(score_drop_ranges([0, 1], [2, 3]), "fail")

    def test_repacketized_retransmissions_count_only_overlap(self):
        ranges = []
        self.assertEqual(insert_range(ranges, 0, 100), 0)
        self.assertEqual(insert_range(ranges, 120, 170), 0)
        self.assertEqual(insert_range(ranges, 90, 150), 40)
        self.assertEqual(insert_range(ranges, 90, 150), 60)
        self.assertEqual(ranges, [(0, 170)])


    def test_independent_pairs_are_reported_when_evidence_is_missing(self):
        path = Path(__file__).with_name("results.json")
        runs = json.loads(path.read_text())["runs"]
        missing = "block-2-before-candidate"
        del runs[missing]
        scored = compare(runs, {missing: "no reverse probes at bulk start"})
        self.assertEqual(scored["before"]["verdict"], "fail")
        self.assertIsNone(scored["before"]["median_5s_ratio"])
        self.assertEqual(scored["before"]["pairs"][1]["captures"], {missing: "no reverse probes at bulk start"})
        self.assertEqual(len(scored["before"]["pairs"]), 3)
        self.assertEqual(scored["after"]["verdict"], "pass")

    def test_missing_capture_is_inconclusive_without_a_known_failure(self):
        path = Path(__file__).with_name("results.json")
        runs = json.loads(path.read_text())["runs"]
        missing = "block-2-after-candidate"
        del runs[missing]
        scored = compare(runs, {missing: "no reverse probes at bulk start"})
        self.assertEqual(scored["after"]["verdict"], "inconclusive")
        self.assertIsNone(scored["after"]["median_60s_ratio"])

    @unittest.skipUnless(os.environ.get("RENO_CSS_SMOKE_DIR"), "set RENO_CSS_SMOKE_DIR to replay archived smokes")
    def test_capture_cli_reports_truncation_and_preserves_other_runs(self):
        archived = Path(os.environ["RENO_CSS_SMOKE_DIR"]).resolve()
        script = Path(__file__).with_name("score.py")
        target = "block-0-before-candidate"
        with tempfile.TemporaryDirectory() as scratch:
            local = Path(scratch)
            for folder in sorted(archived.glob("block-*")):
                if folder.name == target:
                    shutil.copytree(folder, local / target)
                else:
                    (local / folder.name).symlink_to(folder)
            args = [sys.executable, str(script), "--smoke", str(local)]
            intact = subprocess.run(args, capture_output=True, text=True, check=True)
            self.assertEqual(len(json.loads(intact.stdout)["runs"]), 8)
            log = local / target / "server.log"
            (bulk,), = records(log, "bulk_start")
            lines = log.read_text().splitlines(keepends=True)
            log.write_text("".join(
                line for line in lines
                if not (line.startswith("probe ") and int(line.split()[1]) >= bulk + SECOND)
            ))
            truncated = subprocess.run(args, capture_output=True, text=True)
            self.assertEqual(truncated.returncode, 1)
            result = json.loads(truncated.stdout)
            self.assertEqual(len(result["runs"]), 7)
            self.assertIn("five-second boundaries", result["inconclusive_runs"][target])


if __name__ == "__main__":
    unittest.main()
