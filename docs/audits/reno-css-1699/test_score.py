import unittest

from score import MS, SECOND, insert_range, score_drop_ranges, validate_startup_probes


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


if __name__ == "__main__":
    unittest.main()
