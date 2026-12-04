"""Exercise the audit ledger through the command-line capture boundary."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


SUMMARY = Path(__file__).with_name("summarize.py")
EPOCH = 1704067200000000123


def ms(value):
    return EPOCH + value * 1_000_000


class SummarizeTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.run_dir = Path(scratch.name)
        self.write("mode.txt", "before")
        self.write(
            "client.log",
            f"load_start {ms(0)}\ndial_start {ms(200)}\nhandshake {ms(300)}\n"
            f"probe {ms(645)} 35000000\n"
            f"delivered {ms(600)} 5000000000 1000000 1000000",
        )
        reverse_probes = [
            (85, 62), (105, 61), (125, 60), (220, 59), (240, 57),
            (510, 52), (530, 50), (610, 51), (630, 49), (740, 45), (790, 39),
        ]
        self.write(
            "server.log",
            f"accepted {ms(330)}\nbulk_start {ms(600)}\n"
            + "\n".join(f"probe {ms(send + delay)} {delay * 1_000_000}" for send, delay in reverse_probes),
        )
        self.qlog_events = [
            (205, "recovery:congestion_state_updated", {"new": "slow_start"}),
            (285, "recovery:metrics_updated", {"min_rtt": 132, "latest_rtt": 132, "congestion_window": 40_960}),
            (330, "transport:alpn_information", {"chosen_alpn": "reno-queue-experiment"}),
            (420, "recovery:metrics_updated", {"min_rtt": 128}),
            (710, "recovery:metrics_updated", {"min_rtt": 98, "congestion_window": 61_440}),
        ]
        samples = [
            json.dumps({
                "direction": direction,
                "started": ms(sample),
                "finished": ms(sample + 1),
                "queue": {"drops": 0, "bytes": sample * 1000, "qlen": 0, "backlog": 0},
            })
            for direction in ("forward", "reverse")
            for sample in (0, 603, 655, 716, 762, 830, 1603, 5601)
        ]
        self.write("queues.jsonl", "\n".join(samples))

    def write(self, name, value):
        (self.run_dir / name).write_text(value + "\n", encoding="utf-8")

    def summarize(self, *, complete=True):
        events = self.qlog_events.copy()
        if complete:
            events.append((5600, "transport:packet_received", {"frames": [{
                "frame_type": "connection_close", "error_space": "application", "raw_error_code": 0,
            }]}))
        header = {"trace": {"common_fields": {"reference_time": {
            "wall_clock_time": "2024-01-01T00:00:00.000000123Z",
        }}}}
        self.write("server.sqlog", "\n".join(
            "\x1e" + json.dumps(item)
            for item in [header, *(
                {"time": when, "name": name, "data": data}
                for when, name, data in events
            )]
        ))
        return subprocess.run(
            [sys.executable, str(SUMMARY), str(self.run_dir)], capture_output=True, text=True, check=False,
        )

    def test_queued_handshake_and_initial_rtt_are_measured_in_their_own_phases(self):
        result = self.summarize()
        self.assertEqual(result.returncode, 0, result.stderr)
        run, = json.loads(result.stdout)
        self.assertEqual(run["first_min_rtt_ms"], 132)
        self.assertEqual(run["pre_bulk_min_rtt_ms"], 128)
        self.assertEqual(run["reverse_exposure"]["before_dial"]["samples"], 3)
        self.assertEqual(run["reverse_exposure"]["handshake"]["median_delay_ms"], 58)
        self.assertEqual(run["reverse_exposure"]["before_bulk"]["median_delay_ms"], 51)
        self.assertEqual(run["reverse_exposure"]["bulk_start"]["median_delay_ms"], 50)

    def test_load_onset_during_the_handshake_invalidates_a_before_handshake_run(self):
        path = self.run_dir / "client.log"
        path.write_text(path.read_text().replace(f"load_start {ms(0)}", f"load_start {ms(250)}"))
        result = self.summarize()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("load onset contradicts before arm", result.stderr)

    def test_missing_pre_dial_probes_invalidates_a_before_handshake_run(self):
        path = self.run_dir / "server.log"
        lines = path.read_text().splitlines()
        self.write("server.log", "\n".join(
            line for line in lines if not line.startswith("probe ") or int(line.split()[1]) >= ms(200)
        ))
        result = self.summarize()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("before_dial has fewer than two probes", result.stderr)

    def test_pre_bulk_exit_keeps_the_window_before_the_ack_and_counts_its_losses(self):
        self.qlog_events[4:4] = [
            (580, "recovery:congestion_state_updated", {"new": "congestion_avoidance"}),
            (580, "recovery:packet_lost", {}),
            (580, "recovery:metrics_updated", {"latest_rtt": 146, "congestion_window": 65_536}),
            (580, "transport:packet_received", {"frames": [{"frame_type": "ack"}]}),
        ]
        result = self.summarize()
        self.assertEqual(result.returncode, 0, result.stderr)
        run, = json.loads(result.stdout)
        self.assertEqual(run["exit"]["phase"], "pre_bulk")
        self.assertEqual(run["exit"]["offset_ms"], -20)
        self.assertEqual(run["exit"]["cwnd_bytes"], 40_960)
        self.assertEqual(run["exit"]["latest_rtt_ms"], 146)
        self.assertEqual(run["exit"]["through_received_packet_loss_declarations"], 1)

    def test_absent_exit_leaves_the_exit_metrics_empty(self):
        result = self.summarize()
        self.assertEqual(result.returncode, 0, result.stderr)
        run, = json.loads(result.stdout)
        self.assertIsNone(run["exit"])

    def test_whole_transfer_stats_show_how_often_the_reverse_queue_remained(self):
        result = self.summarize()
        self.assertEqual(result.returncode, 0, result.stderr)
        run, = json.loads(result.stdout)
        self.assertEqual(run["reverse"]["transfer_probes"]["samples"], 4)
        self.assertEqual(run["reverse"]["transfer_probes"]["samples_above_45_ms"], 2)

    def test_exposure_uses_the_unrounded_median_at_the_queueing_threshold(self):
        path = self.run_dir / "server.log"
        logs = path.read_text()
        delay = 45_000_400
        for sent, previous_delay in [(220, 59), (240, 57)]:
            logs = logs.replace(
                f"probe {ms(sent + previous_delay)} {previous_delay * 1_000_000}",
                f"probe {ms(sent) + delay} {delay}",
            )
        path.write_text(logs)
        result = self.summarize()
        self.assertEqual(result.returncode, 0, result.stderr)
        run, = json.loads(result.stdout)
        self.assertEqual(run["reverse_exposure"]["handshake"]["median_delay_ms"], 45)

    def test_bulk_exit_divides_the_reverse_probes_at_their_send_time(self):
        self.qlog_events.append((740, "recovery:congestion_state_updated", {"new": "congestion_avoidance"}))
        result = self.summarize()
        self.assertEqual(result.returncode, 0, result.stderr)
        run, = json.loads(result.stdout)
        self.assertEqual(run["reverse"]["through_exit_probes"]["median_delay_ms"], 50)
        self.assertEqual(run["reverse"]["after_exit_probes"]["median_delay_ms"], 42)

    def test_recovery_leaves_a_later_ack_unassigned_and_preserves_the_prior_rtt(self):
        self.qlog_events.extend([
            (730, "recovery:congestion_state_updated", {"new": "recovery"}),
            (750, "recovery:metrics_updated", {"latest_rtt": 140}),
            (750, "transport:packet_received", {"frames": [{"frame_type": "ack"}]}),
        ])
        result = self.summarize()
        self.assertEqual(result.returncode, 0, result.stderr)
        run, = json.loads(result.stdout)
        self.assertEqual(run["exit"]["latest_rtt_before_event_ms"], 132)
        self.assertIsNone(run["exit"]["latest_rtt_ms"])
        self.assertIsNone(run["exit"]["through_received_packet_loss_declarations"])

    def test_decreasing_qlog_times_invalidate_the_capture(self):
        self.qlog_events[1], self.qlog_events[2] = self.qlog_events[2], self.qlog_events[1]
        result = self.summarize()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("decreasing qlog timestamps", result.stderr)

    def test_missing_application_close_invalidates_an_apparently_complete_qlog(self):
        result = self.summarize(complete=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing application close at or after deadline", result.stderr)

    def test_missing_forward_startup_probes_invalidate_the_capture(self):
        path = self.run_dir / "client.log"
        self.write("client.log", "\n".join(
            line for line in path.read_text().splitlines() if not line.startswith("probe ")
        ))
        result = self.summarize()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing forward startup probes", result.stderr)

    def test_probes_sent_after_bulk_exit_cannot_qualify_the_through_exit_window(self):
        client = self.run_dir / "client.log"
        client.write_text(client.read_text().replace(f"probe {ms(645)}", f"probe {ms(795)}"))
        self.qlog_events.append((740, "recovery:congestion_state_updated", {"new": "congestion_avoidance"}))

        result = self.summarize()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing forward probes through exit", result.stderr)

    def test_forward_counts_need_a_first_second_pair_and_final_coverage(self):
        path = self.run_dir / "queues.jsonl"
        samples = [json.loads(line) for line in path.read_text().splitlines()]
        cases = [
            ("missing first-second forward rate", lambda t: t < ms(1600)),
            ("missing first-second forward rate", lambda t: t < ms(1600) or t >= ms(5600)),
            ("missing forward queue sample at or after deadline", lambda t: t < ms(5600)),
        ]
        for error, keep in cases:
            with self.subTest(error=error):
                self.write("queues.jsonl", "\n".join(
                    json.dumps(row) for row in samples if row["direction"] != "forward" or keep(row["started"])
                ))
                result = self.summarize()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)

    def test_after_load_starts_after_the_later_handshake_marker(self):
        self.write("mode.txt", "after")
        server = self.run_dir / "server.log"
        logs = server.read_text()
        for sent, prior in [(85, 62), (105, 61), (125, 60), (220, 59), (240, 57)]:
            logs = logs.replace(f"probe {ms(sent + prior)} {prior * 1_000_000}", f"probe {ms(sent + 35)} 35000000")
        server.write_text(logs)
        client = self.run_dir / "client.log"
        original = client.read_text()

        client.write_text(original.replace(f"load_start {ms(0)}", f"load_start {ms(310)}"))
        result = self.summarize()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("load onset contradicts after arm", result.stderr)

        client.write_text(original.replace(f"load_start {ms(0)}", f"load_start {ms(400)}"))
        result = self.summarize()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_quiet_arm_rejects_a_load_marker(self):
        self.write("mode.txt", "quiet")
        result = self.summarize()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("load onset contradicts quiet arm", result.stderr)

    def test_handshake_cannot_complete_before_dial(self):
        client = self.run_dir / "client.log"
        client.write_text(client.read_text().replace(f"handshake {ms(300)}", f"handshake {ms(150)}"))
        result = self.summarize()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("inconsistent handshake or bulk markers", result.stderr)


if __name__ == "__main__":
    unittest.main()
