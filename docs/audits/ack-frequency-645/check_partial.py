"""Offline verification of partial analysis and pre-dispatch metadata for issue #645."""
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(SOURCE))
sys.dont_write_bytecode = True
import analyze

COMMIT = "a" * 40
PAYLOAD = "b" * 64
DIRECTIONS = ("forward_service", "reverse_service", "forward_delay", "reverse_delay")
SCHEDULE = [
    ("ordinary", "local16", "negotiated"), ("local16", "negotiated", "ordinary"),
    ("negotiated", "ordinary", "local16"), ("negotiated", "local16", "ordinary"),
    ("ordinary", "negotiated", "local16"),
]


def write_json(path, data):
    path.write_text(json.dumps(data))


def endpoint(role, arm):
    sending = role == "sender"
    active = arm == "negotiated"
    return {
        "Role": role, "Arm": arm, "Controller": "bbrv3",
        "Bytes": 0 if sending else 2**30, "ElapsedNS": 0 if sending else 120_000_000_000,
        "SHA256": "" if sending else PAYLOAD,
        "ProbeNS": None if sending else list(range(600_000_000, 600_000_064)),
        "Trace": {
            "LocalParams": 1, "RemoteParams": 1, "LocalMinDelay": 1_000_000 if active else None,
            "PeerMinDelay": 1_000_000 if active else None,
            "Requests": [{"Sent": sending, "PacketType": "1RTT", "Sequence": 0,
                          "WireThreshold": 15, "DelayNS": 25_000_000, "Reordering": 1}] if active else None,
            "ImmediateSent": 0, "ImmediateReceived": 0,
            "ACKOnlyPackets": 1500 if active else 3000, "ACKOnlyBytes": 45000,
            "PiggybackACKPackets": 20, "Losses": 2, "SpuriousLosses": 0, "PTOExpirations": 0,
            "RTTSamples": 4000, "MaxLatestRTTNS": 601_000_000,
        },
    }


def fixture(root, count=1):
    rows = []
    for b, arms in enumerate(SCHEDULE, 1):
        for arm in arms:
            if len(rows) == count:
                break
            i = len(rows) + 1
            slot = root / f"slot-{i:02d}"
            slot.mkdir()
            for role in ("receiver", "sender"):
                write_json(slot / f"{role}.json", endpoint(role, arm))
            rows.append({"index": i, "block": b, "arm": arm, "sender_exit": 0, "receiver_exit": 0,
                         "start_epoch": i, "end_epoch": i + 1,
                         "initial_queues": {k: {"drops": 12 if "service" in k else 0} for k in DIRECTIONS},
                         "final_queues": {k: {"drops": 18 if "service" in k else 0} for k in DIRECTIONS}})
    ledger = {
        "candidate": COMMIT, "binary": "c" * 64, "driver": "d" * 64, "analyzer": "f" * 64,
        "payload": PAYLOAD, "kernel": "mocked Linux", "tc": "mocked tc",
        "start_epoch": 1, "end_epoch": 201, "elapsed_seconds": 200, "ceiling_seconds": 21600,
        "calibration": {
            "mean_rtt_ms": 600.3,
            "udp": [{"direction": d, "size": size, "nominal_mbit": rate,
                     "payload_mbit": rate * size / (size + 42)}
                    for d, size, rate in (("forward", 1400, 100), ("reverse", 1400, 2), ("reverse", 64, 2))],
            "queues": {k: {"drops": 0} for k in DIRECTIONS},
        },
        "attempts": rows,
    }
    write_json(root / "campaign.json", ledger)
    return ledger


def load_stage(name, root):
    spec = importlib.util.spec_from_file_location(name, root / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PartialTest(unittest.TestCase):
    def assert_partial(self, result, have):
        self.assertEqual(result["decision"], "incomplete")
        self.assertFalse(result["contrasts"])
        row, = result["runs"]
        self.assertEqual(row["status"], "incomplete")
        self.assertEqual(row["sender"], endpoint("sender", "ordinary"))
        self.assertEqual(row["receiver"], endpoint("receiver", "ordinary"))
        for key in have:
            self.assertEqual(row["queue_drops"][key], 6 if "service" in key else 0)
        for key in set(DIRECTIONS) - set(have):
            self.assertIsNone(row.get("queue_drops", {}).get(key))

    def test_missing_or_partial_final_queue_snapshot(self):
        for keep in ((), ("forward_service", "reverse_delay"), ("reverse_service", "forward_delay"),
                     ("forward_delay", "reverse_delay")):
            with self.subTest(keep=keep), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                ledger = fixture(root)
                row = ledger["attempts"][0]
                final = row.pop("final_queues")
                if keep:
                    row["final_queues"] = {key: final[key] for key in keep}
                write_json(root / "campaign.json", ledger)
                self.assert_partial(analyze.summarize(root), keep)

    def test_durable_partial_receipts_on_recorded_queue_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger = fixture(root)
            row = ledger["attempts"][0]
            row["error"] = "final queue snapshot incomplete"
            row["final_queues"] = {"forward_service": row["final_queues"]["forward_service"]}
            write_json(root / "campaign.json", ledger)
            self.assert_partial(analyze.summarize(root), ("forward_service",))

    def test_elapsed_time_needed_on_otherwise_complete_campaign(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger = fixture(root, 15)
            complete = analyze.summarize(root)
            self.assertEqual(complete["decision"], "observed pass", complete["runs"][0])
            del ledger["elapsed_seconds"]
            write_json(root / "campaign.json", ledger)
            partial = analyze.summarize(root)
            self.assertEqual(partial["decision"], "incomplete")
            self.assertFalse(partial["contrasts"])
            self.assertEqual(sum(row["status"] == "eligible" for row in partial["runs"]), 15)


class MetadataTest(unittest.TestCase):
    def test_failure_leaves_no_ledger_and_repaired_host_reaches_setup(self):
        class StopBeforeTopology(Exception):
            pass

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for name in ("analyze.py", "campaign.py"):
                shutil.copy2(SOURCE / name, root / name)
            for name in ("key.pem", "cert.pem", "payload.bin", "transfer"):
                (root / name).write_bytes(b"offline fixture")
            (root / "transfer").chmod(0o700)
            def digest(name):
                return hashlib.sha256((root / name).read_bytes()).hexdigest()
            args = (root, COMMIT, digest("transfer"), digest("campaign.py"), digest("analyze.py"), digest("payload.bin"))
            campaign = load_stage("campaign", root)
            self.assertEqual(Path(campaign.__file__).resolve(), root / "campaign.py")
            for fail in (True, False):
                calls = []
                def output(*argv, **kwargs):
                    calls.append(argv)
                    if Path(str(argv[0])).name == "uname":
                        return "synthetic Linux\n"
                    self.assertEqual(argv, ("/usr/sbin/tc", "-V"))
                    if fail:
                        raise subprocess.CalledProcessError(1, argv)
                    return "synthetic tc\n"
                with contextlib.ExitStack() as guards:
                    guards.enter_context(patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}))
                    guards.enter_context(patch.object(subprocess, "Popen", side_effect=AssertionError("external commands disabled")))
                    guards.enter_context(patch.object(campaign, "output", side_effect=output))
                    guards.enter_context(patch.object(campaign, "topology", side_effect=StopBeforeTopology))
                    with self.assertRaises(subprocess.CalledProcessError if fail else StopBeforeTopology):
                        campaign.dispatch(*args)
                self.assertIn(("/usr/sbin/tc", "-V"), calls)
                path = root / "campaign.json"
                if fail:
                    self.assertFalse(path.exists(), "recoverable metadata read charged the campaign")
                else:
                    self.assertEqual(json.loads(path.read_text())["attempts"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
