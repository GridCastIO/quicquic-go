"""Summarize the fixed capture format produced by this audit's run.sh."""

import argparse
from datetime import datetime
import json
from pathlib import Path
import re
from statistics import median


MS = 1_000_000
SECOND = 1_000 * MS
PROPAGATION_MS = 35
QUEUED_DELAY_MS = PROPAGATION_MS + 10
METRICS = "recovery:metrics_updated"
LOSS = "recovery:packet_lost"
STATE = "recovery:congestion_state_updated"
PACKET_RECEIVED = "transport:packet_received"


def records(path, marker):
    prefix = marker + " "
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith(prefix):
            yield tuple(map(int, line[len(prefix):].split()))


def qlog(path):
    with path.open(encoding="utf-8") as stream:
        header = json.loads(next(stream).removeprefix("\x1e"))
        clock = header["trace"]["common_fields"]["reference_time"]["wall_clock_time"]
        # Go emits RFC3339Nano. datetime parses the timezone but truncates
        # fractional seconds at microseconds, so keep the fraction separately.
        fraction = re.search(r"\.(\d{1,9})", clock)
        reference = int(datetime.fromisoformat(clock).replace(microsecond=0).timestamp()) * SECOND
        if fraction:
            reference += int(fraction[1].ljust(9, "0"))
        previous = None
        for line in stream:
            event = json.loads(line.removeprefix("\x1e"))
            when = reference + round(event["time"] * MS)
            if previous is not None and when < previous:
                raise ValueError("decreasing qlog timestamps")
            previous = when
            yield when, event["name"], event["data"]


def probe_delays(probes, start, end, *, received_before=None):
    # A packet can arrive after a phase boundary while still measuring the
    # queue it entered before the boundary.
    return [
        delay / MS for received, delay in probes
        if start <= received - delay < end and (received_before is None or received < received_before)
    ]


def probe_stats(delays):
    return {
        "samples": len(delays),
        "samples_above_45_ms": sum(delay > QUEUED_DELAY_MS for delay in delays),
        "median_delay_ms": round(median(delays), 3) if delays else None,
        "min_delay_ms": round(min(delays), 3) if delays else None,
        "max_delay_ms": round(max(delays), 3) if delays else None,
    }


def find_exit(events, bulk, finish):
    metrics = {}
    prior_losses = 0
    for index, (when, name, data) in enumerate(events):
        if when >= finish:
            break
        if name == METRICS:
            metrics.update(data)
        if name == LOSS:
            prior_losses += 1
        if name != STATE or data["new"] not in {"congestion_avoidance", "recovery"}:
            continue

        state = data["new"]
        rtt = metrics.copy()
        losses = prior_losses
        ack = False
        # In this stock Reno capture, the congestion-avoidance transition
        # comes from ACK processing. Recovery can also start on a timer,
        # so the next packet is insufficient to attribute a recovery event.
        if state == "congestion_avoidance":
            for _, following_name, fields in events[index + 1:]:
                if following_name == PACKET_RECEIVED:
                    ack = any(frame["frame_type"] == "ack" for frame in fields.get("frames", []))
                    break
                if following_name == METRICS:
                    rtt.update(fields)
                if following_name == LOSS:
                    losses += 1
        return when, {
            "phase": "pre_bulk" if when < bulk else "bulk",
            "state": state,
            "offset_ms": round((when - bulk) / MS, 3),
            "cwnd_bytes": metrics.get("congestion_window"),
            "min_rtt_before_event_ms": metrics.get("min_rtt"),
            "latest_rtt_before_event_ms": metrics.get("latest_rtt"),
            "min_rtt_ms": rtt.get("min_rtt") if ack else None,
            "latest_rtt_ms": rtt.get("latest_rtt") if ack else None,
            "prior_loss_declarations": prior_losses,
            "through_received_packet_loss_declarations": losses if ack else None,
            "exit_ack_identified": ack,
        }
    return None, None


def queue_rate(first, last, bulk):
    elapsed = last["started"] - first["started"]
    transferred = last["queue"]["bytes"] - first["queue"]["bytes"]
    if elapsed <= 0 or transferred < 0:
        return None
    return {
        "mbps": round(transferred * 8000 / elapsed, 3),
        "start_ms_from_bulk": round((first["started"] - bulk) / MS, 3),
        "end_ms_from_bulk": round((last["started"] - bulk) / MS, 3),
    }


def queue_evidence(path, probes_by_direction, bulk, finish, exit_time):
    queues = {"forward": [], "reverse": []}
    for line in (path / "queues.jsonl").read_text(encoding="utf-8").splitlines():
        sample = json.loads(line)
        queues[sample["direction"]].append(sample)

    forward = queues["forward"]
    rate_window = 100 * MS
    first = next((sample for sample in forward if bulk <= sample["started"] < bulk + rate_window), None)
    second = bulk + SECOND
    near_second = next((sample for sample in forward if second <= sample["started"] < second + rate_window), None)
    first_second_rate = queue_rate(first, near_second, bulk) if first and near_second else None
    if first_second_rate is None:
        raise ValueError("missing first-second forward rate")

    startup_end = min(finish, max(bulk, exit_time or bulk) + 100 * MS)
    evidence = {}
    for direction, samples in queues.items():
        probes = probes_by_direction[direction]
        startup = next((sample for sample in samples if sample["started"] >= startup_end), None)
        if startup is None:
            raise ValueError(f"missing {direction} queue sample after the startup window")
        if samples[-1]["started"] < finish:
            raise ValueError(f"missing {direction} queue sample at or after deadline")
        startup_delays = probe_delays(probes, bulk, startup_end)
        through_exit = after_exit = None
        if exit_time is not None and bulk < exit_time:
            through_exit_delays = probe_delays(probes, bulk, exit_time)
            if direction == "forward" and not through_exit_delays:
                raise ValueError("missing forward probes through exit")
            through_exit = probe_stats(through_exit_delays)
        elif direction == "forward" and not startup_delays:
            raise ValueError("missing forward startup probes")
        if exit_time is not None:
            after_exit = probe_stats(probe_delays(probes, max(bulk, exit_time), finish))
        evidence[direction] = {
            "startup_probes": probe_stats(startup_delays),
            "through_exit_probes": through_exit,
            "after_exit_probes": after_exit,
            "transfer_probes": probe_stats(probe_delays(probes, bulk, finish)),
            "late_probes": probe_stats(probe_delays(probes, finish - SECOND, finish)),
            "startup_drops": startup["queue"]["drops"],
            "startup_sample_ms": round((startup["finished"] - bulk) / MS, 3),
            "last_sample_drops": samples[-1]["queue"]["drops"],
            "last_sample_ms": round((samples[-1]["finished"] - bulk) / MS, 3),
        }

    exit_sample = next(
        (sample for sample in reversed(forward) if exit_time is not None and sample["finished"] <= exit_time),
        None,
    )
    evidence["forward"]["rate_near_first_second"] = first_second_rate
    evidence["forward"]["rate_before_exit"] = queue_rate(first, exit_sample, bulk) if exit_sample else None
    return evidence


def validate_exposure(mode, load_starts, dial, handshake_end, bulk, exposure):
    if mode == "quiet":
        valid_onset = not load_starts
    elif mode == "before":
        valid_onset = len(load_starts) == 1 and load_starts[0] < dial
    elif mode == "after":
        valid_onset = len(load_starts) == 1 and handshake_end < load_starts[0] < bulk
    else:
        raise ValueError(f"unrecognized arm: {mode}")
    if not valid_onset:
        raise ValueError(f"load onset contradicts {mode} arm")

    for phase, delays in exposure.items():
        if len(delays) < 2:
            raise ValueError(f"{phase} has fewer than two probes")
        should_queue = mode == "before" or (mode == "after" and phase in {"before_bulk", "bulk_start"})
        delay = median(delays)
        if should_queue != (delay > QUEUED_DELAY_MS):
            raise ValueError(f"{phase} median delay contradicts {mode} arm: {delay} ms")


def summarize(path):
    server = path / "server.log"
    client = path / "client.log"
    mode = (path / "mode.txt").read_text(encoding="utf-8").strip()
    (bulk, duration, first_five, total), = records(client, "delivered")
    (server_bulk,), = records(server, "bulk_start")
    (dial,), = records(client, "dial_start")
    (client_done,), = records(client, "handshake")
    (server_done,), = records(server, "accepted")
    handshake_end = max(client_done, server_done)
    if server_bulk != bulk or not (dial < min(client_done, server_done) <= handshake_end < bulk):
        raise ValueError("inconsistent handshake or bulk markers")
    load_starts = [when for when, in records(client, "load_start")]

    finish = bulk + duration
    events = list(qlog(path / "server.sqlog"))
    # The receiver ends a completed run with a normal application close.
    # A qlog ending at a valid record boundary can still be incomplete.
    completed = any(
        frame["frame_type"] == "connection_close"
        and frame.get("error_space") == "application"
        and frame.get("raw_error_code") == 0
        for when, name, packet in events
        if when >= finish and name == PACKET_RECEIVED
        for frame in packet.get("frames", [])
    )
    if not completed:
        raise ValueError("missing application close at or after deadline")
    server_alpn, = (when for when, name, _ in events if name == "transport:alpn_information")
    measured_rtts = [(when, data["min_rtt"]) for when, name, data in events if name == METRICS and "min_rtt" in data]
    pre_bulk_rtts = [(when, value) for when, value in measured_rtts if when < bulk]
    if not dial <= server_alpn <= server_done or not pre_bulk_rtts:
        raise ValueError("missing pre-bulk RTT sample or inconsistent server handshake evidence")
    first_measurement_time, first_min = pre_bulk_rtts[0]
    _, pre_bulk_min = pre_bulk_rtts[-1]
    reverse_probes = list(records(server, "probe"))
    exposure = {
        "before_dial": probe_delays(reverse_probes, dial - 200 * MS, dial, received_before=dial),
        "handshake": probe_delays(reverse_probes, dial, handshake_end),
        "before_bulk": probe_delays(reverse_probes, bulk - 100 * MS, bulk),
        "bulk_start": probe_delays(reverse_probes, bulk, bulk + 100 * MS),
    }
    validate_exposure(mode, load_starts, dial, handshake_end, bulk, exposure)
    exit_time, exit_metrics = find_exit(events, bulk, finish)
    if exit_metrics:
        delivered = [count for when, count in records(client, "progress") if when <= exit_time]
        exit_metrics["last_sample_delivered_bytes"] = delivered[-1] if delivered else 0

    probes = {"forward": list(records(client, "probe")), "reverse": reverse_probes}
    return {
        "run": path.name,
        "arm": mode,
        "duration_ns": duration,
        "first_five_seconds_bytes": first_five,
        "total_bytes": total,
        "first_five_seconds_mbps": round(first_five * 8000 / min(duration, 5 * SECOND), 3),
        "whole_transfer_mbps": round(total * 8000 / duration, 3),
        "timeline_ms_from_bulk": {
            "dial_start": round((dial - bulk) / MS, 3),
            "client_handshake": round((client_done - bulk) / MS, 3),
            "server_alpn": round((server_alpn - bulk) / MS, 3),
            "server_accept": round((server_done - bulk) / MS, 3),
            "load_start": round((load_starts[0] - bulk) / MS, 3) if load_starts else None,
            "first_min_rtt": round((first_measurement_time - bulk) / MS, 3),
        },
        "first_min_rtt_ms": first_min,
        "pre_bulk_min_rtt_ms": pre_bulk_min,
        "reverse_exposure": {phase: probe_stats(delays) for phase, delays in exposure.items()},
        "exit": exit_metrics,
        "sender_loss_declarations_during_transfer": sum(
            name == LOSS and bulk <= when < finish for when, name, _ in events
        ),
        **queue_evidence(path, probes, bulk, finish, exit_time),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", nargs="+", type=Path)
    args = parser.parse_args()
    results = []
    for run in args.runs:
        try:
            results.append(summarize(run))
        except (OSError, ValueError) as error:
            parser.exit(1, f"{run}: {error}\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
