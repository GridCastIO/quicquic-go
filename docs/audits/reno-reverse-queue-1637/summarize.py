"""Summarize the fixed run.sh capture format for this experiment."""
import argparse
from datetime import datetime
import json
from pathlib import Path
from statistics import median


def records(path, marker):
    prefix = marker + " "
    for line in path.read_text().splitlines():
        if line.startswith(prefix):
            yield tuple(map(int, line[len(prefix):].split()))


def qlog(path):
    with path.open(encoding="utf-8") as stream:
        header = json.loads(next(stream).removeprefix("\x1e"))
        clock = header["trace"]["common_fields"]["reference_time"]["wall_clock_time"]
        reference = round(datetime.fromisoformat(clock).timestamp() * 1e9)
        for line in stream:
            event = json.loads(line.removeprefix("\x1e"))
            yield reference + round(event["time"] * 1e6), event["name"], event["data"]


def find_exit(events, start, finish):
    state_event = "recovery:congestion_state_updated"
    metrics_event = "recovery:metrics_updated"
    loss_event = "recovery:packet_lost"
    metrics = {}
    first_exit = None
    for index, (when, name, data) in enumerate(events):
        if name == metrics_event:
            metrics.update(data)
        if name != state_event or data["new"] not in {"congestion_avoidance", "recovery"}:
            continue
        if when > finish:
            break

        # The triggering ACK records RTT changes and any newly declared loss
        # after the state transition, then logs the received packet.
        following = []
        for event in events[index + 1:]:
            if event[1] == "transport:packet_received":
                break
            following.append(event)
        rtt = metrics.copy()
        for _, following_name, fields in following:
            if following_name == metrics_event:
                rtt.update(fields)
        loss_count = sum(name == loss_event for _, name, _ in events[:index])
        same_packet_losses = sum(name == loss_event for _, name, _ in following)
        first_exit = {
            "state": data["new"],
            "offset_ms": round((when - start) / 1e6, 3),
            "cwnd_bytes": metrics.get("congestion_window"),
            "min_rtt_ms": rtt.get("min_rtt"),
            "latest_rtt_ms": rtt.get("latest_rtt"),
            "prior_loss_declarations": loss_count,
            "through_received_packet_loss_declarations": same_packet_losses,
        }
        return when, first_exit
    return None, first_exit


def probe_median(probes, start, finish):
    samples = [delay for when, delay in probes if start <= when < finish]
    return round(median(samples) / 1e6, 3) if samples else None


def summarize(path):
    server_log = path / "server.log"
    client_log = path / "client.log"
    (start, duration, early, total), = records(client_log, "delivered")
    (server_start,), = records(server_log, "bulk_start")
    if server_start != start:
        raise ValueError(f"sender and receiver bulk markers disagree in {path}")
    events = list(qlog(path / "server.sqlog"))
    finish = start + duration
    exit_time, slow_start_exit = find_exit(events, start, finish)

    if slow_start_exit:
        progress = [n for when, n in records(client_log, "progress") if when <= exit_time]
        slow_start_exit["last_sample_delivered_bytes"] = progress[-1] if progress else 0

    direction_stats = {}
    all_queues = [json.loads(line) for line in (path / "queues.jsonl").read_text().splitlines()]
    window_end = min(finish, max(start, exit_time or start) + 100_000_000)
    for direction, log in [("forward", client_log), ("reverse", server_log)]:
        queues = [sample for sample in all_queues if sample["direction"] == direction]
        startup = next((sample for sample in queues if sample["started"] >= window_end), None)
        if startup is None:
            raise ValueError(f"missing {direction} queue sample after the startup window in {path}")
        probes = list(records(log, "probe"))
        direction_stats[direction] = {
            "startup_probe_median_ms": probe_median(probes, start, window_end),
            "late_probe_median_ms": probe_median(probes, finish - 1_000_000_000, finish),
            "startup_drops": startup["queue"]["drops"],
            "startup_sample_ms": round((startup["finished"] - start) / 1e6, 3),
            "last_sample_drops": queues[-1]["queue"]["drops"],
        }

    return {
        "run": path.name,
        "arm": (path / "mode.txt").read_text().strip(),
        "duration_ns": duration,
        "first_five_seconds_bytes": early,
        "total_bytes": total,
        "first_five_seconds_mbps": round(early * 8000 / min(duration, 5_000_000_000), 3),
        "whole_transfer_mbps": round(total * 8000 / duration, 3),
        "sender_loss_declarations_during_transfer": sum(
            name == "recovery:packet_lost" and start <= when < finish for when, name, _ in events
        ),
        "exit": slow_start_exit,
        **direction_stats,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", nargs="+", type=Path)
    args = parser.parse_args()
    print(json.dumps([summarize(run) for run in args.runs], indent=2))


if __name__ == "__main__":
    main()
