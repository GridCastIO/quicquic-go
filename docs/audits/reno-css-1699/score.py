"""Score the paired Linux captures for issue #1699."""

import argparse
from bisect import bisect_left
import json
from math import ceil
from pathlib import Path
from statistics import median
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "reno-reverse-handshake-1696"))
from summarize import MS, SECOND, probe_delays, probe_stats, qlog, records, validate_exposure

STARTUP = 5 * SECOND
EDGE = 100 * MS
CSS = "reno_experiment:conservative_slow_start"
STATE = "recovery:congestion_state_updated"
METRICS = "recovery:metrics_updated"
LOSS = "recovery:packet_lost"
RECEIVED = "transport:packet_received"
SENT = "transport:packet_sent"
ARMS = ("quiet", "after", "before", "forward")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def validate_startup_probes(probes, bulk):
    sends = sorted(received - delay for received, delay in probes if bulk <= received - delay < bulk + STARTUP)
    require(sends and sends[0] < bulk + EDGE and sends[-1] >= bulk + STARTUP - EDGE,
            "startup probes do not cover both five-second boundaries")
    bins = [sum(bulk + n * SECOND <= sent < bulk + (n + 1) * SECOND for sent in sends) for n in range(5)]
    require(all(bins), "a startup second has no probes")
    gaps = [next_send - sent for sent, next_send in zip(sends, sends[1:])]
    return {"samples_per_second": bins, "max_gap_ms": round(max(gaps) / MS, 3)}


def drop_bounds(samples, bulk, finish):
    brackets = []
    for boundary in (bulk, bulk + STARTUP):
        before = next((row for row in reversed(samples) if boundary - EDGE <= row["finished"] <= boundary), None)
        after = next((row for row in samples if boundary <= row["started"] <= boundary + EDGE), None)
        require(before and after, "missing qdisc polls bracketing a startup boundary")
        brackets.append((before["queue"]["drops"], after["queue"]["drops"]))
    require(samples[-1]["started"] >= finish, "missing final qdisc poll")
    (start_low, start_high), (end_low, end_high) = brackets
    require(start_low <= start_high <= end_low <= end_high, "qdisc drop counters decreased")
    return [end_low - start_high, end_high - start_low]


def startup_egress(samples, bulk):
    polls = []
    for n in range(6):
        start = bulk + n * SECOND
        row = next((row for row in samples if start <= row["started"] <= start + EDGE), None)
        require(row is not None, "missing qdisc poll for startup egress")
        polls.append(row)
    rates = []
    for first, second in zip(polls, polls[1:]):
        transferred = second["queue"]["bytes"] - first["queue"]["bytes"]
        elapsed = second["started"] - first["started"]
        require(transferred >= 0 and elapsed > 0, "invalid qdisc rate counters")
        rates.append(transferred * 8000 / elapsed)
    return rates, [row["queue"]["backlog"] for row in polls]


def startup_queue(probes, samples, bulk, finish):
    coverage = validate_startup_probes(probes, bulk)
    delays = sorted(probe_delays(probes, bulk, bulk + STARTUP))
    p95 = delays[ceil(0.95 * len(delays)) - 1]
    rates, backlog = startup_egress(samples, bulk)
    return {
        "probes": coverage,
        "one_way_ms": probe_stats(delays),
        "p95_queueing_ms": max(0, p95 - 35),
        "drops_bounds": drop_bounds(samples, bulk, finish),
        "egress_mbps_by_second": rates,
        "backlog_bytes_at_second": backlog,
    }


def insert_range(ranges, start, end):
    """Return duplicate bytes while maintaining sorted disjoint sent ranges."""
    index = bisect_left(ranges, (start,))
    if index and ranges[index - 1][1] >= start:
        index -= 1
    stop = index
    merged_start, merged_end = start, end
    duplicate = 0
    while stop < len(ranges) and ranges[stop][0] <= end:
        left, right = ranges[stop]
        duplicate += max(0, min(end, right) - max(start, left))
        merged_start, merged_end = min(merged_start, left), max(merged_end, right)
        stop += 1
    ranges[index:stop] = [(merged_start, merged_end)]
    return duplicate


def retransmissions(events, bulk):
    streams = {}
    packet_count = byte_count = 0
    for when, name, data in events:
        if when >= bulk + STARTUP:
            break
        if name != SENT:
            continue
        duplicate = 0
        for frame in data.get("frames", []):
            if frame["frame_type"] != "stream" or frame["length"] == 0:
                continue
            start = frame["offset"]
            duplicate += insert_range(streams.setdefault(frame["stream_id"], []), start, start + frame["length"])
        if when >= bulk and duplicate:
            packet_count += 1
            byte_count += duplicate
    require(streams, "no sent STREAM data in startup trace")
    require(any(when >= bulk + STARTUP and name == SENT for when, name, _ in events),
            "sent-packet trace ended before the startup cutoff")
    return {"packets": packet_count, "stream_bytes": byte_count}


def read_run(path, duration):
    server, client = path / "server.log", path / "client.log"
    mode = (path / "mode.txt").read_text().strip()
    cap = int((path / "forward-mbit.txt").read_text())
    for direction, mbit, limit in (("forward", cap, 1700), ("reverse", 12, 500)):
        (config,) = json.loads((path / f"{direction}.config").read_text())
        options = config["options"]
        require(config["kind"] == "netem" and options["rate"]["rate"] == mbit * 125000
                and options["limit"] == limit and options["delay"]["delay"] == 0.035,
                f"{direction} qdisc does not match the scheduled fixture")
    (bulk, actual_duration, first_five, total), = records(client, "delivered")
    (server_bulk,), = records(server, "bulk_start")
    (dial,), = records(client, "dial_start")
    (client_done,), = records(client, "handshake")
    (server_done,), = records(server, "accepted")
    handshake = max(client_done, server_done)
    finish = bulk + duration
    require(actual_duration == duration and server_bulk == bulk and dial < min(client_done, server_done) <= handshake < bulk,
            "inconsistent timing or scheduled duration")
    require(0 < first_five <= total, "invalid delivered-byte counts")
    reverse = list(records(server, "probe"))
    exposure = {
        "before_dial": probe_delays(reverse, dial - 2 * EDGE, dial, received_before=dial),
        "handshake": probe_delays(reverse, dial, handshake),
        "before_bulk": probe_delays(reverse, bulk - EDGE, bulk),
        "bulk_start": probe_delays(reverse, bulk, bulk + EDGE),
    }
    loads = [when for when, in records(client, "load_start")]
    validate_exposure(mode, loads, dial, handshake, bulk, exposure)
    queues = {"forward": [], "reverse": []}
    for line in (path / "queues.jsonl").read_text().splitlines():
        row = json.loads(line)
        queues[row["direction"]].append(row)

    events = list(qlog(path / "server.sqlog"))
    require(any(
        frame["frame_type"] == "connection_close"
        and frame.get("error_space") == "application" and frame.get("raw_error_code") == 0
        for when, name, data in events if when >= finish and name == RECEIVED
        for frame in data.get("frames", [])
    ), "missing normal receiver close at the deadline")
    latest = {}
    transitions = []
    last_state = None
    startup_losses = 0
    for when, name, data in events:
        if when >= finish:
            break
        if name == METRICS:
            latest.update(data)
        if name == LOSS and bulk <= when < bulk + STARTUP:
            startup_losses += 1
        if name == STATE:
            if data["new"] in (last_state, "application_limited"):
                continue
            last_state = data["new"]
        if name == CSS:
            last_state = None
        if name == CSS or name == STATE:
            transitions.append({
                "ms_from_bulk": round((when - bulk) / MS, 3),
                **{key: latest[key] for key in ("congestion_window", "min_rtt", "latest_rtt") if key in latest},
                **data,
            })

    return {
        "mode": mode, "forward_mbit": cap,
        "load_ms_from_bulk": [round((when - bulk) / MS, 3) for when in loads],
        "handshake_ms_from_bulk": round((handshake - bulk) / MS, 3),
        "exposure": {phase: probe_stats(values) for phase, values in exposure.items()},
        "five_bytes": first_five, "total_bytes": total,
        "five_mbps": first_five * 8000 / STARTUP, "total_mbps": total * 8000 / duration,
        "forward": startup_queue(list(records(client, "probe")), queues["forward"], bulk, finish),
        "reverse": startup_queue(reverse, queues["reverse"], bulk, finish),
        "retransmission": retransmissions(events, bulk),
        "startup_loss_declarations": startup_losses,
        "transitions": transitions,
    }


def score_drop_ranges(stock, candidate):
    stock_low, stock_high = stock
    candidate_low, candidate_high = candidate
    if candidate_high <= stock_low:
        return "pass"
    if candidate_low > stock_high:
        return "fail"
    return "inconclusive"


def persistent_forward_signal(run):
    rounds = []
    transitions = run["transitions"]
    for index, row in enumerate(transitions):
        match row.get("reason"):
            case "enter":
                rounds = []
            case "round" | "round_limit":
                rounds.append(row)
                if row["reason"] == "round_limit" and len(rounds) == 5 and all(
                    item["round_rtt_ns"] >= item["entry_rtt_ns"] for item in rounds[1:]
                ):
                    if index + 1 < len(transitions) and transitions[index + 1].get("new") == "congestion_avoidance":
                        return True
    return False


def pair_has_decisive_failure(arm, row):
    if arm != "forward":
        return row.get("drop_verdict") == "fail"
    if not row.get("forward_cap_reached_with_queue"):
        return False
    return (
        row["drop_verdict"] == "fail"
        or row["p95_delay_increase_ms"] > 10
        or row["retransmitted_packet_increase"] > 0
        or row["retransmitted_byte_increase"] > 0
        or not row["persistent_forward_delay_enters_avoidance"]
    )


def compare(runs, inconclusive):
    pairs = {}
    for arm in ARMS:
        rows = []
        for n in range(1, 4):
            stock_name, candidate_name = (f"block-{n}-{arm}-{variant}" for variant in ("stock", "candidate"))
            required = [stock_name, candidate_name]
            if arm == "after":
                required.append(f"block-{n}-quiet-stock")
            errors = {name: inconclusive[name] for name in required if name in inconclusive}
            if errors:
                rows.append({"block": n, "verdict": "inconclusive", "captures": errors})
                continue
            stock, candidate = runs[stock_name], runs[candidate_name]
            deficit = margin = None
            if arm == "after":
                deficit = runs[f"block-{n}-quiet-stock"]["five_mbps"] - stock["five_mbps"]
                margin = candidate["five_mbps"] - stock["five_mbps"] - deficit / 2
            delay_increase = candidate["forward"]["p95_queueing_ms"] - stock["forward"]["p95_queueing_ms"]
            stock_drops = stock["forward"]["drops_bounds"] if arm == "forward" else [0, 0]
            retransmission = candidate["retransmission"]["packets"] - stock["retransmission"]["packets"]
            retransmitted_bytes = candidate["retransmission"]["stream_bytes"] - stock["retransmission"]["stream_bytes"]
            saturated_and_queued = all(
                max(run["forward"]["egress_mbps_by_second"]) >= 9.5
                and max(run["forward"]["backlog_bytes_at_second"]) > run["forward"]["backlog_bytes_at_second"][0]
                for run in (stock, candidate)
            )
            rows.append({
                "block": n,
                "five_ratio": candidate["five_mbps"] / stock["five_mbps"],
                "total_ratio": candidate["total_mbps"] / stock["total_mbps"],
                "stock_deficit_mbps": deficit,
                "half_deficit_margin_mbps": margin,
                "drop_verdict": score_drop_ranges(stock_drops, candidate["forward"]["drops_bounds"]),
                "p95_delay_increase_ms": delay_increase,
                "retransmitted_packet_increase": retransmission,
                "retransmitted_byte_increase": retransmitted_bytes,
                "forward_cap_reached_with_queue": saturated_and_queued if arm == "forward" else None,
                "persistent_forward_delay_enters_avoidance": persistent_forward_signal(candidate) if arm == "forward" else None,
            })
        decisive_failure = any(pair_has_decisive_failure(arm, row) for row in rows)
        if any("captures" in row for row in rows):
            verdict = "fail" if decisive_failure else "inconclusive"
            pairs[arm] = {"verdict": verdict, "median_5s_ratio": None, "median_60s_ratio": None, "pairs": rows}
            continue
        five = median(row["five_ratio"] for row in rows)
        total = median(row["total_ratio"] for row in rows)
        rate_pass = total >= 0.95 and five >= 0.95
        if arm == "after":
            rate_pass = total >= 0.95 and median(row["stock_deficit_mbps"] for row in rows) > 0 and median(
                row["half_deficit_margin_mbps"] for row in rows
            ) >= 0
        if decisive_failure:
            verdict = "fail"
        elif arm == "forward" and not all(row["forward_cap_reached_with_queue"] for row in rows):
            verdict = "inconclusive"
        elif not rate_pass:
            verdict = "fail"
        elif any(row["drop_verdict"] == "inconclusive" for row in rows):
            verdict = "inconclusive"
        else:
            verdict = "pass"
        pairs[arm] = {"verdict": verdict, "median_5s_ratio": five, "median_60s_ratio": total, "pairs": rows}
    return pairs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    runs = {}
    inconclusive = {}
    for block in ([0] if args.smoke else [1, 2, 3]):
        for arm in ARMS:
            for variant in ("stock", "candidate"):
                name = f"block-{block}-{arm}-{variant}"
                try:
                    run = read_run(args.directory / name, (7 if args.smoke else 60) * SECOND)
                    require((run["mode"], run["forward_mbit"]) == (("quiet", 10) if arm == "forward" else (arm, 40)),
                            "capture parameters contradict the assigned arm")
                    require(variant != "stock" or not any("reason" in item for item in run["transitions"]),
                            "stock capture emitted candidate-only events")
                    runs[name] = run
                except (OSError, ValueError) as error:
                    print(f"{name}: {error}", file=sys.stderr)
                    inconclusive[name] = str(error)
    result = {"runs": runs, "comparison": None if args.smoke else compare(runs, inconclusive)}
    if inconclusive:
        result["inconclusive_runs"] = inconclusive
    print(json.dumps(result, indent=2))
    return int(bool(inconclusive))


if __name__ == "__main__":
    sys.exit(main())
