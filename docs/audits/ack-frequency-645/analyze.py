#!/usr/bin/env python3
"""Read a completed #645 scratch directory. Prints the comparisons and per-block evidence."""
import json
import math
import pathlib
import statistics
import sys

MIB = 2**20
ORDERS = [
    ("ordinary", "local16", "negotiated"), ("local16", "negotiated", "ordinary"),
    ("negotiated", "ordinary", "local16"), ("negotiated", "local16", "ordinary"),
    ("ordinary", "negotiated", "local16"),
]


def read(path):
    return json.loads(path.read_text())


def check_wire(sender, receiver, arm):
    for endpoint in (sender, receiver):
        t = endpoint["Trace"]
        if t["RemoteParams"] < 1 or t["LocalParams"] < 1:
            return False
        if (t["PeerMinDelay"] is not None) != (arm=="negotiated") or (t["LocalMinDelay"] is not None) != (arm=="negotiated"):
            return False
    st,rt = sender["Trace"], receiver["Trace"]
    fs,fr=st["Requests"] or [],rt["Requests"] or []
    if arm!="negotiated":
        return not (fs or fr or st["ImmediateSent"] or st["ImmediateReceived"] or rt["ImmediateSent"] or rt["ImmediateReceived"])
    if st["LocalMinDelay"]!=rt["PeerMinDelay"] or rt["LocalMinDelay"]!=st["PeerMinDelay"] or not fs or not fr:
        return False
    if not all(f["Sent"] for f in fs) or any(f["Sent"] for f in fr):
        return False
    sent={tuple(f[k] for k in ("Sequence","WireThreshold","DelayNS","Reordering")) for f in fs}
    return all(f["PacketType"]=="1RTT" and f["WireThreshold"]<16 and f["DelayNS"]>=rt["LocalMinDelay"] for f in [*fs,*fr]) and all(
        tuple(f[k] for k in ("Sequence","WireThreshold","DelayNS","Reordering")) in sent for f in fr)


def slot_observations(root, receipt, expected, row):
    # Preserve each available artifact even when its peer, queue or terminal
    # ledger write was interrupted. Only complete slots can enter contrasts.
    errors = []
    index = row["slot"]
    for role in ("sender", "receiver"):
        path = root/f"slot-{index:02d}"/f"{role}.json"
        try:
            row[role] = read(path)
        except (FileNotFoundError, json.JSONDecodeError):
            errors.append(f"{role} observation unavailable")
        if row[role+"_exit"] != 0:
            errors.append(f"{role} exit unconfirmed or nonzero")
    if receipt.get("error"):
        errors.append(receipt["error"])
    drops = row["queue_drops"] = {}
    before = receipt.get("initial_queues", {})
    after = receipt.get("final_queues", {})
    for direction in ("forward_service", "reverse_service", "forward_delay", "reverse_delay"):
        first = before.get(direction, {}).get("drops")
        last = after.get(direction, {}).get("drops")
        if first is None or last is None:
            errors.append(f"{direction} queue counter unavailable")
        else:
            drops[direction] = last-first
    if any(drops.get(d, 0) for d in ("forward_delay", "reverse_delay")):
        errors.append("propagation-storage loss")
    try:
        sender, receiver = row["sender"], row["receiver"]
        valid = sender["Role"]=="sender" and receiver["Role"]=="receiver" and all(
            e["Arm"]==row["arm"] and e["Controller"]=="bbrv3" for e in (sender,receiver))
        ns = receiver["ProbeNS"]
        row["delivery_verified"] = valid and receiver["SHA256"]==expected and receiver["Bytes"]==1024*MIB and receiver["ElapsedNS"]>0
        row["probes_complete"] = len(ns)==64 and all(v>0 for v in ns)
        row["wire_verified"] = check_wire(sender,receiver,row["arm"])
        if row["delivery_verified"]:
            row["goodput_mbit"] = receiver["Bytes"]*8e3/receiver["ElapsedNS"]
        if row["probes_complete"]:
            row["p95_ms"] = sorted(ns)[math.ceil(.95*len(ns))-1]/1e6
        row["ack_only_per_gib"] = receiver["Trace"]["ACKOnlyPackets"]
        if not all(row[k] for k in ("delivery_verified","probes_complete","wire_verified")) or row["ack_only_per_gib"]<=0:
            errors.append("endpoint verification failed")
    except (KeyError, TypeError, ValueError):
        errors.append("endpoint observation incomplete")
    if errors:
        row["error"] = "; ".join(errors)
    else:
        row["status"] = "eligible"


def summarize(root):
    ledger=read(root/"campaign.json")
    result=dict(candidate=ledger["candidate"],binary_sha256=ledger["binary"],driver_sha256=ledger["driver"],
                analyzer_sha256=ledger.get("analyzer"),payload_sha256=ledger["payload"],kernel=ledger["kernel"],tc=ledger["tc"],
                campaign_error=ledger.get("error"),
                calibration=ledger.get("calibration"),start_epoch=ledger["start_epoch"],end_epoch=ledger.get("end_epoch"),
                elapsed_seconds=ledger.get("elapsed_seconds"),runs=[],contrasts={})
    orders=[(i,a) for i,triplet in enumerate(ORDERS,1) for a in triplet]
    data={}
    for i,receipt in enumerate(ledger["attempts"],1):
        block,arm=receipt["block"],receipt["arm"]
        if receipt["index"]!=i or (block,arm)!=orders[i-1]:
            raise ValueError("unexpected ledger order")
        row=dict(slot=i,block=block,arm=arm,status="incomplete",sender_exit=receipt.get("sender_exit"),
                 receiver_exit=receipt.get("receiver_exit"))
        result["runs"].append(row)
        slot_observations(root,receipt,ledger["payload"],row)
        if row["status"]=="eligible":
            data[block,arm]=row
    elapsed=ledger.get("elapsed_seconds")
    complete=len(data)==15 and not ledger.get("error") and elapsed is not None and elapsed<=ledger["ceiling_seconds"]
    metrics=("ack_only_per_gib","goodput_mbit","p95_ms")
    if complete:
        for a,b in (("negotiated","ordinary"),("local16","ordinary"),("negotiated","local16")):
            ratios={m:[data[n,a][m]/data[n,b][m] for n in range(1,6)] for m in metrics}
            medians={m:statistics.median(rs) for m,rs in ratios.items()}
            result["contrasts"][f"{a}/{b}"]=dict(block_ratios=ratios,median_paired_ratio=medians)
        medians=result["contrasts"]["negotiated/ordinary"]["median_paired_ratio"]
        result["decision"]="observed pass" if medians["ack_only_per_gib"]<1 and medians["goodput_mbit"]>=1 and medians["p95_ms"]<=1 else "observed criterion missed"
    else:
        result["decision"]="incomplete"
    return result


if __name__=="__main__":
    print(json.dumps(summarize(pathlib.Path(sys.argv[1])),indent=2))
