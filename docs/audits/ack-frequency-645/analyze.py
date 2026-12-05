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


def summarize(root):
    ledger=read(root/"campaign.json")
    result=dict(candidate=ledger["candidate"],binary_sha256=ledger["binary"],driver_sha256=ledger["driver"],
                payload_sha256=ledger["payload"],kernel=ledger["kernel"],tc=ledger["tc"],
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
        if receipt.get("error") or row["sender_exit"]!=0 or row["receiver_exit"]!=0:
            row["error"]=receipt.get("error","endpoint exit");continue
        d=root/f"slot-{i:02d}"
        sender,receiver=read(d/"sender.json"),read(d/"receiver.json")
        valid=sender["Role"]=="sender" and receiver["Role"]=="receiver" and all(e["Arm"]==arm and e["Controller"]=="bbrv3" for e in (sender,receiver))
        ns=receiver["ProbeNS"]
        good=valid and receiver["SHA256"]==ledger["payload"] and receiver["Bytes"]==1024*MIB and receiver["ElapsedNS"]>0
        samples=len(ns)==64 and all(v>0 for v in ns)
        row.update(delivery_verified=good,probes_complete=samples,wire_verified=check_wire(sender,receiver,arm),
                   receiver=receiver,sender=sender)
        row["queue_drops"]={k:v["drops"]-receipt["initial_queues"][k]["drops"] for k,v in receipt["final_queues"].items()}
        if not (good and samples and row["wire_verified"]) or any(row["queue_drops"][k] for k in ("forward_delay","reverse_delay")):
            row["error"]="verification mismatch";continue
        row.update(status="eligible",goodput_mbit=receiver["Bytes"]*8e3/receiver["ElapsedNS"],
                   p95_ms=sorted(ns)[math.ceil(.95*len(ns))-1]/1e6,ack_only_per_gib=receiver["Trace"]["ACKOnlyPackets"])
        if row["ack_only_per_gib"]<=0:raise ValueError("missing ACK-only observations")
        data[block,arm]=row
    complete=len(data)==15 and ledger["elapsed_seconds"]<=ledger["ceiling_seconds"]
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
