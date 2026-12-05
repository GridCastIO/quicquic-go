#!/usr/bin/env python3
"""One registered issue #645 Linux namespace campaign. All endpoint traffic stays inside its namespaces."""
import contextlib
import analyze
import hashlib
import json
import math
import os
import pathlib
import re
import signal
import socket
import subprocess
import sys
import time

ORDERS = [
    ("ordinary", "local16", "negotiated"),
    ("local16", "negotiated", "ordinary"),
    ("negotiated", "ordinary", "local16"),
    ("negotiated", "local16", "ordinary"),
    ("ordinary", "negotiated", "local16"),
]
SENDER = "198.18.64.1"
RECEIVER = "198.18.64.2"
TIME_LIMIT = 6 * 3600
SLOT_LIMIT = 300


def run(*args, **kwargs):
    return subprocess.run(list(map(str, args)), check=True, **kwargs)


def output(*args):
    return run(*args, capture_output=True, text=True).stdout


def ip_control(*args):
    return ["sudo", "-n", "/usr/sbin/ip", *map(str, args)]


def ns_admin(name, *args):
    return ip_control("netns", "exec", name, *args)


def ns_user(name, *args):
    # ip needs privilege to enter the namespace; the workload and both
    # mutable Python workers always run with the original unprivileged UID.
    return ns_admin(name, "/usr/bin/setpriv", "--reuid", os.getuid(),
                    "--regid", os.getgid(), "--clear-groups", "--no-new-privs", *args)


class CleanupError(Exception):
    pass


def persist(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.replace(tmp, path)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def configure(name, dev, addr, rate, incoming):
    run(*ip_control("-n", name, "addr", "add", addr + "/30", "dev", dev))
    run(*ip_control("-n", name, "link", "set", "lo", "up"))
    # Permit the scratch owner to use ICMP datagram sockets on this private
    # namespace even when the host defaults to a disabled ping group range.
    gid = os.getgid()
    run(*ns_admin(name, "/usr/sbin/sysctl", "-q", "-w", f"net.ipv4.ping_group_range={gid} {gid}"))
    run(*ip_control("-n", name, "link", "set", dev, "mtu", 1500, "up"))
    run(*ns_admin(name, "/usr/sbin/ethtool", "-K", dev, "gro", "off", "gso", "off", "tso", "off"), stdout=subprocess.DEVNULL)
    run(*ns_admin(name, "/usr/sbin/tc", "qdisc", "add", "dev", dev, "root", "handle", "1:", "tbf",
            "rate", f"{rate}mbit", "burst", max(1500, rate * 125), "limit", rate * 75000))
    run(*ip_control("-n", name, "link", "add", "delay-in", "type", "ifb"))
    run(*ip_control("-n", name, "link", "set", "delay-in", "up"))
    run(*ns_admin(name, "/usr/sbin/ethtool", "-K", "delay-in", "gro", "off", "gso", "off", "tso", "off"), stdout=subprocess.DEVNULL)
    propagation_limit = 1024 + math.ceil(incoming * 1e6 / 8 * .3 / 42 * 4)
    run(*ns_admin(name, "/usr/sbin/tc", "qdisc", "add", "dev", "delay-in", "root", "netem",
            "limit", propagation_limit, "delay", "300ms"))
    run(*ns_admin(name, "/usr/sbin/tc", "qdisc", "add", "dev", dev, "clsact"))
    run(*ns_admin(name, "/usr/sbin/tc", "filter", "add", "dev", dev, "ingress", "matchall",
            "action", "mirred", "egress", "redirect", "dev", "delay-in"))


@contextlib.contextmanager
def topology():
    sender = f"a645s-{os.getpid()}"
    receiver = f"a645r-{os.getpid()}"
    owned = []
    try:
        for name in (sender, receiver):
            run(*ip_control("netns", "add", name))
            owned.append(name)
        run(*ip_control("-n", sender, "link", "add", "bulk", "type", "veth", "peer", "name", "feedback", "netns", receiver))
        configure(sender, "bulk", SENDER, 100, 2)
        configure(receiver, "feedback", RECEIVER, 2, 100)
        yield sender, receiver
    finally:
        for name in reversed(owned):
            try:
                if output(*ip_control("netns", "pids", name)).strip():
                    raise CleanupError(f"unexpected surviving process in owned {name}")
                run(*ip_control("netns", "del", name))
            except subprocess.SubprocessError as exc:
                raise CleanupError(f"failed to release owned {name}") from exc


def queues(sender, receiver):
    result = {}
    for key, n, dev in [
        ("forward_service", sender, "bulk"), ("reverse_service", receiver, "feedback"),
        ("forward_delay", receiver, "delay-in"), ("reverse_delay", sender, "delay-in"),
    ]:
        stats = json.loads(output(*ns_admin(n, "/usr/sbin/tc", "-j", "-s", "-d", "qdisc", "show", "dev", dev)))
        result[key] = next(q for q in stats if q.get("root"))
    return result


def udp_rx(addr, total):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.bind((addr, 54644))
    s.settimeout(1.5)
    print("ready", flush=True)
    first = last = None
    count = 0
    while count < total:
        try:
            packet = s.recv(2048)
        except TimeoutError:
            break
        t = time.monotonic()
        if first is None:
            first = t
        last = t
        count += 1
    if count < 2:
        raise RuntimeError("insufficient calibration datagrams")
    print(json.dumps(dict(count=count, bytes_per_packet=len(packet), duration=last-first,
                          payload_mbit=(count-1)*len(packet)*8/(last-first)/1e6)), flush=True)


def udp_tx(addr, length, rate):
    # Offer 1.5x nominal service for three seconds, counting L2/UDP overhead.
    pps = rate * 1e6 * 1.5 / (8 * (length + 42))
    count = math.ceil(3 * pps)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    body = bytes(length)
    start = time.monotonic()
    for i in range(count):
        delay = start + i/pps - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        s.sendto(body, (addr, 54644))


def calibration(sender, receiver, source):
    output(*ns_user(sender, "/usr/bin/ping", "-n", "-c", 2, "-i", ".2", RECEIVER))
    ping = output(*ns_user(sender, "/usr/bin/ping", "-n", "-c", 5, "-i", ".2", RECEIVER))
    avg = float(re.search(r"= [\d.]+/([\d.]+)/", ping)[1])
    report = dict(ping=ping, mean_rtt_ms=avg, udp=[])
    for name, src, dst, address, size, rate in [
        ("forward", sender, receiver, RECEIVER, 1400, 100),
        ("reverse", receiver, sender, SENDER, 1400, 2),
        ("reverse", receiver, sender, SENDER, 64, 2),
    ]:
        n = math.ceil(3 * rate * 1e6 * 1.5 / (8 * (size + 42)))
        p = subprocess.Popen(ns_user(dst, sys.executable, source, "udp-rx", address, n),
                             stdout=subprocess.PIPE, text=True)
        try:
            if p.stdout.readline().strip() != "ready":
                raise RuntimeError("calibration receiver failed")
            run(*ns_user(src, sys.executable, source, "udp-tx", address, size, rate), timeout=12)
            data = json.loads(p.communicate(timeout=12)[0])
            if p.returncode != 0:
                raise RuntimeError("calibration receiver exit")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
        data.update(direction=name, size=size, nominal_mbit=rate)
        report["udp"].append(data)
    report["queues"] = queues(sender, receiver)
    return report


def process(name, role, mode, root, slot, expected):
    argv = ns_user(name, "/usr/bin/env", "GOMAXPROCS=4", "QUIC_GO_DISABLE_GSO=true",
                   "QUIC_GO_DISABLE_ECN=true", root/"transfer", role, mode, root, slot, expected)
    with (slot/(role+".json")).open("w") as result, (slot/(role+".log")).open("w") as log:
        return subprocess.Popen(argv, stdout=result, stderr=log, start_new_session=True)


def stop(p):
    if p.poll() is None:
        os.killpg(p.pid, signal.SIGTERM)
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()


def transfer(root, record, expected):
    slot = root / f"slot-{record['index']:02d}"
    slot.mkdir()
    with topology() as (sender,receiver):
        # Warm neighbor resolution consistently for every slot.
        output(*ns_user(sender, "/usr/bin/ping", "-n", "-c", 2, "-i", ".2", RECEIVER))
        record["initial_queues"] = queues(sender,receiver)
        deadline = time.monotonic() + SLOT_LIMIT
        with contextlib.ExitStack() as children:
            s = process(sender, "sender", record["arm"], root, slot, expected)
            children.callback(stop,s)
            ready_deadline = time.monotonic() + 10
            while not (slot/"ready").exists():
                if s.poll() is not None or time.monotonic() >= ready_deadline:
                    raise RuntimeError("sender listener not ready")
                time.sleep(.02)
            r = process(receiver, "receiver", record["arm"], root, slot, expected)
            children.callback(stop,r)
            record["receiver_exit"] = r.wait(timeout=max(0, deadline-time.monotonic()))
            record["sender_exit"] = s.wait(timeout=max(0, deadline-time.monotonic()))
        record["final_queues"] = queues(sender,receiver)


def prepare(root):
    # Scratch contains finite campaign sources, one binary and temporary TLS material.
    if (root/"campaign.json").exists():
        raise RuntimeError("campaign already charged")
    value = hashlib.shake_256(b"quicquic-go ACK Frequency issue #645").digest(1 << 20)
    with (root/"payload.bin").open("xb") as f:
        for _ in range(1024):
            f.write(value)
    return sha(root/"payload.bin")


def dispatch(root, commit, binary_sha, driver_sha, expected):
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("candidate SHA")
    if sha(root/"transfer") != binary_sha or sha(root/"campaign.py") != driver_sha or sha(root/"payload.bin") != expected:
        raise ValueError("registration digest mismatch")
    if os.geteuid() == 0 or root.stat().st_uid != os.getuid():
        raise RuntimeError("invoke as the unprivileged scratch owner")
    for name in ("key.pem", "cert.pem", "payload.bin", "transfer"):
        if not os.access(root/name, os.X_OK if name=="transfer" else os.R_OK):
            raise RuntimeError(f"fixture owner cannot access {name}")
    path = root/"campaign.json"
    with path.open("x") as f: # never reset, redispatch, or replace a charged slot
        print("{}", file=f)
    start = time.monotonic()
    rec = dict(candidate=commit, binary=binary_sha, driver=driver_sha, payload=expected,
               start_epoch=time.time(), kernel=output("uname","-smr").strip(),
               tc=output("tc","-V").strip(), ceiling_seconds=TIME_LIMIT, attempts=[])
    persist(path, rec)
    try:
        with topology() as (sender,receiver):
            rec["calibration"] = calibration(sender,receiver,root/"campaign.py")
            persist(path, rec)
            cal = rec["calibration"]
            if not (570 <= cal["mean_rtt_ms"] <= 660):
                raise RuntimeError("600 ms profile calibration mismatch")
            for u in cal["udp"]:
                target=u["nominal_mbit"]*u["size"]/(u["size"]+42)
                if not (.80*target <= u["payload_mbit"] <= 1.15*target):
                    raise RuntimeError("UDP service calibration mismatch")
            if any(cal["queues"][k]["drops"] for k in ("forward_delay","reverse_delay")):
                raise RuntimeError("calibration propagation-storage drop")
        for block,order in enumerate(ORDERS,1):
            for arm in order:
                if time.monotonic()-start > TIME_LIMIT-SLOT_LIMIT-60:
                    raise RuntimeError("insufficient remaining wall time")
                receipt = dict(index=len(rec["attempts"])+1, block=block, arm=arm, start_epoch=time.time())
                rec["attempts"].append(receipt)
                persist(path,rec)
                try:
                    transfer(root,receipt,expected)
                except (subprocess.TimeoutExpired,RuntimeError,subprocess.SubprocessError) as e:
                    receipt["error"]=str(e)
                finally:
                    receipt["end_epoch"]=time.time()
                    persist(path,rec)
                if receipt.get("error") or receipt["sender_exit"] or receipt["receiver_exit"]:
                    raise RuntimeError("incomplete endpoint, retaining the charged slot")
                slot=root/f"slot-{receipt['index']:02d}"
                tx,rx=(json.loads((slot/name).read_text()) for name in ("sender.json","receiver.json"))
                if rx["SHA256"]!=expected or rx["Bytes"]!=2**30 or len(rx["ProbeNS"])!=64 or not analyze.check_wire(tx,rx,arm):
                    raise RuntimeError("endpoint evidence mismatch, retaining the charged slot")
                if any(receipt["final_queues"][k]["drops"] for k in ("forward_delay","reverse_delay")):
                    raise RuntimeError("unexpected propagation storage loss")
    finally:
        rec["end_epoch"]=time.time()
        rec["elapsed_seconds"]=time.monotonic()-start
        persist(path,rec)


def main():
    what,*args=sys.argv[1:]
    def terminate(_sig, _frame):
        raise KeyboardInterrupt("termination requested")
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, terminate)
    if what=="udp-rx":
        udp_rx(args[0],int(args[1]))
    elif what=="udp-tx":
        udp_tx(args[0],int(args[1]),int(args[2]))
    elif what=="prepare":
        print(prepare(pathlib.Path(args[0]).resolve()))
    elif what=="run":
        dispatch(pathlib.Path(args[0]).resolve(),*args[1:])
    else:
        raise ValueError("unknown operation")


if __name__=="__main__":
    main()
