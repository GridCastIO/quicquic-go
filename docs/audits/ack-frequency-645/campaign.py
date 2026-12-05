#!/usr/bin/env python3
"""One registered issue #645 Linux namespace campaign. All endpoint traffic stays inside its namespaces."""
import contextlib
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
import types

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
CLEANUP_RESERVE = 60
_deadline = None


@contextlib.contextmanager
def until(deadline):
    # The coordinator and its privileged process supervisors use the same
    # absolute monotonic deadline for the current work or cleanup phase.
    global _deadline
    prior = _deadline
    _deadline = deadline
    try:
        yield
    finally:
        _deadline = prior


def remaining(limit=None):
    if _deadline is None:
        return limit
    seconds = _deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("campaign deadline reached")
    return seconds if limit is None else min(seconds, limit)


# Run only fixed /usr/sbin/ip under a new process group. The isolated
# system interpreter reads no repo or scratch code. Keep its direct child
# unreaped until group cleanup so its PID/group number cannot be recycled.
PRIVILEGED_TIMEOUT = """import os, select, signal, sys, time
deadline = int(sys.argv[1])
if time.monotonic_ns() >= deadline:
    sys.exit(124)
args = sys.argv[2:]
def owned(name):
    return name.startswith(("a645s-", "a645r-")) and name[6:].isascii() and name[6:].isdecimal()
local = len(args) >= 3 and args[0] == "-n" and owned(args[1]) and args[2] in ("addr", "link")
if local and "netns" in args:
    local = owned(args[-1])
named = len(args) >= 3 and args[0] == "netns" and owned(args[2])
manage = named and len(args) == 3 and args[1] in ("add", "pids", "del")
inside = named and len(args) >= 5 and args[1] == "exec"
admin = inside and (args[3:5] in (["/usr/sbin/tc","qdisc"], ["/usr/sbin/tc","filter"],
                                    ["/usr/sbin/tc","-j"], ["/usr/sbin/ethtool","-K"])
                    or (args[3:6] == ["/usr/sbin/sysctl","-q","-w"] and len(args)==7
                        and args[6].startswith("net.ipv4.ping_group_range=")))
drop = inside and args[3:10] == ["/usr/bin/setpriv", "--reuid", os.environ.get("SUDO_UID"),
                                "--regid", os.environ.get("SUDO_GID"), "--clear-groups", "--no-new-privs"]
if not (local or manage or admin or drop):
    sys.exit(125)
cancel = {signal.SIGHUP, signal.SIGTERM, signal.SIGINT}
old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, cancel)
target = "/usr/sbin/ip"
pid = os.posix_spawn(target, [target, *args], os.environ, setpgroup=0,
                     setsigmask=old_mask, setsigdef=cancel)
def interrupted(signum, _frame):
    raise SystemExit(128 + signum)
try:
    fd = os.pidfd_open(pid)
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    for sig in cancel:
        signal.signal(sig, interrupted)
    signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
    result = 124
    while (millis := (deadline - time.monotonic_ns()) // 1_000_000) > 0:
        if poll.poll(millis):
            status = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
            result = status.si_status if status.si_code == os.CLD_EXITED else 128 + status.si_status
            break
finally:
    signal.pthread_sigmask(signal.SIG_BLOCK, cancel)
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    os.waitpid(pid, os.WNOHANG)
sys.exit(result)
"""


def supervised(args, deadline):
    argv = list(map(str, args))
    if argv[0] == "/usr/sbin/ip":
        if deadline is None:
            raise RuntimeError("network operation needs a campaign deadline")
        return ["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", "-S", "-B", "-c",
                PRIVILEGED_TIMEOUT, str(math.floor(deadline * 1e9)), *argv[1:]]
    return argv


def run(*args, **kwargs):
    timeout = remaining(kwargs.pop("timeout", None))
    end = _deadline
    if timeout is not None:
        end = min(end if end is not None else math.inf, time.monotonic() + timeout)
    return subprocess.run(supervised(args, end), check=True, timeout=timeout, **kwargs)


def output(*args, **kwargs):
    return run(*args, capture_output=True, text=True, **kwargs).stdout


def ip_control(*args):
    return ["/usr/sbin/ip", *map(str, args)]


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
def topology(hard_deadline, receipt):
    sender = f"a645s-{os.getpid()}"
    receiver = f"a645r-{os.getpid()}"
    owned = []
    custody = receipt["namespace_cleanup"] = {}
    try:
        for name in (sender, receiver):
            try:
                run(*ip_control("netns", "add", name))
            except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
                if isinstance(exc, subprocess.TimeoutExpired) or exc.returncode in (124, 137):
                    custody[name] = "creation timed out; ownership unconfirmed"
                raise
            owned.append(name)
            custody[name] = "owned"
        run(*ip_control("-n", sender, "link", "add", "bulk", "type", "veth", "peer", "name", "feedback", "netns", receiver))
        configure(sender, "bulk", SENDER, 100, 2)
        configure(receiver, "feedback", RECEIVER, 2, 100)
        yield sender, receiver
    finally:
        initiating_error = sys.exc_info()[1]
        failures = []
        with until(hard_deadline):
            for name in reversed(owned):
                try:
                    if output(*ip_control("netns", "pids", name)).strip():
                        raise CleanupError("process remained in namespace")
                    run(*ip_control("netns", "del", name))
                    custody[name] = "released"
                except (OSError, subprocess.SubprocessError, CleanupError) as exc:
                    custody[name] = f"release unconfirmed: {exc}"
                    failures.append(name)
        if failures:
            receipt["cleanup_error"] = f"namespace release unconfirmed: {failures}"
            if initiating_error is None:
                raise CleanupError(receipt["cleanup_error"])


def queues(sender, receiver):
    result = {}
    for key, n, dev in [
        ("forward_service", sender, "bulk"), ("reverse_service", receiver, "feedback"),
        ("forward_delay", receiver, "delay-in"), ("reverse_delay", sender, "delay-in"),
    ]:
        stats = json.loads(output(*ns_admin(n, "/usr/sbin/tc", "-j", "-s", "-d", "qdisc", "show", "dev", dev)))
        result[key] = next(q for q in stats if q.get("root"))
    return result


def udp_rx(addr, total, ready):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.bind((addr, 54644))
    s.settimeout(1.5)
    ready.touch(exist_ok=False)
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


def wait_ready(path, process, seconds):
    readiness_deadline = time.monotonic() + remaining(seconds)
    while not path.is_file():
        if process.poll() is not None:
            raise RuntimeError("worker exited before ready")
        delay = readiness_deadline - time.monotonic()
        if delay <= 0:
            raise TimeoutError("worker readiness timed out")
        time.sleep(min(.02, delay))


def calibration(sender, receiver, source, hard_deadline, receipt):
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
        ready = source.parent / f"calibration-ready-{name}-{size}"
        p = subprocess.Popen(supervised(ns_user(dst, sys.executable, source, "udp-rx", address, n, ready), _deadline),
                             stdout=subprocess.PIPE, text=True, start_new_session=True)
        try:
            wait_ready(ready, p, 12)
            run(*ns_user(src, sys.executable, source, "udp-tx", address, size, rate), timeout=12)
            data = json.loads(p.communicate(timeout=remaining(12))[0])
            if p.returncode != 0:
                raise RuntimeError("calibration receiver exit")
        finally:
            stop(p, hard_deadline, receipt, f"{name}-{size}")
            p.stdout.close()
        data.update(direction=name, size=size, nominal_mbit=rate)
        report["udp"].append(data)
    report["queues"] = queues(sender, receiver)
    return report


def process(name, role, mode, root, slot, expected):
    remaining()
    argv = ns_user(name, "/usr/bin/env", "GOMAXPROCS=4", "QUIC_GO_DISABLE_GSO=true",
                   "QUIC_GO_DISABLE_ECN=true", root/"transfer", role, mode, root, slot, expected)
    with (slot/(role+".json")).open("w") as result, (slot/(role+".log")).open("w") as log:
        return subprocess.Popen(supervised(argv, _deadline), stdout=result, stderr=log, start_new_session=True)


def stop(p, hard_deadline, receipt, label):
    initiating_error = sys.exc_info()[1]
    custody = receipt.setdefault("child_cleanup", {})
    with until(hard_deadline):
        try:
            if p.poll() is None:
                os.killpg(p.pid, signal.SIGTERM)
                try:
                    p.wait(timeout=remaining(5))
                except (TimeoutError, subprocess.TimeoutExpired):
                    os.killpg(p.pid, signal.SIGKILL)
                    p.wait(timeout=remaining())
            custody[label] = "joined"
        except (OSError, subprocess.SubprocessError) as exc:
            custody[label] = f"join unconfirmed: {exc}"
            receipt.setdefault("child_cleanup_errors", {})[label] = str(exc)
            if initiating_error is None:
                raise CleanupError(f"{label} join unconfirmed") from exc


def transfer(root, record, expected, hard_deadline):
    slot = root / f"slot-{record['index']:02d}"
    slot.mkdir()
    with topology(hard_deadline, record) as (sender,receiver):
        # Warm neighbor resolution consistently for every slot.
        output(*ns_user(sender, "/usr/bin/ping", "-n", "-c", 2, "-i", ".2", RECEIVER))
        record["initial_queues"] = queues(sender,receiver)
        deadline = time.monotonic() + remaining(SLOT_LIMIT)
        with until(deadline), contextlib.ExitStack() as children:
            s = process(sender, "sender", record["arm"], root, slot, expected)
            children.callback(stop, s, hard_deadline, record, "sender")
            wait_ready(slot/"ready", s, 10)
            r = process(receiver, "receiver", record["arm"], root, slot, expected)
            children.callback(stop, r, hard_deadline, record, "receiver")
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


def verified_sources(root, driver_sha, analyzer_sha):
    driver = pathlib.Path(__file__).resolve()
    if driver != root/"campaign.py" or sha(driver) != driver_sha:
        raise ValueError("executing campaign driver does not match registration")
    path = root/"analyze.py"
    source = path.read_bytes()
    if hashlib.sha256(source).hexdigest() != analyzer_sha:
        raise ValueError("campaign analyzer does not match registration")
    # Load the verified source bytes so Python's import path and bytecode
    # caches cannot silently select another implementation of check_wire.
    analyzer = types.ModuleType("ack645_verified_analysis")
    exec(compile(source, str(path), "exec"), analyzer.__dict__)
    return driver, analyzer


def dispatch(root, commit, binary_sha, driver_sha, analyzer_sha, expected):
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("candidate SHA")
    driver, analyzer = verified_sources(root, driver_sha, analyzer_sha)
    if sha(root/"transfer") != binary_sha or sha(root/"payload.bin") != expected:
        raise ValueError("registration digest mismatch")
    if os.geteuid() == 0 or root.stat().st_uid != os.getuid():
        raise RuntimeError("invoke as the unprivileged scratch owner")
    for name in ("key.pem", "cert.pem", "payload.bin", "transfer"):
        if not os.access(root/name, os.X_OK if name=="transfer" else os.R_OK):
            raise RuntimeError(f"fixture owner cannot access {name}")
    kernel = output("/usr/bin/uname", "-smr", timeout=10).strip()
    tc = output("/usr/sbin/tc", "-V", timeout=10).strip()
    path = root/"campaign.json"
    start = time.monotonic()
    hard_deadline = start + TIME_LIMIT
    work_deadline = hard_deadline - CLEANUP_RESERVE
    rec = dict(candidate=commit, binary=binary_sha, driver=driver_sha, analyzer=analyzer_sha,
               payload=expected, start_epoch=time.time(), kernel=kernel, tc=tc,
               ceiling_seconds=TIME_LIMIT, attempts=[], calibration_custody={})
    with path.open("x") as f:
        print(json.dumps(rec, indent=2), file=f)
    try:
        with until(work_deadline), topology(hard_deadline, rec["calibration_custody"]) as (sender,receiver):
            rec["calibration"] = calibration(sender,receiver,driver,hard_deadline,rec["calibration_custody"])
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
                if work_deadline-time.monotonic() < SLOT_LIMIT:
                    raise RuntimeError("insufficient remaining wall time")
                receipt = dict(index=len(rec["attempts"])+1, block=block, arm=arm, start_epoch=time.time())
                rec["attempts"].append(receipt)
                persist(path,rec)
                try:
                    with until(work_deadline):
                        transfer(root,receipt,expected,hard_deadline)
                except (OSError, RuntimeError, subprocess.SubprocessError, CleanupError) as e:
                    receipt["error"]=str(e)
                finally:
                    receipt["end_epoch"]=time.time()
                    persist(path,rec)
                if receipt.get("error") or receipt["sender_exit"] or receipt["receiver_exit"]:
                    raise RuntimeError("incomplete endpoint, retaining the charged slot")
                slot=root/f"slot-{receipt['index']:02d}"
                tx,rx=(json.loads((slot/name).read_text()) for name in ("sender.json","receiver.json"))
                if rx["SHA256"]!=expected or rx["Bytes"]!=2**30 or len(rx["ProbeNS"])!=64 or not analyzer.check_wire(tx,rx,arm):
                    raise RuntimeError("endpoint evidence mismatch, retaining the charged slot")
                if any(receipt["final_queues"][k]["drops"] for k in ("forward_delay","reverse_delay")):
                    raise RuntimeError("unexpected propagation storage loss")
    except BaseException as exc:
        rec["error"] = f"{type(exc).__name__}: {exc}"
        raise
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
        udp_rx(args[0],int(args[1]),pathlib.Path(args[2]))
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
