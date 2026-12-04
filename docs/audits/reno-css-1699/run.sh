#!/usr/bin/env bash
set -euo pipefail

if (( $# != 5 )) || [[ $3 != quiet && $3 != after && $3 != before ]]; then
    echo "usage: sudo $0 BINARY OUTPUT_DIR {quiet|after|before} DURATION FORWARD_MBIT" >&2
    exit 2
fi
binary=$(realpath "$1")
output=$(realpath -m "$2")
mode=$3
duration=$4
forward_mbit=$5
if [[ $forward_mbit != 40 && $forward_mbit != 10 ]]; then
    echo "forward rate must be 40 or 10 Mbit/s" >&2
    exit 2
fi
if [[ $forward_mbit == 10 && $mode != quiet ]]; then
    echo "forward bottleneck requires a quiet reverse path" >&2
    exit 2
fi
mkdir "$output"
cd "$output"

server_ns="reno-server-$$"
client_ns="reno-client-$$"
server_created=
client_created=
server_pid=
sampler_pid=
cleanup() {
    if [[ -n $sampler_pid ]]; then
        kill "$sampler_pid" 2>/dev/null || true
        wait "$sampler_pid" 2>/dev/null || true
    fi
    if [[ -n $server_pid ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    if [[ -n $client_created ]]; then ip netns del "$client_ns"; fi
    if [[ -n $server_created ]]; then ip netns del "$server_ns"; fi
}
trap cleanup EXIT
ip netns add "$server_ns"
server_created=1
ip netns add "$client_ns"
client_created=1
ip -n "$server_ns" link add veth-server type veth peer name veth-client netns "$client_ns"

configure() {
    local ns=$1 iface=$2 addr=$3 rate=$4 limit=$5
    ip -n "$ns" address add "$addr/30" dev "$iface"
    ip -n "$ns" link set lo up
    ip -n "$ns" link set "$iface" up
    ip netns exec "$ns" ethtool -K "$iface" gro off gso off tso off
    ip netns exec "$ns" tc qdisc add dev "$iface" root netem limit "$limit" delay 35ms rate "$rate"
    ip netns exec "$ns" tc -j -d qdisc show dev "$iface"
}
configure "$server_ns" veth-server 198.18.0.1 "${forward_mbit}mbit" 1700 > forward.config
configure "$client_ns" veth-client 198.18.0.2 12mbit 500 > reverse.config
printf '%s\n' "$mode" > mode.txt
printf '%s\n' "$forward_mbit" > forward-mbit.txt

sampler_finish=endpoints-finished
python3 -u - "$server_ns" "$client_ns" "$sampler_finish" > queues.jsonl <<'PY' &
import json
from pathlib import Path
import subprocess
import sys
import time

completion_signal = Path(sys.argv[3])
while True:
    # A signal arriving during a pair is handled before the next pair.
    final_pair = completion_signal.exists()
    for direction, netns, link in [
        ("forward", sys.argv[1], "veth-server"),
        ("reverse", sys.argv[2], "veth-client"),
    ]:
        started = time.time_ns()
        output = subprocess.check_output(["ip", "netns", "exec", netns, "tc", "-j", "-s", "qdisc", "show", "dev", link])
        finished = time.time_ns()
        queue, = (q for q in json.loads(output) if q["kind"] == "netem")
        print(json.dumps({"direction": direction, "started": started, "finished": finished, "queue": queue}))
    if final_pair:
        break
    time.sleep(0.05)
PY
sampler_pid=$!

export QUIC_GO_DISABLE_ECN=true QUIC_GO_DISABLE_GSO=true
ip netns exec "$server_ns" "$binary" -role server -duration "$duration" > server.log 2>&1 &
server_pid=$!
for (( attempt=0; attempt<100; attempt++ )); do
    if grep -qx ready server.log; then break; fi
    kill -0 "$server_pid"
    sleep 0.05
done
grep -qx ready server.log
ip netns exec "$client_ns" "$binary" -role client -duration "$duration" -mode "$mode" > client.log 2>&1
wait "$server_pid"
server_pid=
test -s server.sqlog

# Keep the namespaces alive until the sampler completes both final polls.
: > "$sampler_finish"
sampler_status=0
wait "$sampler_pid" || sampler_status=$?
sampler_pid=
if (( sampler_status != 0 )); then
    echo "qdisc sampler failed" >&2
    exit "$sampler_status"
fi
