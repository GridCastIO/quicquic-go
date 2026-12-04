#!/usr/bin/env bash
set -euo pipefail

if (( $# != 4 )) || [[ $3 != quiet && $3 != loaded ]]; then
    echo "usage: sudo $0 BINARY OUTPUT_DIR {quiet|loaded} DURATION" >&2
    exit 2
fi
binary=$(realpath "$1")
output=$(realpath -m "$2")
mode=$3
duration=$4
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
configure "$server_ns" veth-server 198.18.0.1 40mbit 1700 > forward.config
configure "$client_ns" veth-client 198.18.0.2 12mbit 500 > reverse.config
printf '%s\n' "$mode" > mode.txt

python3 -u - "$server_ns" "$client_ns" > queues.jsonl <<'PY' &
import json
import subprocess
import sys
import time

while True:
    for direction, netns, link in [
        ("forward", sys.argv[1], "veth-server"),
        ("reverse", sys.argv[2], "veth-client"),
    ]:
        started = time.time_ns()
        output = subprocess.check_output(["ip", "netns", "exec", netns, "tc", "-j", "-s", "qdisc", "show", "dev", link])
        finished = time.time_ns()
        queue, = (q for q in json.loads(output) if q["kind"] == "netem")
        print(json.dumps({"direction": direction, "started": started, "finished": finished, "queue": queue}))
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
load=()
if [[ $mode == loaded ]]; then load=(-load); fi
ip netns exec "$client_ns" "$binary" -role client -duration "$duration" "${load[@]}" > client.log 2>&1
wait "$server_pid"
server_pid=
kill -0 "$sampler_pid"
test -s server.sqlog
