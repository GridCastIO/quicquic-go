#!/usr/bin/env bash
set -euo pipefail

if (( $# != 4 )) || [[ $4 != smoke && $4 != campaign ]]; then
    echo "usage: $0 STOCK_BINARY CANDIDATE_BINARY OUTPUT_DIR {smoke|campaign}" >&2
    exit 2
fi
audit=$(cd "$(dirname "$0")" && pwd)
stock=$(realpath "$1")
candidate=$(realpath "$2")
output=$(realpath -m "$3")
phase=$4
mkdir "$output"
cd "$output"
sha256sum "$stock" "$candidate" "$audit/run.sh" "$audit/campaign.sh" > checksums.txt
{
    uname -a
    tc -V
    ip -V
    ethtool --version
    python3 --version
    date -Iseconds
    uptime
    cat /proc/stat
} > guest.txt

run_pair() {
    local block=$1 arm=$2 first=$3 duration=$4
    local mode=$arm forward=40 binary label
    if [[ $arm == forward ]]; then
        mode=quiet
        forward=10
    fi
    local order=(stock candidate)
    if [[ $first == candidate ]]; then order=(candidate stock); fi
    for label in "${order[@]}"; do
        if [[ $label == stock ]]; then binary=$stock; else binary=$candidate; fi
        local run_dir="block-$block-$arm-$label"
        printf '%s\t%s\n' "$(date -Iseconds)" "$run_dir" | tee -a starts.tsv
        sudo -n bash "$audit/run.sh" "$binary" "$run_dir" "$mode" "$duration" "$forward"
        printf '%s\t%s\n' "$(date -Iseconds)" "$run_dir" | tee -a finishes.tsv
    done
}

if [[ $phase == smoke ]]; then
    run_pair 0 quiet stock 7s
    run_pair 0 after candidate 7s
    run_pair 0 before stock 7s
    run_pair 0 forward candidate 7s
else
    run_pair 1 quiet stock 60s
    run_pair 1 after candidate 60s
    run_pair 1 before stock 60s
    run_pair 1 forward candidate 60s
    run_pair 2 after stock 60s
    run_pair 2 forward stock 60s
    run_pair 2 quiet candidate 60s
    run_pair 2 before candidate 60s
    run_pair 3 before stock 60s
    run_pair 3 quiet candidate 60s
    run_pair 3 forward candidate 60s
    run_pair 3 after stock 60s
fi
date -Iseconds >> guest.txt
uptime >> guest.txt
cat /proc/stat >> guest.txt
