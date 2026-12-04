# Reno Conservative Slow Start experiment

[Issue #1699](https://github.com/GridCastIO/quicquic-go/issues/1699) tests whether giving Reno's delay detector a second chance recovers goodput when reverse ACK queueing starts after the handshake. The [stock baseline audit from PR #1697](../reno-reverse-handshake-1696/README.md) measured both reverse-load timings under the same forward cap. This experiment adds a forward-bottleneck control and compares two fresh binaries under matched conditions.

## Results

The candidate passed the post-handshake arm and failed the other three. It recovered **89.5%** of the paired five-second post-handshake deficit by the median, beyond the required half. Quiet and pre-handshake startup dropped forward packets. At the 10 Mbit/s forward cap, the candidate entered congestion avoidance after five rounds and preserved goodput, while forward p95 queueing rose by 604–609 ms per pair against the 10 ms allowance.

| Condition | Stock median 5 s / 60 s (Mb/s) | Candidate median 5 s / 60 s (Mb/s) | Paired rate ratios 5 s / 60 s | Verdict |
| --- | ---: | ---: | ---: | --- |
| Quiet reverse | 36.43 / 37.79 | 36.43 / 37.79 | 100.0% / 100.0% | Fail |
| Reverse load after handshake | 10.17 / 32.15 | 33.69 / 37.02 | 331.2% / 115.0% | Pass |
| Reverse load before handshake | 36.05 / 37.12 | 36.03 / 36.81 | 99.9% / 99.5% | Fail |
| 10 Mbit/s forward cap | 9.32 / 9.45 | 9.32 / 9.45 | 100.0% / 100.0% | Fail |

In the post-handshake runs, reverse probes sent just after bulk start had candidate medians of 94.8–95.4 ms. Reno entered the conservative phase around 142–143 ms. The RTT minimum fell below the entry baseline in eight successive conservative episodes per run, re-arming the detector each time. Each candidate eventually reached the five-round limit around 1.85–1.88 s, at a window of 1.68–1.72 MB. Forward queues absorbed the higher rate with zero startup drops. In the matched stock runs, first-five-second p95 forward queueing stayed below 1 ms.

Quiet and pre-handshake runs entered the conservative phase at much larger windows. They stayed in the phase until Reno responded to loss, at windows of 2.87–2.94 MB. The cap runs reached 10 Mbit/s with growing sampled backlog and no startup drops or STREAM retransmissions. The candidate stayed in the conservative phase until about 2.81 s and entered congestion avoidance with a window around 1.11 MB. The forward p95 queueing delay was 851–852 ms for the candidate and 242–248 ms for stock.

| Block | Condition | Stock 5 s / 60 s (Mb/s) | Candidate 5 s / 60 s (Mb/s) | Δ forward p95 (ms) | Forward drops stock / candidate | Retransmitting packets stock / candidate |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | Quiet reverse | 36.42 / 37.79 | 36.43 / 37.79 | +187.71 | 0 / 467 | 0 / 472 |
| 1 | Reverse load after handshake | 10.17 / 30.45 | 33.69 / 37.56 | +257.26 | 0 / 0 | 0 / 0 |
| 1 | Reverse load before handshake | 36.05 / 36.99 | 35.94 / 36.81 | +221.33 | 0 / 461 | 0 / 475 |
| 1 | 10 Mbit/s forward cap | 9.32 / 9.45 | 9.32 / 9.45 | +609.10 | 0 / 0 | 0 / 0 |
| 2 | Quiet reverse | 36.43 / 36.92 | 36.43 / 37.79 | +178.68 | 0 / 463 | 0 / 464 |
| 2 | Reverse load after handshake | 10.15 / 32.15 | 33.67 / 36.98 | +253.56 | 0 / 0 | 0 / 0 |
| 2 | Reverse load before handshake | 36.05 / 37.12 | 36.03 / 36.97 | +211.30 | 0 / 456 | 0 / 470 |
| 2 | 10 Mbit/s forward cap | 9.32 / 9.45 | 9.32 / 9.45 | +604.13 | 0 / 0 | 0 / 0 |
| 3 | Quiet reverse | 36.44 / 37.80 | 36.43 / 37.79 | +170.58 | 0 / 469 | 0 / 463 |
| 3 | Reverse load after handshake | 10.38 / 32.33 | 33.69 / 37.02 | +259.73 | 0 / 0 | 0 / 0 |
| 3 | Reverse load before handshake | 36.06 / 37.13 | 36.04 / 36.65 | +217.43 | 0 / 465 | 0 / 473 |
| 3 | 10 Mbit/s forward cap | 9.32 / 9.45 | 9.32 / 9.45 | +604.04 | 0 / 0 | 0 / 0 |

The [run ledger](results.json) gives receiver byte counts, probe coverage and delay in both directions, qdisc observations, retransmission counts, and phase transitions. The production recommendation is to retain stock Reno.

## Method

The candidate uses the existing HyStart delay detector. When it fires, Reno saves the detector's round minimum RTT and grows the window by one quarter of the normal slow-start increment on each growth-eligible packet ACK. The detector retains stock ACK processing for entry. During the conservative phase, only newly measured RTTs contribute to each round minimum. The trigger round counts as the first of at most five rounds. A lower sampled round minimum re-arms the detector and resumes normal slow start. On the fifth round a lower minimum takes precedence over expiry. Otherwise the sender sets the slow-start threshold to the current window and enters congestion avoidance. Loss or validated CE runs normal Reno recovery immediately. The candidate patch includes tests for growth, round boundaries, cached RTT, re-arming, loss, CE, and spurious-loss undo. It uses the Conservative Slow Start phase in [RFC 9406](https://www.rfc-editor.org/rfc/rfc9406.html#section-4.2) with the fork's current detector and QUIC ACK handling.

The two binaries share an endpoint and trace filter. Only the candidate binary applies [the experimental patch](candidate.patch). Both build from commit [`09312a51bd9bc4990c43540f264544bbeda8e731`](https://github.com/GridCastIO/quicquic-go/commit/09312a51bd9bc4990c43540f264544bbeda8e731). The audit lives under `docs/audits/` and production builds use stock Reno.

Each pair uses one Linux arm64 Lima guest, fresh namespaces and veth queues, real QUIC over UDP/TLS, and one bulk stream. Both endpoints select Reno. Netem adds 35 ms of propagation per direction. The reverse cap is 12 Mbit/s and its FIFO limit is 500 packets. The forward cap is 40 Mbit/s, or 10 Mbit/s in the forward-bottleneck arm, with a limit of 1,700 packets. The fixture disables ECN, segmentation and receive coalescing offloads, and path MTU discovery. CE is covered by the candidate sender tests. The before and after arms share the original load prefill and offered rate. The quiet and forward-bottleneck arms run with only QUIC and probes on the reverse path.

| Block | Pair order and first controller |
| --- | --- |
| 1 | Quiet stock, after candidate, before stock, forward candidate |
| 2 | After stock, forward stock, quiet candidate, before candidate |
| 3 | Before stock, quiet candidate, forward candidate, after stock |

All 24 scored transfers run for 60 seconds. The original candidate run in the second pre-handshake pair had no reverse probes sent in the first 100 ms after bulk start and could not confirm achieved queue exposure. Both original captures are archived. A single replacement pair ran with the same parameters and candidate-first order. The four smoke pairs measure the same first five seconds within seven-second transfers so probes sent near the cutoff can arrive before teardown. Initial five-second smokes ended capture too early for the cutoff check.

## Scoring

- The first bulk write sets time zero. The receiver counts payload bytes at 5 and 60 seconds. Compare the median of the three paired goodput ratios with the 95% threshold wherever the issue specifies it. For the after arm, compare the median of `candidate_after - stock_after - 0.5 × (stock_quiet - stock_after)` within each block with zero. The campaign also has to reproduce a positive median stock deficit.
- Load markers and send-time probe observations verify the arm before dial, during handshake, before bulk, and just after bulk starts. Require a startup probe in each direction within 100 ms of both endpoints of the five-second window and in each intervening second. The ledger keeps per-second samples and the largest gap. The calculation uses probe send times and nearest-rank p95 above the configured 35 ms propagation delay.
- Use fully bracketing qdisc polls to bound drops for the same five seconds. A missing probe or counter witness makes that run ineligible for the published comparison. The scored input is the complete set of qualified pairs listed above. The drop verdict uses both bounds when drops could fall on either side of a window boundary. Compare the candidate's forward drops with zero for the three reverse-load arms and with its stock pair at the 10 Mbit/s cap. For that cap, require 95% utilization in a one-second startup interval and rising sampled backlog in each run. Compare candidate-minus-stock startup p95 delay and retransmissions within each pair.
- Count retransmitted STREAM bytes by overlap with previously sent ranges, including when data is repacketized. Also count packets with those bytes. Sender loss declarations are a separate measurement. The traces identify conservative entry, each completed round, the reason for exit, and the regular Reno congestion-avoidance event. A persistent-delay exit needs five rounds and an elevated RTT sample in each full round. The ledger collapses repeated state events across application-limited intervals. The raw qlogs preserve those events. In a transition row, `congestion_window`, `min_rtt`, and `latest_rtt` are the preceding reported qlog measurements. They may come from different events. A candidate phase event's `cwnd_bytes` records the congestion window at the transition itself.
- The score uses the current five-second capture and receiver counts. The late reverse-probe replay enhancement in [issue #1698](https://github.com/GridCastIO/quicquic-go/issues/1698) covers the previous audit's full after-exit and final-second windows.

## Reproduce

Use Go 1.27.4 to build the Linux arm64 binaries in a scratch directory outside the checkout, as shown below. Run the campaign on Linux arm64 with Bash, Python 3.11 or later, iproute2, ethtool, and noninteractive sudo access for disposable network namespaces. The recorded guest was Ubuntu 24.04 with iproute2 6.1.0 and ethtool 6.7.

```sh
audit=docs/audits/reno-css-1699
scratch=$(mktemp -d)
bash "$audit/build.sh" "$scratch/build"
bash "$audit/campaign.sh" "$scratch/build/stock" "$scratch/build/candidate" "$scratch/smoke" smoke
PYTHONDONTWRITEBYTECODE=1 python3 "$audit/score.py" --smoke "$scratch/smoke"
bash "$audit/campaign.sh" "$scratch/build/stock" "$scratch/build/candidate" "$scratch/scored" campaign
PYTHONDONTWRITEBYTECODE=1 python3 "$audit/score.py" "$scratch/scored"
PYTHONDONTWRITEBYTECODE=1 python3 "$audit/test_score.py"
(cd "$scratch/build/candidate-src" && go test ./internal/congestion ./internal/ackhandler)
```

## Archived captures

The record commit is [`3e2159a2f71e47df83bc7329bd7f676c4740cbae`](https://github.com/GridCastIO/quicquic-go/commit/3e2159a2f71e47df83bc7329bd7f676c4740cbae). The original archive contains the scheduled campaign, both smoke sets, venue receipts, and the build manifest. It is 131,491,638 bytes and is stored in three parts. The replacement pair and its receipts occupy a separate 12,737,821-byte archive. The recovery bundle is at `/Volumes/data/archive/github/GridCastIO/quicquic-go/reno-css-1699/reno-css-1699.bundle`.

From the repository root, retrieve and verify both archives and reconstruct the scored input by selecting the qualified replacement pair for the second pre-handshake block.

```sh
(
    set -eu
    audit="$PWD/docs/audits/reno-css-1699"
    scratch=$(mktemp -d)
    ref=refs/records/codex/reno-css-1699
    git init --bare "$scratch/record.git"
    git -C "$scratch/record.git" fetch --no-tags https://github.com/GridCastIO/quicquic-go.git "$ref"
    test "$(git -C "$scratch/record.git" rev-parse FETCH_HEAD)" = 3e2159a2f71e47df83bc7329bd7f676c4740cbae
    cd "$scratch"
    git -C record.git archive FETCH_HEAD > record.tar
    tar -xf record.tar
    sha256sum -c SHA256SUMS
    cat reno-css-captures.part-* > reno-css-captures.tar.gz
    printf '%s  %s\n' fe248c5c7918e62da908253a2b7fd45c4acc74fad651a209e6553fcd4673f2d4 reno-css-captures.tar.gz | sha256sum -c -
    tar -xzf reno-css-captures.tar.gz
    printf '%s  %s\n' dcb58140753c2d932352809141d0ed56e1999ffed9414fc9324cb586903c0189 reno-css-retry.tar.gz | sha256sum -c -
    tar -xzf reno-css-retry.tar.gz
    mkdir qualified
    for run in scored/block-*; do
        name=${run##*/}
        case "$name" in block-2-before-*) run="retry/$name" ;; esac
        ln -s "$scratch/$run" "qualified/$name"
    done
    PYTHONDONTWRITEBYTECODE=1 python3 "$audit/score.py" qualified > results.json
    cmp results.json "$audit/results.json"
    RENO_CSS_SMOKE_DIR="$scratch/smoke-7s" PYTHONDONTWRITEBYTECODE=1 python3 "$audit/test_score.py"
)
```
