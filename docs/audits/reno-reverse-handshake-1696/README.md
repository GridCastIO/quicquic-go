# Reno slow start with a standing reverse queue at handshake

[Issue #1696](https://github.com/GridCastIO/quicquic-go/issues/1696) compares stock Reno with a quiet reverse path, queueing introduced after the handshake, and queueing present before the handshake. The [prior audit for issue #1637 and PR #1695](../reno-reverse-queue-1637/README.md) supplies the matched forward path and reverse load. This follow-up measures the sender's initial minimum RTT as well as slow-start behavior.

## Results

A reverse queue present at dial raised the median pre-bulk minimum RTT from **72.5 to 122.2 ms**. When the queue arrived after handshake, Reno entered congestion avoidance at **142–143 ms** with a 58,880-byte congestion window in each run. With a queue already present at dial, Reno exited at **531–544 ms** with 1.23–1.26 MB, close to the quiet arm's 505–508 ms and 1.38–1.40 MB. All times are relative to the first bulk write.

| Median across three runs | Quiet | Queue after handshake | Queue before handshake |
| --- | ---: | ---: | ---: |
| Pre-bulk minimum RTT (ms) | 72.468 | 72.348 | 122.244 |
| Exit (ms) | 507.096 | 142.143 | 535.705 |
| Congestion window at exit (B) | 1,393,920 | 58,880 | 1,240,320 |
| First 5 s goodput (Mb/s) | 36.434 | 10.133 | 36.040 |
| Full 60 s goodput (Mb/s) | 37.795 | 32.288 | 37.376 |

| Run | First / pre-bulk minimum RTT (ms) | Exit (ms) | Congestion window at exit (B) | Min / latest RTT at exit (ms) | 5 s / 60 s goodput (Mb/s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 01 quiet | 72.5 / 72.5 | 505.4 | 1,383,680 | 70.4 / 140.8 | 36.43 / 37.79 |
| 02 after | 71.8 / 71.8 | 142.1 | 58,880 | 71.8 / 130.7 | 10.18 / 32.63 |
| 03 before | 126.6 / 126.6 | 543.8 | 1,227,520 | 74.3 / 123.0 | 35.95 / 37.13 |
| 04 after | 73.9 / 73.9 | 143.0 | 58,880 | 73.9 / 130.6 | 10.13 / 32.29 |
| 05 before | 122.3 / 122.2 | 530.6 | 1,240,320 | 71.2 / 124.8 | 36.04 / 37.38 |
| 06 quiet | 72.5 / 72.5 | 507.5 | 1,393,920 | 70.3 / 142.1 | 36.43 / 37.79 |
| 07 before | 121.7 / 121.7 | 535.7 | 1,263,360 | 72.1 / 127.1 | 36.04 / 37.61 |
| 08 quiet | 72.8 / 72.8 | 507.1 | 1,396,480 | 70.3 / 142.2 | 36.44 / 37.79 |
| 09 after | 72.4 / 72.3 | 142.1 | 58,880 | 72.3 / 130.6 | 10.13 / 29.31 |

| Block | Arm minus quiet | Δ pre-bulk min RTT (ms) | Δ exit (ms) | Δ forward probe through exit (ms) | Δ forward rate near first second (Mb/s) | Δ 5 s / 60 s goodput (Mb/s) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | after | −0.7 | −363.2 | −0.9 | −27.81 | −26.26 / −5.17 |
| 1 | before | +54.1 | +38.4 | −0.6 | −3.25 | −0.49 / −0.66 |
| 2 | after | +1.5 | −364.5 | −0.7 | −27.84 | −26.30 / −5.51 |
| 2 | before | +49.8 | +23.1 | −0.6 | −2.41 | −0.39 / −0.42 |
| 3 | after | −0.5 | −365.0 | −1.1 | −28.36 | −26.31 / −8.48 |
| 3 | before | +48.8 | +28.6 | −1.2 | −2.76 | −0.40 / −0.18 |

The post-handshake queue was still pronounced at bulk start, with reverse probe medians of 94.9–95.4 ms. The preloaded queue produced 107.1–112.9 ms before dial and 86.6–91.5 ms during handshake. At bulk start it had drained to 53.2–56.2 ms, with all five probes per run still above 45 ms. Through exit, the reverse probe medians were 35.1 ms in the quiet arm, 94.1–94.2 ms in the post-handshake arm, and 38.7–42.5 ms in the preloaded arm. After exit, they were 35.1 ms, 44.8–79.4 ms, and 95.6–156.2 ms, respectively. Only 8–11 of 27 through-exit reverse probes per preloaded run exceeded 45 ms, and the sender's minimum RTT had returned to 71.2–74.3 ms by exit. The quiet-like exit timing in this arm occurred while the reverse queue was draining and the initial RTT baseline was falling. At the end of the transfer, the preloaded reverse-path medians were 153.6–161.9 ms. Between 86.6% and 97.8% of received reverse probes over those transfers exceeded 45 ms.

The server logged all nine first exits as congestion avoidance, with an ACK in the following packet record. Sender loss declarations through that ACK and both qdisc drop counters through the startup window were zero for every run. Post-handshake-load forward probes stayed near 35 ms through startup. Forward egress measured 3.0–3.2 Mb/s on the available pre-exit qdisc intervals and 5.5–5.6 Mb/s around the first second against the configured 40 Mb/s. Quiet startup measured 24.8–26.2 Mb/s before exit and 33.4–33.8 Mb/s around the first second. Preloaded startup measured 19.3–21.3 and 30.1–31.1 Mb/s over those intervals, respectively. The forward qdisc recorded zero drops through the last sample in all runs, so the within-block forward drop differences were zero both at startup and at the end. In the preloaded arms, the reverse qdisc later recorded 249–479 drops.

Run 09 after had receiver progress gaps of 1.06, 1.17, and 1.22 s beginning about 10.4, 32.2, and 35.3 s into the transfer. They overlapped gaps in reverse probe sends and forward qdisc polling. That run received 2,791 reverse probes during the transfer, compared with 3,000 in each of the other after runs. The gaps occurred after both the slow-start exit and the five-second goodput cutoff. The measured 29.31 Mb/s stands, and the 44.8 ms after-exit median describes the probes received. The cause of the gaps and their effect on the 60-second result remain unresolved. The after-arm median of 32.288 Mb/s comes from run 04.

The [run ledger](results.json) includes per-phase probe counts and ranges, exact byte counts, timing and counter samples, and later sender loss declarations. All nine 60-second runs qualified on the first attempt. The three initial 5-second smokes are archived separately from the comparison. The [supplemental 5-second before-arm smoke](#final-poll-smoke) verified both final qdisc polls after endpoint completion.

**Follow-up.** Compare a candidate controller with stock Reno under both reverse queue schedules and a deliberate forward bottleneck. This keeps the early-exit regression case and the standing-queue case in the evaluation while providing a control for a full forward queue.

## Experiment

Every run used real UDP/TLS and one bulk QUIC stream from server to client. Both endpoints selected and checked Reno, with a 32 MiB receive window per stream and 64 MiB per connection. Path MTU discovery, ECN, and segmentation and receive coalescing offloads were disabled. Separate network namespaces on one Ubuntu 24.04 Linux arm64 Lima guest shared a veth link and the guest clock. The forward veth egress used a netem FIFO with 40 Mbit/s capacity and a 1,700-packet limit. The reverse egress used 12 Mbit/s and a 500-packet limit. Each direction had 35 ms of propagation delay.

The client gave both endpoints 200 ms to send probes before dialing, waited 150 ms after its handshake completed, then waited another 100 ms before requesting bulk data. The quiet arm used only probes and QUIC. In the before arm, the client started reverse cross traffic at the start of the 200 ms wait. In the after arm, it started cross traffic after the 150 ms wait. The load prefilled the reverse FIFO with 100 UDP payloads of 1,200 bytes, then offered 1,100 such packets per second through the transfer. The reverse probes, cross traffic, and QUIC ACKs used the same egress FIFO.

Each run started fresh endpoints and queues. One 5-second smoke per arm checked the venue and capture. The 60-second runs used the following counterbalanced blocks.

| Block | First | Second | Third |
| ---: | --- | --- | --- |
| 1 | quiet | after | before |
| 2 | after | before | quiet |
| 3 | before | quiet | after |

## Reading the evidence

- **Reverse-path exposure.** Probes carry a send timestamp and record their one-way delay on receipt. Phase selection uses send time. Before dial covers the preceding 200 ms and requires arrival before dial. Handshake covers dial through the later of client handshake completion and server acceptance. Before bulk and bulk start are the 100 ms on either side of the server's first write. Each phase needs at least two probes. The threshold for a queued phase is an unrounded median above 45 ms, which is 10 ms of excess over configured propagation. Load-onset markers and the phase measurements both have to agree with the assigned arm. Probe summaries split at exit, with additional whole-transfer and final-second summaries. The through-exit interval excludes the exit timestamp and the after-exit interval starts there.
- **RTT and slow start.** Server qlog emits measured minimum RTT as it changes. The first measurement and last value before bulk describe the initial baseline. The first congestion-avoidance or recovery event identifies the first exit. The last congestion window emitted before that event describes the window at entry. The ledger preserves the most recent RTT values before the transition. For congestion avoidance, the nearest following packet event is checked for an ACK. When it contains an ACK, the ledger includes RTT field updates and cumulative sender loss declarations through that packet. Recovery can begin on a loss timer and keeps the pre-event RTT values with ACK attribution unset. The sender trace must have nondecreasing timestamps and contain the receiver's normal application close at or after the measurement deadline. A pre-bulk exit has a negative offset. An absent exit is recorded as a null result. Delivered bytes at exit are the last receiver sample at or before the event.
- **Goodput and forward path.** The receiver counts payload after the start header, using five seconds and the full 60 seconds from the first sender write. Rates use decimal units. Startup probes cover the period from bulk start through 100 ms past exit, or the first 100 ms for a pre-bulk or absent exit. Startup drop counters come from the first samples started after that window. Forward rate near the first second uses the forward qdisc byte-counter difference between the first samples started at or after bulk start and bulk start plus one second. Capture validation requires forward probes through the observed bulk exit, or in the first 100 ms of bulk for a pre-bulk or unobserved exit. The first-second rate requires polls in the first 100 ms after bulk start and after bulk start plus one second. Final drop coverage requires a poll at or after the deadline in both directions. In new runs the sampler records both final polls after successful endpoint completion, before namespace cleanup. The ledger also reports a rate from samples fully observed before exit when the polling cadence permits. Probe delay, loss declarations, and drop counts help distinguish spare forward capacity from a filled forward queue.
- **Scope of inference.** The load begins at different times in the two queueing arms, so queue age and achieved delay at bulk start can differ. The experiment compares the measured schedules. A genuine forward-bottleneck control belongs in the subsequent controller evaluation.

## Reproduce

Run from the repository root on Linux with Go 1.27.4, Bash, Python 3.11 or later, iproute2, ethtool, and permission to create disposable network namespaces. Use a scratch directory. The shapers apply to veth interfaces inside the two namespaces.

```sh
(
    set -e
    audit=docs/audits/reno-reverse-handshake-1696
    scratch=$(mktemp -d)
    go build -o "$scratch/reno-handshake" "./$audit/main.go"
    for arm in quiet after before; do
        sudo bash "$audit/run.sh" "$scratch/reno-handshake" "$scratch/smoke-$arm" "$arm" 5s
    done
    python3 "$audit/summarize.py" "$scratch"/smoke-quiet "$scratch"/smoke-after "$scratch"/smoke-before
    for run in 01-quiet 02-after 03-before 04-after 05-before 06-quiet 07-before 08-quiet 09-after; do
        sudo bash "$audit/run.sh" "$scratch/reno-handshake" "$scratch/$run" "${run#*-}" 60s
    done
    python3 "$audit/summarize.py" "$scratch"/0*
)
```

## Archived captures

The tested production source is [commit `370dbb7d5649a516e7142afcda474b2bfc5bcad1`](https://github.com/GridCastIO/quicquic-go/commit/370dbb7d5649a516e7142afcda474b2bfc5bcad1). The archive contains the nine comparison runs under `campaign/`, the three short runs under `smokes/`, and the build, guest, and run receipts. The raw packet events are QUIC qlog. Both endpoints and both qdiscs supplied logs for each run. The archive is 51,058,781 bytes. The archive's `smokes/results.json` was produced with the summarizer at [opening-draft commit `87307944a36e1a295a338e1fce7420138d5d215c`](https://github.com/GridCastIO/quicquic-go/commit/87307944a36e1a295a338e1fce7420138d5d215c), which its postprocessing manifest identifies by checksum. Use the checked-in summarizer to replay those raw smokes in the current format and reproduce the comparison ledger.

The record is pinned to [commit `a9cffe0f6e046c13253142beeca02cda78363c94`](https://github.com/GridCastIO/quicquic-go/commit/a9cffe0f6e046c13253142beeca02cda78363c94). The recovery bundle is at `/Volumes/data/archive/github/GridCastIO/quicquic-go/reno-handshake-1696/reno-handshake-1696.bundle`.

```sh
git fetch --no-tags https://github.com/GridCastIO/quicquic-go.git refs/records/codex/reno-handshake-1696
test "$(git rev-parse FETCH_HEAD)" = a9cffe0f6e046c13253142beeca02cda78363c94
git show FETCH_HEAD:reno-handshake-captures.tar.gz > reno-handshake-captures.tar.gz
printf '%s  %s\n' db104f190b23b4d0089a151d744299be306e7e4aa7bb71fcdcd1e3b1b0f0aac5 reno-handshake-captures.tar.gz | sha256sum -c
```

### Final-poll smoke

The supplemental before-arm smoke is pinned separately at [record `3640e01612790b55f0a7df28dccbc651231a1d1b`](https://github.com/GridCastIO/quicquic-go/commit/3640e01612790b55f0a7df28dccbc651231a1d1b). The 307,704-byte archive includes the raw capture, guest receipt, timing receipt, and smoke ledger. The recovery bundle is at `/Volumes/data/archive/github/GridCastIO/quicquic-go/reno-handshake-1696/reno-handshake-1696-handoff-smoke.bundle`. The final forward and reverse polls started 45.893 ms and 49.549 ms after the endpoint completion marker, respectively.

```sh
git fetch --no-tags https://github.com/GridCastIO/quicquic-go.git refs/records/codex/reno-handshake-1696-handoff-smoke
test "$(git rev-parse FETCH_HEAD)" = 3640e01612790b55f0a7df28dccbc651231a1d1b
git show FETCH_HEAD:reno-handshake-handoff-smoke.tar.gz > reno-handshake-handoff-smoke.tar.gz
printf '%s  %s\n' 90fbe9ca39210c1913f605eac7e686328f7fccabab1af1f76b18bc68920c935a reno-handshake-handoff-smoke.tar.gz | sha256sum -c
```
