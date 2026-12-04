# Reno slow start under reverse-path ACK queueing

[Issue #1637](https://github.com/GridCastIO/quicquic-go/issues/1637) asks whether reverse-path queueing can end Reno's Hybrid Slow Start while the forward path still has capacity. [Upstream issue #6360](https://github.com/quic-go/quic-go/issues/6360) observed the effect with a simultaneous QUIC upload.

## Results

Reverse-path queueing reproduced premature slow-start exit in all three pairs. The loaded sender left slow start at 142–146 ms with a 58.9–61.4 kB congestion window. On the quiet reverse path, it left at 481–507 ms with a 1.17–1.40 MB window. There were no sender loss declarations through the exit ACK or Linux queue drops in the measured startup interval.

Median goodput fell from **36.43 to 10.19 Mb/s over the first five seconds** and from **37.79 to 32.59 Mb/s over 60 seconds**. The paired reductions were 71.2–72.2% and 12.2–14.6%, respectively.

| Pair | Arm | Exit (ms) | cwnd at exit (B) | Sampled delivered at exit (B) | Min / latest RTT (ms) | 5 s goodput (Mb/s) | 60 s goodput (Mb/s) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | quiet | 505.8 | 1,386,240 | 1,444,294 | 70.4 / 141.4 | 36.43 | 37.79 |
| 1 | loaded | 142.1 | 58,880 | 40,177 | 72.1 / 130.6 | 10.19 | 32.59 |
| 2 | quiet | 506.9 | 1,395,200 | 1,445,549 | 70.4 / 142.2 | 36.44 | 37.80 |
| 2 | loaded | 143.8 | 58,880 | 40,177 | 74.0 / 131.2 | 10.13 | 32.28 |
| 3 | quiet | 480.7 | 1,169,920 | 1,194,700 | 70.7 / 98.1 | 36.31 | 37.78 |
| 3 | loaded | 146.3 | 61,440 | 27,627 | 72.0 / 130.6 | 10.44 | 33.18 |

Per-pair differences below use the loaded arm minus the quiet arm.

| Pair | 5 s goodput change (Mb/s) | 60 s goodput change (Mb/s) |
| ---: | ---: | ---: |
| 1 | -26.25 | -5.21 |
| 2 | -26.31 | -5.51 |
| 3 | -25.86 | -4.60 |

| Pair | Arm | Forward startup probe (ms) | Reverse startup probe (ms) | Forward rate near first second (Mb/s) | Reverse probe in final second (ms) |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | quiet | 35.5 | 35.1 | 33.14 | 35.1 |
| 1 | loaded | 35.1 | 96.8 | 5.47 | 138.7 |
| 2 | quiet | 35.4 | 35.1 | 33.68 | 35.1 |
| 2 | loaded | 35.3 | 97.2 | 5.50 | 134.5 |
| 3 | quiet | 37.2 | 35.7 | 32.63 | 35.1 |
| 3 | loaded | 35.1 | 96.2 | 5.70 | 120.6 |

The loaded forward probes stayed near the configured 35 ms while the reverse probes showed queueing. The loaded forward egress rate was well below 40 Mb/s around the first second, and its congestion window at exit was well below the unloaded forward bandwidth-delay product. In the quiet arm, the forward queue grew as the transfer approached the shaper capacity. The reverse queue's delay varied later in the loaded runs, so the 60-second goodput covers the whole schedule, including periods when the queue drained. Grouping server-side reverse probe arrivals into 100 ms buckets aligned to bulk start, median reverse probe delay stayed strictly above 45 ms for the first 0.7 s in all loaded runs. It later stayed above that threshold through the end of each run, starting at 18.3, 18.8, and 33.7 s, respectively. The threshold is 10 ms above configured propagation delay.

**Decision.** Investigate a controller change in a follow-up. Compare a candidate with stock Reno under both reverse-path queueing and a real forward bottleneck. Include a same-connection QUIC upload to compare with the upstream workload and check whether the candidate preserves slow-start behavior when the forward bottleneck fills.

The [run ledger](results.json) includes RTTs, per-run byte totals, sample times, drop counts, and exit classification. Rates in the tables and headline are rounded directly from the receiver counts. The frozen qlog summarizer converts the wall-clock reference through microsecond-resolution and floating-point timestamps, which introduces about 1 µs of uncertainty in the bulk-relative exit times.

## Experiment

The test used real UDP/TLS and a single QUIC stream from server to client. Both endpoints explicitly selected Reno, verified the live connection's controller, and used 32 MiB stream and 64 MiB connection receive windows. Path MTU discovery, ECN, and segmentation/coalescing offloads were disabled. Both directions used a FIFO with 35 ms propagation delay. The forward rate was 40 Mbit/s with a 1,700-packet queue, and the reverse rate was 12 Mbit/s with a 500-packet queue. The nominal unloaded forward bandwidth-delay product was 350,000 bytes before accounting for headers.

The loaded arm preloaded the reverse FIFO with 100 UDP packets of 1,200 bytes after the client handshake and then offered 1,100 packets per second until the end of the transfer. The client waited 100 ms after the preload before requesting bulk data. The quiet arm used the same startup waits without the cross traffic. The reverse load was independent of QUIC and used the same egress FIFO as the ACKs. A probe in each direction every 20 ms measured sender-to-receiver time on the guest clock.

Each pair used fresh connections. The run order was quiet/loaded, loaded/quiet, quiet/loaded. In the five-second smoke runs, startup reverse probe medians were 35.2 ms quiet and 97.5 ms loaded. Forward startup probe medians were 37.0 and 35.3 ms, respectively, and the receiver delivered payload in both arms. The smoke runs are excluded from the three 60-second pairs. The venue was an Ubuntu 24.04 Linux arm64 Lima guest on the same host for every run.

## Reading the evidence

- Transfer time starts at the server's first application write. Receiver goodput counts stream payload bytes after the start header. The receiver reports totals at five and 60 seconds. Delivered bytes at exit are the last receiver sample at or before the exit, sampled approximately every 20 ms while data arrives.
- The server captures selected production qlog events. The first congestion-avoidance or recovery event gives the first exit. The last emitted congestion window before the transition is the window at entry into that event. For a delay-triggered exit, the RTT update is recorded after the transition, before the matching received-packet event. The raw qlog confirmed that the next packet event contained an ACK for each exit. The ledger reports losses before the transition and losses between the transition and packet event in separate fields. A negative exit offset identifies a pre-bulk transition and leaves that run inconclusive for the bulk-triggered claim.
- Startup probe medians include samples from the first bulk write through 100 ms after exit. The corresponding drop count is the first cumulative counter sampled after that interval. A zero count therefore also covers the exit itself. The first-second forward rate comes from the difference in forward qdisc byte counters at the first forward qdisc samples whose `started` timestamps are at or after bulk start and bulk start plus one second. Divide the byte-counter difference by the interval between those `started` timestamps. The late probe median covers the final second and shows whether the original reverse queue persisted.
- The Linux guest's qdisc counts bytes and drops at the configured queues. The receiver measures delivered application payload. The reported Mb/s uses decimal units. The six cases estimate the effect for these controls and this load schedule. The forward queue's final-second probe medians were 264–303 ms in the quiet arm and 35–41 ms in the loaded arm. The raw evidence includes both traces and per-direction counters for the entire transfer.

## Reproduce

Run from the repository root on Linux with Go 1.27.4, Bash, Python 3, iproute2, ethtool, and permission to create disposable network namespaces. Use a scratch directory. The shapers apply only to veth interfaces inside the two namespaces.

```sh
audit=docs/audits/reno-reverse-queue-1637
scratch=$(mktemp -d)
go build -o "$scratch/reno-queue" "./$audit/main.go"
sudo bash "$audit/run.sh" "$scratch/reno-queue" "$scratch/smoke-quiet" quiet 5s
sudo bash "$audit/run.sh" "$scratch/reno-queue" "$scratch/smoke-loaded" loaded 5s
python3 "$audit/summarize.py" "$scratch/smoke-quiet" "$scratch/smoke-loaded"
for run in 01-quiet 02-loaded 03-loaded 04-quiet 05-quiet 06-loaded; do
    sudo bash "$audit/run.sh" "$scratch/reno-queue" "$scratch/$run" "${run#*-}" 60s
done
python3 "$audit/summarize.py" "$scratch"/0*
```

## Archived captures

The tested production source is [commit `4492c2a606509b8a07a26d74207241958c1b9c0d`](https://github.com/GridCastIO/quicquic-go/commit/4492c2a606509b8a07a26d74207241958c1b9c0d). The driver was cross-compiled with Go 1.27.4 for Linux arm64. The archive contains the six original runs, including qlog, endpoint logs, qdisc configuration and counters, plus the build and guest receipts. The artifact is 32,831,658 bytes. The recovery bundle is retained at `/Volumes/data/archive/github/GridCastIO/quicquic-go/reno-ack-queue-1637/reno-ack-queue-1637.bundle`.

The archive is pinned to [record commit `f18a61a87c7b1b21b66b08a0b70a40e308fe8374`](https://github.com/GridCastIO/quicquic-go/commit/f18a61a87c7b1b21b66b08a0b70a40e308fe8374). Fetch the capture through the record ref from any Git checkout. A fresh full clone verified the artifact digest and that the record commit was unreachable from branches and tags.

```sh
git fetch --no-tags https://github.com/GridCastIO/quicquic-go.git refs/records/codex/reno-ack-queue-1637
test "$(git rev-parse FETCH_HEAD)" = f18a61a87c7b1b21b66b08a0b70a40e308fe8374
git show FETCH_HEAD:reno-reverse-queue-captures.tar.gz > reno-reverse-queue-captures.tar.gz
printf '%s  %s\n' b94e6b859cb2ae034a46d189b8da881f9744ecc42647840409eabaa26b978660 reno-reverse-queue-captures.tar.gz | sha256sum -c
```
