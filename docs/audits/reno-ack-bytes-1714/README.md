# Reno acknowledged-byte growth measurements for issue #1714

[Issue #1714](https://github.com/GridCastIO/quicquic-go/issues/1714) corrects two sources of early congestion-window growth with short packets. Stock Reno adds the maximum datagram size for each acknowledged packet in slow start and counts packets in congestion avoidance. The candidate credits acknowledged bytes in both phases.

## Six matched pairs

Each row shows baseline → candidate. Goodput counts application payload bytes returned to the receiver, measured from the start of application traffic. Window columns use the last sender qlog window sample at or before the stated elapsed time.

| Workload | Pair | First run | 1 s DATAGRAM / STREAM Mbit/s | 10 s DATAGRAM / STREAM Mbit/s | Window at 1 s / 10 s, KiB | Peak window, KiB |
| --- | ---: | --- | --- | --- | --- | --- |
| datagram | 1 | Baseline | 15.12/0.00 → 14.96/0.00 | 15.72/0.00 → 15.75/0.00 | 113.77/138.78 → 105.59/123.79 | 1269.14 → 286.67 |
| datagram | 2 | Candidate | 15.12/0.00 → 14.99/0.00 | 15.78/0.00 → 15.77/0.00 | 114.18/110.25 → 107.68/128.89 | 1276.17 → 285.92 |
| datagram | 3 | Baseline | 15.12/0.00 → 14.98/0.00 | 15.78/0.00 → 15.77/0.00 | 113.64/145.40 → 107.51/129.78 | 1266.80 → 285.43 |
| mixed | 1 | Baseline | 10.23/6.15 → 9.21/7.24 | 9.91/7.34 → 9.65/7.62 | 115.07/116.02 → 107.51/120.40 | 1075.78 → 285.43 |
| mixed | 2 | Candidate | 9.76/6.70 → 9.21/7.23 | 9.72/7.59 → 9.51/7.84 | 114.34/128.91 → 108.08/132.80 | 1037.11 → 284.69 |
| mixed | 3 | Baseline | 9.81/6.70 → 9.27/7.10 | 10.07/6.98 → 10.27/6.08 | 116.06/126.20 → 109.24/112.52 | 1039.45 → 287.04 |

The candidate reduced peak window in all six pairs. Short-DATAGRAM ten-second goodput stayed within 0.03 Mbit/s per pair. The mixed workload varied by pair and frame type, including a STREAM goodput decrease in pair 3. Across the three mixed pairs, total ten-second goodput was 17.25 → 17.27, 17.31 → 17.35, and 17.05 → 16.35 Mbit/s. That spread supports reporting the paired observations without a general throughput claim.

## Test conditions

The same fixture runs two real QUIC endpoints in-process over the repository's simulated packet network with Go 1.27.4 on darwin/arm64. The one-way propagation delay is 20 ms in each direction. Forward UDP payload bytes are serialized at 20 Mbit/s with a queue that discards packets requiring more than 20 ms to finish serialization. The reverse direction carries ACKs with the propagation delay. Both endpoints use Reno, a configured packet size of 1,200 bytes, and PMTU discovery disabled for the measurements. The controller tests cover PMTU growth separately.

The sender keeps the 100-byte DATAGRAM producer backlogged. The mixed workload also offers up to 1,000 STREAM bytes per millisecond tick. The reported packet length is the full QUIC packet length. The mixed workload can pack both frames in one packet. The receiver drains each enabled source for ten seconds after the handshake. Each trial uses a fresh connection. Pair 2 reverses the order in each workload to reduce order effects.

The [results](results.json) preserve every paired observation with receiver byte counts, window samples from startup through ten seconds, peak window, first observed congestion-state transitions, packet length histograms by frame combination, and loss counts. Sender loss declarations count QUIC packets and may include subsequently acknowledged packets. The simulator's independent drop count counts forward UDP datagrams, including any during handshake. These measurements characterize this link and offered traffic, with scheduler timing on a single host.

## Reproduce

The baseline was built from `2a492fdc891781bb46674a50f88e84a9ecbf0b64`'s Reno sender via a Go overlay over the candidate checkout. The candidate runtime is `8391bdf4f43fd6c7e199a4e8224b8a618e019350`. The only build-input difference within the QUIC implementation was `internal/congestion/cubic_sender.go`. The same [fixture source](measure.go.txt) can also be built from each pinned checkout without an overlay. To retrieve the measured candidate from a fresh clone, fetch `refs/pull/1725/head` from origin before checking out the candidate SHA. The PR head includes that commit in its history. [PR #1725](https://github.com/GridCastIO/quicquic-go/pull/1725)

Copy the fixture to an absolute scratch path ending in `measure.go`. From each pinned checkout, run `go build -o /absolute/scratch/baseline /absolute/scratch/measure.go` or the corresponding `candidate` command. Run each binary with `-mixed=false` and `-mixed=true`, collecting stdout as JSON. For each workload, use baseline/candidate, candidate/baseline, then baseline/candidate order. Calculate goodput as receiver payload bytes × 8 divided by elapsed seconds and 1,000,000. Use the last window sample at each cutoff, the maximum window over ten seconds, and the earliest event per congestion state.
