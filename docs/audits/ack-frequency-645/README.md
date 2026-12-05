# Negotiated ACK Frequency on a constrained receiver uplink

All 15 registered STREAM transfers completed on candidate `696843d7b9bb3ac1a1d3b888335e395d6d2d6c0c`, with 15 GiB of verified payload and 960 successful application exchanges. Negotiated ACK Frequency met the three registered criteria on this BBRv3 workload. Against ordinary ACKs, the median within-block changes were -85.47% in receiver ACK-only packets/GiB, +13.85% in goodput and -64.79% in per-transfer application p95 latency. [Issue #645](https://github.com/GridCastIO/quicquic-go/issues/645) · [Measurement registration](registration.md)

## Observed transfers

Each entry gives the median and observed minimum–maximum across five transfers of the same 1 GiB payload. Every arm used BBRv3 at both endpoints. The local16 receiver selected the shipped transport rule. In the negotiated arm only the bulk sender requested a change in ACK frequency.

| Arm | Receiver offered ACK-only packets/GiB | Verified goodput (Mbit/s) | Application p95 (ms) |
| --- | ---: | ---: | ---: |
| Ordinary | 309,721 (305,719–316,629) | 72.018 (70.934–72.073) | 2723.011 (2571.424–3284.261) |
| Receiver local16 | 68,469 (68,048–69,121) | 82.093 (82.060–82.655) | 974.927 (964.973–1009.374) |
| Negotiated | 45,092 (45,002–45,258) | 81.960 (81.486–82.000) | 978.363 (958.863–987.139) |

## Paired comparisons

The decision uses the median of the five within-block ratios. Each run’s p95 is its 61st sorted value from 64 two-byte request/response exchanges, launched as the receiver consumes the bulk stream. Goodput spans Dial through verification. ACK-only counts cover all packet spaces through the application completion receipt and exclude ACKs piggybacked on other recorded frames. [Individual observations and paired ratios](results.json)

| Numerator / denominator | ACK-only ratio | Goodput ratio | p95 ratio |
| --- | ---: | ---: | ---: |
| Negotiated / Ordinary | 0.1453 (-85.47%) | 1.1385 (+13.85%) | 0.3521 (-64.79%) |
| Receiver local16 / Ordinary | 0.2223 (-77.77%) | 1.1463 (+14.63%) | 0.3544 (-64.56%) |
| Negotiated / Receiver local16 | 0.6608 (-33.92%) | 0.9930 (-0.70%) | 1.0035 (+0.35%) |

Compared with receiver local16, negotiation used 33.92% fewer ACK-only packets/GiB. Median paired goodput was 0.70% lower and p95 was 0.35% higher. The registered pass comparison was against ordinary ACKs.

| Negotiated / ordinary criterion | Registered requirement | Outcome |
| --- | --- | --- |
| ACK-only packets/GiB | a reduction | Met |
| Goodput | equal or higher goodput | Met |
| Application p95 | equal or lower latency | Met |

## Recovery and negotiation

Counts are medians per connection. Loss declarations come from each endpoint’s qlog. PTO expirations sum increases in the endpoint’s PTO count. The queue columns count drops at each independent service FIFO.

| Arm | Sender loss declarations | Receiver loss declarations | Sender PTO | Receiver PTO | Forward FIFO drops | Return FIFO drops |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Ordinary | 0 | 646 | 3 | 3 | 0 | 11,953 |
| Receiver local16 | 0 | 0 | 3 | 4 | 0 | 0 |
| Negotiated | 0 | 0 | 3 | 4 | 0 | 0 |

Both negotiated endpoints observed their peer’s minimum ACK delay (1 ms). All five negotiated receivers decoded 1-RTT ACK_FREQUENCY requests from the bulk sender. Across received requests, the wire ACK-eliciting threshold spanned 1–15, and every requested maximum delay was 25 ms. Ordinary and local16 connections reported no minimum ACK delay, ACK_FREQUENCY or IMMEDIATE_ACK. The JSON includes both endpoints’ frame and loss observations for every transfer.

## Venue and reproduction

One isolated Linux namespace pair used MTU 1500 with 100 Mbit/s forward, 2 Mbit/s return and 300 ms propagation each way. Warm RTT was 600.890 ms. Calibrated UDP payload rates were 97.108 Mbit/s forward and 1.906 Mbit/s return for 1,400-byte payloads, and 1.209 Mbit/s for 64-byte return payloads. All 15 transfers had zero propagation-storage drops. The ledger ran from 17:16:37 UTC to 17:45:00 UTC on 2026-12-05 (28.38 minutes). All five blocks finished within the 15-slot and six-hour limits.

Go 1.27.4 built the Linux/amd64, CGO-disabled binary from the complete candidate Git archive. Its SHA-256 is `430a3c6511e6634d23f265d9707897abc5156034df69de12721cd41a33ac5ec2`. The build receipt records the source, compiler settings, dependency versions, payload digest, and the driver and analyzer digests. The 22,451-byte private metadata archive was restored and the individual result JSON reproduced byte for byte. Independent calculations from the restored endpoint receipts verified each slot’s eligibility, all three pairs of contrasts and the decision. The terminal ledger recorded release of every campaign namespace and child. [Build and archive receipt](build.json) · [Registered driver and workload](registration.md)

This venue already permitted noninteractive administrative commands for its fixture owner. The existing sudo policy admitted the fixed system-interpreter invocation used for the private namespaces. Reproduction on another host requires its own applicable authority.

The comparisons describe one instrumented transport workload, with the same application probes and qlog observation at both endpoints in every arm. The full GridCast application, other RTTs, controllers and link profiles have separate evidence boundaries. [Prior GridCast measurements for issue #619](../ack-overhead-619/README.md)
