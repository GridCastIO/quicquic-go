# Interim corrected venue-C evidence for issue #619

The first complete corrected repetition is available; the five-repetition campaign remains in progress. Every row below completed the real 1 GiB GridCast transfer with both endpoint exits zero and the expected file hash. These are single-run observations, not final medians. The initial six packet-limited attempts remain excluded and charged; they are not pooled with these byte-FIFO results.

| RTT ms | Receiver uplink cap Mbit/s | Local ACK mode at both peers | Verified-file Mbit/s | Sender CPU s/GiB | Receiver CPU s/GiB | Receiver ACK-only packets offered/GiB | Departed uplink Mbit/s | Reverse FIFO drops | Approx. departed ACK-only share bounds |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 40 | 100 | ordinary | 80.10 | 34.98 | 34.45 | 346,980 | 2.151 | 0 | 90.2–90.2% |
| 40 | 10 | ordinary | 80.47 | 32.36 | 32.09 | 347,955 | 2.175 | 0 | 90.3–90.3% |
| 40 | 4 | ordinary | 78.94 | 36.23 | 35.17 | 345,065 | 2.129 | 223 | 89.8–90.0% |
| 40 | 2 | ordinary | 74.87 | 35.88 | 26.68 | 423,945 | 1.878 | 91,531 | 83.1–100.0% |
| 40 | 2 | 16 probe | 80.06 | 25.39 | 32.22 | 80,487 | 0.587 | 11 | 75.7–75.9% |
| 600 | 100 | ordinary | 69.55 | 31.53 | 41.00 | 502,051 | 2.603 | 0 | 91.7–91.7% |
| 600 | 10 | ordinary | 69.52 | 30.95 | 39.56 | 502,333 | 2.588 | 0 | 92.3–92.3% |
| 600 | 4 | ordinary | 69.65 | 32.25 | 40.70 | 502,532 | 2.602 | 0 | 92.3–92.3% |
| 600 | 2 | ordinary | 53.55 | 34.18 | 31.18 | 482,561 | 1.534 | 96,929 | 92.4–100.0% |
| 600 | 2 | 16 probe | 69.49 | 23.95 | 40.26 | 85,653 | 0.499 | 0 | 81.8–81.8% |

Offered frame-identified packets are endpoint observations before bottleneck drops. The queue byte counter measures departed traffic. Under a constrained uplink, offered ACK-only bytes can exceed all departed bytes; treating their ratio as a departed traffic fraction would be incorrect. The approximate lower bound subtracts all offered non-ACK-only bytes from total departed bytes; the upper bound is min(offered ACK-only bytes, departed bytes). These use 42 bytes of IPv4/UDP/Ethernet overhead per QUIC packet, with explicit coalesced-handshake, ARP and sample-endpoint uncertainty. Mixed ACK/control packets stay in the other category, so the lower bound conservatively treats all their bytes as non-ACK traffic. The exact offered/departed frame association has not been captured on wire.

At 40 ms, the first 2 Mbit/s probe is 6.9% faster than the matched ordinary-ACK run and is close to the ample-uplink control. At 600 ms, the first probe is 29.8% faster and is also close to the ample control. The second 600 ms pair, in reversed arm order, completed at 52.64 Mbit/s ordinary versus 69.57 Mbit/s probe; this is supporting repeat evidence, not the final five-repeat estimate. The 10 and 4 Mbit/s cases in the first corrected repetition stay near their respective ample controls. All of this concerns this finite current GridCast workload and the local receiver rule, not negotiated ACK Frequency proposal #645.

The corrected traced/untraced ample pair completed at 80.10/80.18 Mbit/s, with sender CPU 34.98/35.85 seconds and receiver CPU 34.45/35.79 seconds. The apparent negative CPU differences cannot be interpreted as negative tracing cost: one pair does not isolate overhead from noise. All main comparison arms use the same collector. Its recorder callback microbenchmark and whole-transfer pair are retained separately; no statistical overhead bound is claimed.

The host began unrelated Windows-CI VM and hashing work during the corrected repetition. The read-only admission inventory reports two of eighteen weighted host units on a homogeneous AMD Ryzen host; these are not Apple efficiency/performance clusters. Endpoint process CPU, per-logical-CPU counters, disk counters and top process names are being retained alongside each queue/trace record. The observed background activity is not silently treated as exclusive-host evidence or automatic contamination. Venues A/B have not started and still require their physical-host checks.

Private snapshot and native raw receipts are retained under `/Volumes/data/experiments/ack-overhead-619/snapshots/`; the frozen summarizer records all source/queue limitations. Application frame byte totals are not repair-only or unique-delivery counters. Bandwidth estimates are not exposed by the pinned diagnostics; pacing/phase observations are sampled once per second and can miss short ProbeRTT episodes. These missing measurements will remain explicit in the final compatibility and attribution assessment.

Recommendation: complete the remaining corrected repetitions within the original ceilings, then assess this local-mode evidence together with the separately planned A/B arms before recommending any change to ACK Frequency proposal #645 or deployed ACK policy.
