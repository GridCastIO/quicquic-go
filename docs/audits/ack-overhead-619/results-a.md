# Venue A complete — issue #619

All 20 main GridCast transfers (five per arm) plus the one untraced diagnostic control completed and independently verified the 16 GiB file. Actual application child exits were zero at both peers. All 21 receiver samplers joined successfully, and conservative timestamp bounds bracket every receiver child. Main receiver traces have at least 93 consecutive one-second received-data activity bins. That meets the registered activity-duration check, but does not establish the issue’s steady useful-delivery wording. Even A-01’s least-variable contiguous 30-second DATAGRAM-frame window ranges about 302–1711 Mbit/s around a 1334 Mbit/s mean. [All retained rate observations](a-delivery-observations.json) are descriptive; steady useful delivery remains unverified and no post-hoc stability cutoff is imposed. Sender receive-bin streaks of 16/56/90 seconds in A-01/A-02/A-03 describe incoming control traffic, not outgoing bulk gaps. No attempt is excluded from the main five-repeat estimates.

| Controller / local ACK mode | n | Whole-file goodput Mbit/s, median (min–max) | Sender CPU s/GiB, median | Receiver CPU s/GiB, median | Receiver ACK-only packets/GiB, median |
| --- | ---: | ---: | ---: | ---: | ---: |
| reno-ack16 | 5 | 943.546 (689.151–962.569) | 12.555 | 11.140 | 38,929.9 |
| reno-ordinary | 5 | 940.096 (827.146–950.227) | 13.061 | 11.719 | 77,317.2 |
| bbrv3-ordinary | 5 | 944.616 (890.265–1026.237) | 13.544 | 11.602 | 80,557.4 |
| bbrv3-ack16 | 5 | 952.066 (892.612–1014.956) | 13.046 | 11.091 | 39,797.4 |

BBRv3/threshold 16 changes median whole-file goodput by +0.79%, sender CPU/GiB by −3.67%, and receiver CPU/GiB by −4.40% against BBRv3/ordinary. Reno/threshold 16 changes those medians by +0.37%, −3.87%, and −4.94% against Reno/ordinary. The per-repeat whole-file speed results are mixed and include visible early-run/warm-state variation. These descriptive observations do not reproduce the earlier transport-only 33–37% throughput gain on this complete current-GridCast workload.

| BBR arm | Sender event-weighted RTT mean ms, median (range) | Sender maximum RTT ms, median (range) | Sender loss declarations/file, median (range) | Sender PTO count, median (range) |
| --- | ---: | ---: | ---: | ---: |
| bbrv3-ordinary | 0.158 (0.152–0.169) | 1.994 (1.357–2.901) | 0.000 (0.000–22.000) | 0.000 (0.000–0.000) |
| bbrv3-ack16 | 0.147 (0.144–0.150) | 2.329 (1.888–8.198) | 0.000 (0.000–243.000) | 0.000 (0.000–2.000) |

The probe did not keep every recovery/latency statistic inside the ordinary arm’s observed range: its sender maximum RTT reached 8.198 ms versus 2.901 ms, loss declarations reached 243 versus 22, and PTO count reached 2 versus zero. Median loss/PTO remained zero, and the event-weighted mean RTT was lower. This is mixed bounded evidence, not a clean loss/recovery-range pass; bandwidth-estimate stability cannot be checked.

The raw per-run summary retains both peers’ RTT/loss/PTO, sampled phase/pacing and observed ProbeRTT entries. These event-weighted RTTs are not independent latency samples; phase snapshots can miss short episodes. A bandwidth estimate is not exposed, so stability of that estimate is unavailable. Successful content completion is bounded application evidence, not general BBR feedback-rate, loss or reordering qualification. Configured threshold 16 is distinct from actual cadence; ACK-only counts above exclude piggybacked ACKs, whose counters are retained separately.

The untraced control followed the first traced BBRv3/ordinary run: 934.708 versus 890.265 Mbit/s, sender CPU 210.835 versus 216.696 seconds, receiver CPU 181.630 versus 185.639 seconds. Tracing enabled qlog event construction as well as the small recorder callback. One adjacent pair, and visible variation in later traced runs, cannot establish a precise overhead correction or an arm-independent bound. The observed 3–5% CPU contrasts therefore include unresolved observer cost; an untraced production CPU benefit is not established. No extra diagnostic transfers were added after seeing results.

This is a continuously supplied 16 GiB application transfer on native Thunderbolt Bridge, MTU 1500, with no shaping and cache disabled. It is not a physical-link capacity measurement. Receiver state/publication is on an external USB APFS SSD; sender source is on internal APFS storage. Whole-file goodput includes establishment, verification and publication. Transport data spans and sampled host/storage observations remain separate. Passive disk observation began partway through A; earlier continuous I/O coverage is unavailable. macOS receiver per-core records distinguish four E and twelve P cores and include normal background activity. Equivalent mac-sender per-core sampling was unavailable; its process/interface/storage snapshots are retained. No exclusive CPU scheduling or storage-saturation claim is made.

A consumed 21 of the original 48 A/B attempts, with original setup charged from 06:32 UTC and a 12:32 UTC end. B has now reached READY and launched its first GridCast/Reno-competitor attempt after A completion and fresh no-foreign-benchmark checks. The actual route permissions are being exercised through the accepted native owner. No new budget, public configuration, released default or maintained framework is introduced.

C clarification from the completed per-run loss analysis: the 40 ms / 2 Mbit/s probe’s sender loss declarations were 1,031–1,347 (median 1,275), above the ordinary arm’s 38–734 (median 74), while receiver-feedback losses fell sharply. At 600 ms, sender loss remained zero and PTO medians remained unchanged. The C throughput recovery is therefore not a blanket loss-cost-neutrality or BBR-qualification result. All C files verified.

Recommendation: retain the clear asymmetric-uplink motivation for ACK Frequency proposal #645, treat the fast-link production benefit as unestablished by this instrumented application result, and finish the registered B contrasts before reporting the historical CPU attribution for GridCast issue #1719.
