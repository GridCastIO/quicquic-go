# Venue C complete — issue #619

This is an edited venue-completion account from the campaign stage when C completed and A began. Its stage-status and recommendation paragraphs retain that chronology; later factual corrections are incorporated, so this is not a verbatim issue-comment snapshot. See [the final report](README.md) for the completed campaign, current custody and final recommendation.

All 50 corrected main transfers completed and verified the 1 GiB source. Five repetitions are present in each of ten cells. The ledger retains 57 charged attempts: 50 main, one untraced diagnostic control, and six excluded packet-limit-v1 attempts. All owned application/queue-sampler processes joined and owned namespaces were removed; unrelated `nr-send`/`nr-recv` namespaces remain untouched. The separate host-context sampler joined. Setup through completion remained inside the original six-hour ceiling.

| RTT ms | Uplink Mbit/s | ACK rule | n | Median goodput Mbit/s (min–max) | Sender CPU s/GiB | Receiver CPU s/GiB | Receiver offered ACK-only packets/GiB |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 40 | 100 | ordinary | 5 | 80.440 (80.100–80.476) | 32.04 | 31.23 | 350,835 |
| 40 | 10 | ordinary | 5 | 80.430 (79.974–80.664) | 31.42 | 31.31 | 347,955 |
| 40 | 4 | ordinary | 5 | 77.779 (77.144–78.941) | 32.49 | 31.90 | 351,426 |
| 40 | 2 | ordinary | 5 | 74.865 (74.589–75.895) | 28.68 | 23.07 | 427,812 |
| 40 | 2 | ack16 | 5 | 80.168 (80.018–80.554) | 22.97 | 28.46 | 78,918 |
| 600 | 100 | ordinary | 5 | 69.525 (69.370–69.633) | 31.53 | 41.00 | 502,051 |
| 600 | 10 | ordinary | 5 | 69.441 (69.362–69.517) | 33.03 | 41.31 | 502,066 |
| 600 | 4 | ordinary | 5 | 69.654 (69.380–70.083) | 37.61 | 43.34 | 487,804 |
| 600 | 2 | ordinary | 5 | 52.902 (52.638–53.548) | 35.45 | 32.31 | 483,983 |
| 600 | 2 | ack16 | 5 | 69.427 (69.030–69.565) | 23.95 | 38.57 | 85,623 |

At 40 ms / 2 Mbit/s, the median threshold-16 gain is 7.08%. Sender CPU/GiB changes -19.9%; receiver CPU/GiB changes +23.4%. These are descriptive medians on this host, not a universal CPU effect.

At 600 ms / 2 Mbit/s, the median threshold-16 gain is 31.24%. Sender CPU/GiB changes -32.4%; receiver CPU/GiB changes +19.4%. These are descriptive medians on this host, not a universal CPU effect.

The receiver increases above are relative to ordinary ACKs at the same 2 Mbit/s cap only. Probe receiver medians 28.46/38.57 s/GiB are 8.9%/5.9% below the ample ordinary medians 31.23/41.00, while constrained ordinary is 23.07/32.31. The ample comparison changes capacity and does not isolate ACK-policy CPU cost.

The corrected byte FIFO and independent propagation line had zero IFB propagation drops in all main trials. At 2 Mbit/s the ordinary reverse service FIFO dropped a median 97,104 packets at 40 ms and 96,608 at 600 ms; the probe had 21 and zero respectively. Median sender event-weighted RTT fell from 77.82 to 47.75 ms and from 1173.42 to 828.63 ms. These RTT statistics are qlog-event weighted, not independent samples. Whole-file goodput includes connection setup and publication.

ACK-only classification uses actual frame types. Counts above are offered before queue drops, so they must not be divided by departed bytes and called a traffic fraction. Conservative approximate departed-ACK bounds for ordinary ACKs are 82.5–100% across the 40 ms repetitions and 92.2–100% at 600 ms. Header/coalescing/ARP and sample-endpoint differences limit byte attribution; inconsistent approximate intervals are explicitly unavailable, including the 600 ms probe. ACKs dominate the constrained ordinary return path, and the matched probe recovers throughput near the ample-uplink controls. Application feedback still exists and is retained separately.

At 40 ms / 2 Mbit/s, the probe increased sender loss declarations to 1,031–1,347 per file (median 1,275), outside the ordinary arm’s 38–734 range (median 74). Forward service drops had medians 1,275 versus 51. The ample-uplink ordinary arm had 747–813 sender loss declarations, so the probe is also above that observed range. Receiver feedback loss declarations fell from median 6,154 to 21. Thus the throughput benefit is not a loss-cost-neutrality result. At 600 ms, forward loss declarations and service drops were zero in both 2 Mbit/s arms; sender/receiver PTO medians remained 3/4, while receiver feedback loss declarations fell from 4,828 to zero. Counts cover the entire observed connection, including establishment/publication, rather than a clipped steady-delivery window. All files verified; general loss/reordering compatibility and bandwidth-estimate stability remain unestablished.

The adjacent traced/untraced ample control differed by 0.105% in goodput (80.100 versus 80.184 Mbit/s). One pair does not bound CPU tracing overhead precisely. The trace exposes sampled BBR phase/pacing, not a bandwidth estimate; short ProbeRTT episodes may be missed. DATAGRAM and stream frame bytes are observed, but exact application repair/duplicate-useful-delivery counters are unavailable. Sent STREAM frame totals include repeat sends; retransmitted STREAM bytes cannot be isolated from the retained counters. Full per-run RTT, loss/PTO, frame, queue and cadence observations are retained in the secret-free summary.

Raw metadata is private at `/Volumes/data/experiments/ack-overhead-619/snapshots/20261205T083234Z.tar.gz`, SHA-256 `c4d5367f0dd165fa223dfc2013824d30fd9926d44996416a94b72ebca105f76f`. It excludes payload and state trees; logs/invitations remain private. The deterministic source is reproducible from the registered seed/block recipe. The corrected source, summary and retrieval index will accompany the final report.

A has now started only after C completion and fresh physical-host/route/MTU checks. The A/B attempt cap and 12:32 UTC ceiling remain unchanged. No released source/default changes or negotiated ACK Frequency implementation occurred.

Recommendation: carry the observed asymmetric-uplink benefit into the ACK Frequency proposal #645 decision, then combine it with the already registered native-link and CPU-attribution evidence before the final recommendation.
