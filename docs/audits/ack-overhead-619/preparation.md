# ACK-overhead campaign preparation for issue #619

Execution has begun with read-only host/source checks and isolated builds. No GridCast application attempt has started. All original attempt and wall-clock ceilings remain in force. Setup is conservatively charged from 2026-12-05 06:12 UTC (December 5, 01:12 America/New_York).

Pinned application: GridCast `e40292f8f37c090a019b5e17e321cb3243e8d626`; wiremux `e11aaafa47c64e556267587e45e3df76ce5f4d31` (module `v0.7.2-0.20261205005413-e11aaafa47c6`); quicquic-go `287dbf08b87dd36ecaf22e837dbf84f398997ddd` (`v0.64.0`); codemux `v0.7.1`; compiler Go 1.27.4. The unmodified GridCast Linux amd64 executable has been built and its embedded dependency record checked. The quicquic-go evidence checkout is separately pinned to `cc8f74e23faa30298831067ee50104e38dcac07c`; it is not substituted into the application.

Both endpoints will use these identical controller/local-receiver settings in each arm:

| Arm | Sender controller and local ACKs | Receiver controller and local ACKs | Build |
| --- | --- | --- | --- |
| BBR ordinary, primary baseline | BBRv3, conservative, ordinary two-packet/25 ms rule | BBRv3, conservative, ordinary rule | Shipped policy with optional measurement diagnostics |
| BBR threshold 16 | BBRv3, measurement-only local threshold 16 | BBRv3, measurement-only local threshold 16 | Pending the two-guard probe clarification below |
| Reno ordinary, venues A/B | Reno, conservative, ordinary rule | Reno, conservative, ordinary rule | Shipped flags |
| Reno threshold 16, venues A/B | Reno, `--quic-ack=default`, threshold 16 | Reno, `--quic-ack=default`, threshold 16 | Shipped flags |

The issue's instruction to change only wiremux's Reno check cannot produce the BBR/ACK16 arm: GridCast forces conservative policy for BBR, `Config.NativeACK16()` requires both Reno and default ACK policy, and `configureNativeAckThreshold` also requires Reno configs. A concrete proposed diff leaves GridCast untouched and bypasses both wiremux gates only under the measurement process environment `GRIDCAST_ACK16_PROBE=1`. It changes no released policy. Approval was requested in the active chat before applying this broader bypass. Ordinary-ACK preparation continues independently. No unapproved probe run will be started.

Venue C is being prepared on owned Linux host `linux-host`, Linux `7.0.0-30-generic`, amd64, Go 1.27.4. Its host inspection found no active benchmark and negligible foreground CPU use. The existing unrelated `nr-send` and `nr-recv` namespaces have no processes and remain untouched. Campaign namespaces will have unique `q619` prefixes and cleanup will target only those namespaces and their owned child process groups. The Linux arm64 Lima guest is also reachable but is not selected for this block.

The native Mac pair `mac-receiver` and `mac-sender-tb` is reachable; Thunderbolt Bridge reports MTU 1500. `mac-receiver` currently has unrelated transfer tests, and `mac-sender` has background media processing. These observations do not declare performance-core contamination. Neither Mac has been admitted for a measurement block; recheck the foreign-benchmark inventory and efficiency/performance-core activity before venues A/B.

The venue-C driver retains the settled 100 Mbit/s downlink, 100/10/4/2 Mbit/s receiver uplinks, 40/600 ms RTTs, 1 GiB verified file, 15-minute lifetime and five interleaved repetitions. It uses the existing audit's single netem FIFO/rate/delay pattern with a one-RTT BDP packet limit, at least two packets, and records that the netem limit also contains packets awaiting fixed propagation delay. Offloads are disabled only on owned veth interfaces; no loss or reordering is injected. MTU is 1500. CPU uses native process user/system totals, with `GOMAXPROCS=4` held equal. Application publication plus SHA-256 verification is the completed-file useful-delivery boundary. Per-second qdisc snapshots and measurement-only qlog frame counters are being prepared; raw packet size will not be used to identify ACK-only packets. Tracer overhead and unavailable controller diagnostics must be disclosed.

Recommendation: approve the explicit two-guard probe clarification, finish calibration and publish the runnable registration before the first application attempt. Retain the original venue ordering and all ceilings.
