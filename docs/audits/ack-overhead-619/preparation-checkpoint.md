# ACK overhead: preparation checkpoint for issue #619

[Measure GridCast ACK overhead on asymmetric uplinks and fast links (#619)](https://github.com/GridCastIO/quicquic-go/issues/619) is incomplete. No GridCast application attempt has started, no result has been inferred about an ACK bottleneck, and the BBRv3 threshold-16 probe has not been applied. The initiating checkouts remain untouched.

## Pending owner clarification

The issue authorizes a probe “changing only wiremux's Reno check.” That literal change cannot enable the arm on the pinned application: GridCast resolves BBRv3 to conservative ACKs, the caller's `NativeACK16()` requires Reno/default ACKs, and `configureNativeAckThreshold` independently requires Reno. The [prepared proposal](proposed-probe.patch) bypasses both wiremux guards under `GRIDCAST_ACK16_PROBE=1`, without changing GridCast source or released defaults. Approval was requested in the active chat. The driver refuses to start until the approved probe has a recorded binary digest. This checkpoint is not an execution registration authorizing the unapproved probe.

## Completed preparation

The [preparation record](preparation.md) pins both endpoints' intended settings and the exact application/dependency revisions. The [embedded build record](build-info.txt) and [binary digests](build-digests.json) retain the unmodified shipped Linux build and the separate optional-diagnostics build. Go 1.27.4 built both for Linux amd64. Application source remains unchanged. The diagnostics build replaces only wiremux with the dedicated pinned worktree plus the recorded diagnostic hook and source. The proposed ACK-policy bypass is absent from both binaries.

The Linux scratch root is `linux-host:/var/tmp/ack619-20261205-0612`; the durable local staging root is `/Volumes/data/experiments/ack-overhead-619`. The deterministic 1 GiB source file is SHA-256 `497254f622c0c942c864d9cfa2a3c6c635a639b69bd150cbd4d6fac338d2a987`. It consists of a seeded high-entropy 1 MiB block repeated 1024 times; there is no application compression. Neither generated payload nor executable is added to the ordinary Git branch.

The frozen [venue-C v1 driver](run-c-packet-limit-v1.py.txt), [rate calibration driver](calibrate-c.py) and [warmed-delay calibration driver](validate-delay-c.py) target only their owned namespace names. Rate calibration used standalone UDP payload and is separate from the application's charged transfer attempts. Calibration traffic and setup consume wall time. All calibration namespaces and workers were removed; unrelated existing namespaces were preserved. No application trial or replacement has been charged. Setup is conservatively charged from 2026-12-05 06:12 UTC against the original ceilings; no budget extension is implied.

## Calibration evidence

Each cell uses a 100 Mbit/s forward rate, its recorded reverse cap, half the requested RTT per direction, MTU 1500, and a FIFO packet limit equal to a full RTT BDP at that direction's rate, rounded up and at least two packets. As in the referenced historical audit, this is a single netem FIFO containing fixed-delay storage as well as rate-induced queueing. It is not a separate BDP service FIFO plus an independent unlimited propagation line. Offloads are disabled only on the owned veth pair. No random loss or reordering is configured. The saturated UDP calibration necessarily incurs FIFO drops; those counters are calibration artifacts and are not application loss evidence.

The [rate calibration](calibration.json) counts received UDP payload in the fixed 1.0–2.5 second steady interval of each direction's independent saturating send. Its payload rate is below the configured packet rate because of headers. The [delay calibration](delay-calibration.json) explicitly retains cold neighbor-discovery probes, then measures five warm probes per cell. Cold probes are excluded from the table because ARP itself traverses the shaped link. The warm results agree with the requested path delays plus serialization and host overhead.

| Requested RTT (ms) | Uplink cap (Mbit/s) | Forward UDP payload (Mbit/s) | Reverse UDP payload (Mbit/s) | Warm ping mean RTT (ms) |
| ---: | ---: | ---: | ---: | ---: |
| 40 | 100 | 97.082 | 97.089 | 40.756 |
| 40 | 10 | 97.089 | 9.707 | 40.805 |
| 40 | 4 | 97.089 | 3.883 | 40.939 |
| 40 | 2 | 97.082 | 1.941 | 41.218 |
| 600 | 100 | 97.089 | 97.082 | 600.771 |
| 600 | 10 | 97.082 | 9.714 | 600.872 |
| 600 | 4 | 97.089 | 3.883 | 600.924 |
| 600 | 2 | 97.082 | 1.941 | 601.141 |

## Measurement diagnostics and verification limits

The [diagnostic hook](diagnostics.patch), [recorder source](ack619_measurement.go.txt) and [pure recorder test](ack619_measurement_test.go.txt) are measurement artifacts, not a maintained framework or a released feature. The text-suffixed Go copies are deliberately excluded from normal package discovery. Copy them into the exact pinned wiremux worktree under their `.go` names, apply the hook, and build GridCast with a private modfile replacing wiremux to reproduce the observed build. The staged modfile is `/Volumes/data/experiments/ack-overhead-619/campaign.mod`.

The recorder counts ACK-only packets from authoritative emitted frame types, keeps piggybacked ACKs separate, counts stream and DATAGRAM frame payloads separately, and collects per-second RTT, loss-declaration and PTO counters. QUIC packet bytes exclude IP/UDP/link headers and are not automatically identical to qdisc byte accounting. Stream frame bytes include retransmitted bytes; DATAGRAM frame bytes are not verified unique application delivery. ACK packet-number advance is an observation, not a proof that every covered packet was ACK-eliciting. The report must retain these distinctions. The artifact records configured controller and ACK mode; live cadence must still be verified from a real application trace.

[Recorder checks](recorder-checks.txt) passed four pure attribution/lifecycle/configuration tests on Darwin arm64 and Linux amd64. The callback microbenchmark measured 26.28 ns/event on the Mac and 34.92 ns/event on linux-host, with zero callback allocations. This excludes QUIC event construction and has not established whole-transfer tracing overhead. Python drivers passed AST parsing. No application smoke run, full campaign, whole-transfer overhead comparison, bandwidth-estimate sampling, pacing-rate sampling, or ProbeRTT attribution is claimed.

Before the first application attempt, resolve the probe permission, apply and record its actual full diff, build and hash the probe, finish the issue's runnable execution registration, and check diagnostic overhead within the existing finite inventory. Run venue C before A/B. Recheck both shared physical hosts for foreign benchmarks and performance-core activity before A/B; unrelated transfer tests were present on mac-receiver during initial inspection. Keep all original per-venue and whole-campaign ceilings. No public configuration change, default change, ACK Frequency implementation, paid infrastructure, broader qualification, issue closure or OmniFocus completion has occurred.

Recommendation: approve the explicit process-only two-guard probe clarification, then continue the settled campaign within its remaining ceilings. If the literal one-guard restriction is retained, record the BBRv3/ACK16 arm as unavailable and preserve that missing evidence in the recommendation for ACK Frequency proposal #645.
