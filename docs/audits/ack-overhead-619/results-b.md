# Venue B complete — issue #619

All 20 registered 2 GiB files verified, five in each controller/ACK arm. Every fixed 60-second measurement window after 60 seconds of competitor warmup reconciled under the existing receipt checker. All native application children joined; the fixture released both hosts, routes, namespaces and process custody before continuation. Every receiver sampler joined and conservatively brackets its GridCast child. All 20 trace declarations match the registered controller and requested threshold at both peers. The recorder derives these labels from endpoint policy and environment; it does not read back applied transport state. The pinned setup path and [bounded wire checks](execution-registration.md), plus the separately observed receiver ACK-only reductions (roughly 63–69k packets/GiB for threshold-16 arms versus 167–231k for ordinary arms) corroborate the mode taking effect. Venue C separately observes a modal packet-number advance of 12 versus 2; none of these observations makes the trace label a direct transport-state measurement.

| Controller / local ACK mode | n | Whole-file goodput Mbit/s, median (min–max) | Linux sender CPU s/GiB, median (min–max) | Mac receiver CPU s/GiB, median (min–max) | Receiver offered ACK-only packets/GiB, median |
| --- | ---: | ---: | ---: | ---: | ---: |
| reno-ack16 | 5 | 75.441 (74.849–76.309) | 22.724 (21.307–23.716) | 57.834 (56.073–61.678) | 67,269 |
| reno-ordinary | 5 | 75.549 (74.402–76.603) | 21.875 (18.656–23.688) | 57.220 (56.754–68.367) | 174,084 |
| bbrv3-ordinary | 5 | 78.617 (78.023–79.583) | 25.141 (21.926–25.925) | 58.870 (53.424–62.984) | 175,056 |
| bbrv3-ack16 | 5 | 78.312 (77.713–78.473) | 22.657 (20.923–25.340) | 57.486 (48.081–60.440) | 63,469 |

The current instrumented build does not reproduce the historical 1.502/1.540 Linux CPU ratios from GridCast issue #1719. Its five paired BBRv3/ordinary-to-Reno/threshold-16 ratios range 0.949–1.180, with median 1.093. The ratio of the two arm medians is a different statistic (1.106). The original process receipts were independently read and hashed, confirming the historical numbers. Application, wiremux, quicquic-go, compiler and instrumentation differ, so the historical increase remains unattributed.

The absolute historical Linux sender costs were 12.93–13.28 CPU s/GiB for Reno/threshold 16 and 19.91–19.95 for BBRv3/ordinary, versus current traced medians 22.72 and 25.14. The Reno baseline itself moved roughly 1.7×, while BBR moved about 1.26×. B has no untraced control, so it provides no direct observer-cost bound; these shifts do not identify a cause.

The current Linux sender factorial contrasts, in CPU seconds/GiB, are descriptive rather than a percentage allocation of the historical increase. Ordinary minus threshold 16 has mean −1.276 under Reno (repeat range −5.060 to +0.590) and +1.547 under BBRv3 (−0.730 to +5.002). BBRv3 minus Reno has mean +2.835 with ordinary ACKs (−1.762 to +7.269) and +0.012 with threshold 16 (−2.792 to +2.616). The interaction mean is +2.823. Averaged controller and ACK contrasts, +1.4232 and +0.1355, sum to the current mean deployment-policy difference +1.5587; opposing conditional effects and broad repeat variation make a universal ACK cost unsupported. The paired median ACK contrast under BBR is only +0.136 s/GiB. Full sender/receiver contrasts and repeat ranges are retained in `factorial-contrasts.json`. No observer-cost correction is applied.

| Arm | Competitor useful Mbit/s, median in fixed window | Competitor control p95 ms, median |
| --- | ---: | ---: |
| reno-ack16 | 28.816 | 199.800 |
| reno-ordinary | 30.019 | 200.456 |
| bbrv3-ordinary | 8.164 | 201.883 |
| bbrv3-ack16 | 8.313 | 203.121 |

The competitor is source-pinned Reno with ordinary ACKs, continuously backlogged during its registered 60-second warmup plus 60-second measurement. This is not a claim it stays active for the entire focal file; focal whole-command CPU/goodput includes time outside that overlap. Control p95 uses nearest rank ceil(0.95×N). Shared model queue statistics are IP-byte accounting, not focal-only physical-wire bytes or a new fairness screen. The historical 0.70 screen is not reinstated.

BBRv3/ordinary sender event-weighted RTT means range 125.771–128.625 ms; threshold 16 ranges 125.957–127.726 ms, inside that observed mean range. Maximum RTT ranges 203.891–210.449 versus 203.012–208.956 ms. Loss declarations range 4,093–4,948 versus 3,356–4,510; the probe has no increased upper extreme here, and sender PTO is zero in every BBR run. These B observations do not erase the out-of-range native-A maxima or short-RTT C forward-loss increase. Bandwidth estimates are unavailable. Phase/pacing samples and observed ProbeRTT entries can miss short episodes and do not prove general recovery or congestion-sampling compatibility.

All router directions have zero NonCanonical, SocketDrops, SendErrors, MissingTimestamps and PropagationOverflow, empty Error/ClockError, non-profiled packet-version-3 output, and ingress/egress lag maxima no greater than 1.536 ms, below the existing 5 ms validity criterion. Service FIFO overflow is observed network context, not an adapter-validity failure. The owned namespace/route/MTU and native export records remain private. Native offload limitations remain: physical-parent settings were preserved, inherited macvlan capabilities are not an all-offloads-disabled or full-calibration claim. Source/data/seed/route/credential pins are preserved in the registration.

The B matrix consumed 20 attempts; combined A/B consumed 41 against the original 48-attempt and six-hour ceilings. No replacement or extra B diagnostic transfer was used. The original 06:32 UTC setup clock was preserved. Cleanup of the temporary sudoers permission file requires the final native authentication step; network/process custody is already released.

Sent STREAM frame totals include repeat sends; retransmitted STREAM bytes cannot be isolated from the retained counters. Application repair and duplicate-useful-delivery counters are separately unavailable.

Recommendation: use this current factorial evidence to avoid attributing the historical CPU increase to ACK policy alone. Retain the historical cause as unresolved under GridCast issue #1719, and ground the narrowed ACK Frequency proposal #645 recommendation in the measured asymmetric-uplink benefit rather than a universal native CPU or throughput gain.
