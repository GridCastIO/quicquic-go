# Experimental multipath on Linux ARM64 (MP-ARM Q2, #1510)

[Q2 (#1510)](https://github.com/GridCastIO/quicquic-go/issues/1510) qualifies and activates the complete public multipath profile on native Linux ARM64 under the [accepted Q2 contract](../adr/2026-11-19-linux-arm64-multipath-implementation-plan.md#q2--qualify-and-activate-the-complete-linux-arm64-profile) at plan commit `01899d1971987be24b4a0c023e85812808a79fa5`. It executed the owner-approved [execution protocol](../adr/2026-11-30-linux-arm64-multipath-q1-protocol.md) (Q1, [#1509](https://github.com/GridCastIO/quicquic-go/issues/1509), merged commit `686978f2eb2fd64b631059277ecff5e86765cba5`) on its frozen activation candidate, under the human owner's separate [activation approval (#1510 comment 7304801172)](https://github.com/GridCastIO/quicquic-go/issues/1510#issuecomment-7304801172) on the [exact-result decision package (#1510 comment 7304347682)](https://github.com/GridCastIO/quicquic-go/issues/1510#issuecomment-7304347682). Linux amd64 and macOS 27 evidence and support records are unchanged, and no amd64 or macOS cost exception transfers to Linux ARM64.

## Public profile

The supported profile achieves full parity with Linux amd64 and Darwin 27 arm64: experimental, opt-in draft-21 QUIC v1 with at most two active or validating paths including path zero, exact granted native UDP sockets (`Transport.ConfigureMultipathIOV1`), default Reno primary/backup, and explicitly selected experimental BBR primary/backup or BBR aggregate (uncoupled paced byte round-robin, explicit `Path.SetLocalUseV1("active")`, backup exclusion, PTO precedence). Reno aggregate, an enabled `Config` listing QUIC v2, and excluded transport configurations stay refused with `ErrMultipathUnsupportedV1`. Disabled or unnegotiated connections, and granted connections that negotiate QUIC v2, stay ordinary.

The platform domain owned by `multipathPlatformAdmitted` (`multipath_api.go`) is now:
- `linux/amd64`,
- `linux/arm64` (per Q1 `D5` A: admitted without a runtime kernel allowlist or compiler-version parser), and
- `darwin/arm64` running Darwin kernel major `27` (macOS 27).

All other OS/architecture tuples (`linux/386`, `linux/arm`, `darwin/amd64`, non-27 Darwin majors, `ios`, `freebsd`, `windows`, `android`, etc.) remain refused before any grant or advertisement. Explicit grants (`Transport.ConfigureMultipathIOV1`) and enabled admission (all constructors and server-selected `GetConfigForClient`) share the single predicate; grant ownership/duration checks and Config controller/policy/version checks retain their existing owners. No separate ARM64 runtime endpoint, scheduler, or capability owner was added.

## Qualified venue and release applicability

Because `multipathPlatformAdmitted` admits `linux/arm64` without a kernel allowlist (`D5` A), the exact qualified environment is bounded example-level evidence from one bound native guest ([A0 venue receipt](2026-11-30-linux-arm64-a0-venue-receipt.md)):

- **Guest:** `infra-garm-warm-linux-arm64` (Lima `vz` VM on Apple M4 Max host, `12` vCPUs online & session `Cpus_allowed_list` `0-11`, `80 GiB` RAM, `lima.yaml` SHA-256 `dc617e1e1f46434aaffade7c55637a1a3e65aafd8bebd3319942441c055755ad`, `cloud-config.yaml` SHA-256 `0f9a1499399b1a362533944e66a8799492a4039736808ce2869d86feee8a6cf0`).
- **OS & kernel:** `Ubuntu 24.04.4 LTS` (`Noble Numbat`), cloud image serial `20260814`, kernel `6.8.0-142-generic` (`linux-image-6.8.0-142-generic` `installed 6.8.0-142.142`), `aarch64` 64-bit little-endian.
- **Prepared isolated Go toolchains (`GOTOOLCHAIN=local`):**
  - `go1.26.11` (`bin/go` `2c77b924...`, `compile` `fcd8ab38...`, `internal/poll/fd_unix.go` `689fb78b...`): X2, X3, X4 (`-race`), X5a–X5d.
  - `go1.27.4` (`bin/go` `59c65090...`, `compile` `4070e0e7...`, `internal/poll/fd_unix.go` `675f74e8...`): X1–X10 (all steps).
- **Peer execution venue (`D3` A):** Native guest `docker.io` `29.1.3` inside `infra-garm-warm-linux-arm64` (`Architecture: aarch64`, `KernelVersion: 6.8.0-142-generic`, `--network none`), sharing exact kernel `6.8.0-142-generic` with X2–X5 and X8–X10.
- **Availability:** Linux ARM64 multipath admission is on `main` after `v0.63.0` and is **unreleased**; `v0.63.0` admits only `linux/amd64`. Shipping Linux ARM64 requires the next minor release.

Other Linux ARM64 kernels, distributions, CPU architectures, virtual/physical NIC drivers, and Go toolchains are outside the observed evidence.

## Qualification results

- **Exact measured candidate (NEVER relabeled as final PR head):** `$SHA` = `b5a9c86ffc4f0674e09d0f3e5e11a87ea333e819` (`$TREE` = `1739dea9d7c9787c0ba31289fc501109bac4d3cf`).
- **Governing protocol:** `686978f2eb2fd64b631059277ecff5e86765cba5` ([PR #1625](https://github.com/GridCastIO/quicquic-go/pull/1625)).
- **Pre-collection quality gate:** Standards/Spec preparation pass + Round 1 RAS review `20261201T045608-3145ec8faed71ded59738d8b` verified clean at `b5a9c86ff`; hosted `D11` A run [46580931860](https://github.com/GridCastIO/quicquic-go/actions/runs/46580931860) passed on exact head `b5a9c86ff` for both Go `1.26.11` and Go `1.27.4`.
- **Venue & host-gate hygiene:** `a0_applicability == "bound"` verified at X1, X8, X9, and X10. The macOS competing-campaign host gate was clear (`contaminated=False`) before and after all 60 X8 instances, 2 X9 runs, and 28 X10 runs. **Zero replacements were used** across X1–X10.
- **Durable raw evidence archive:** Retained off-worktree on the venue host at `/Users/josh/.local/share/quicquic-go-evidence/mp-arm-q2-1510/` (`1,568` files, `61 MiB`, `SHA256SUMS.txt` verified).

### Results by step (X1–X10 on `b5a9c86ffc4f0674e09d0f3e5e11a87ea333e819`)

- **X1 (Host + Guest):** Verified `lima.yaml` & `cloud-config.yaml` SHA-256, kernel `6.8.0-142-generic` (`installed 6.8.0-142.142`), `Ubuntu 24.04.4 LTS`, serial `20260814`, CPUs `0-11`, all 10 `A0_VENUE_PACKAGES`, and both A0 Go pin digests (`a0_applicability: "bound"`). Clean checkout at `$SHA`/`$TREE`; `TestOrdinaryCostAdmission` and `TestOrdinaryCostLinuxARM64Admission` passed; `435/435` Python accounting tests passed.
- **X2 (`go1.26.11`, `go1.27.4`):** **12/12 PASS** (`mode: run`, `profile: full`, `arch: arm64`, `full_qualification: true`, `failure: null`, zero `cleanup_error`, invoking UID `501`, `retry-fallback` guest UID `0` per `C-021` A).
  - All 6 injected classes (`eagain-to-deadline`, `queued-expiry`, `retry-fallback` × 2 pins) achieved `traversal: true` with real `strace` `sendmsg` `EAGAIN` injection (traced returns `0.71–5.18 ms`, separated from the 20 ms uninstrumented bound; `retry-fallback` verified real `EPERM` + injected `EAGAIN` + `simulated_gso_eio: 1`).
  - All 6 uninstrumented classes (`expired-before-dispatch`, `shutdown-join`, `request-contention` × 2 pins) passed well under `20.0 ms` (`0.009–0.640 ms`): `shutdown-join` recorded `marked_group_datagrams: 128`, `marked_witnessed: 1`, `active_close_return_after_close_ms: 0.0425 / 0.0421 ms`, client/server joins `0.070–0.257 ms`, and post-join caller write/deadline authority; `request-contention` recorded `refusals: 17,225 / 17,247`, `marked_group_datagrams: 4`, `marked_witnessed: 78 / 81`, `pressure_marked_witnessed: 41 / 32`, and separate 1 s pressure facts `pressure_stack_samples: 191 / 190`, `pressure_stack_waits: 0`, `pressure_sndbuf_errors: 0` (UDP `ENOBUFS` was not observed and stays an explicit residual).
- **X3 (`go1.26.11`, `go1.27.4`):** **19/19 PASS** (`0` skips, `0` fails) on both pins, covering IPv4/IPv6/dual-stack ECN and packet-info destination addresses, deterministic IPv4 `IP_PKTINFO` `ifIndex == 7` inheritance (`TestGROReadPacketInfoInheritance`, `C-022` A), GSO, transport-owned vs caller-supplied GRO, native UDP loopback, and independent platform-partition checks.
- **X4 `-race` (`go1.26.11`, `go1.27.4`):** **PASS** with zero races and zero skips on both pins:
  - **X4a (root):** `123/123` passed (all 42 mandatory `C-013` root names confirmed in `-test.list` and JSONL).
  - **X4b (`./internal/ackhandler`):** `64/64` passed (all 8 mandatory `C-013` BBR names confirmed in `-test.list` and JSONL).
- **X5 (`go1.26.11`, `go1.27.4`):** **PASS** on both pins:
  - **X5a (root):** `113` passed, `1` expected skip (`TestMultipathPublicRefusal`); all 23 individually named Q1 acceptance witnesses passed.
  - **X5b (`./http3`):** `2` passed, `1` expected skip (`TestMultipathHTTP3PublicRefusal`).
  - **X5c (`QUIC_GO_DISABLE_ECN=true`):** `2/2` passed (`0` skips).
  - **X5d (`./integrationtests/self`, `-version=1` & `-version=2`):** `224` passed in all 4 logs, with exact expected skips (`TestMITCorruptPacketsRandom`, `TestMultiplexingServerAndClientOnSameConn`, and all 3 `TestHandshakeWithPacketLoss/drop_1/3_of_packets_in_direction_*` random-loss subtests).
- **X6 (`go1.27.4`, guest Docker `6.8.0-142-generic`):** Immutable `linux/arm64` peer image `sha256:368e453e0a6513844a7aca1e5e9e3a30fdf6d27e527194341847c82b200b5df9` (`picoquic fbd46d9a1f54ebf9397f2ee6355b5019ab379fb7`, `PicoTLS e446233b4100ebcdec60901c05bfb7f4cd369c5d`, Go `1.27.4` archive `33925829...`, build-time P2 witness unit tests passed). Ordinary control (`client` & `server`), matrix discovery (`TestPicoquicMultipathMatrix`), and `--validate-native` all reported `status: "pass"`.
- **X7 (`go1.27.4`, guest Docker `6.8.0-142-generic`):** **28 independent peer cases + 1 separate `negotiated-zero` receipt PASS**, all 3 `--validate-matrix` receipts reported `status: "pass"`:
  - `X7-reno`: `16/16` cases + `negotiated-zero` (`independent_peer: false`).
  - `X7-bbr-pb`: `6/6` cases (`useful-transfer`, `abandon-reopen-late-feedback`, `same-id-migration-rebinding` × `client`/`server`).
  - `X7-bbr-agg`: `6/6` cases. **First live ARM64 P2 peer-callback aggregate ingress witness confirmed:** `useful-transfer/client` recorded `6` peer-callback `ingress v1 datagram` receipts across paths `['0', '1']`; `useful-transfer/server` recorded `10` receipts across paths `['0', '1']` while both paths stayed live and active.
- **X8 (`go1.27.4`, 30 pairs / 60 instances, `ordinary-cost-T27.test` SHA-256 `a18065df6faee497a547c598376ac6300ba5bfe89fa463fb6be43c27603effd2`, `a0-rebuild-from-candidate/v1`, CPUs `0-3`/`4-7`/`0-7`, `0` replacements):**
  All 60 arm records passed `summary.json` `passed: true`, `ordinary_cost.workload_failures == []`, `C-011` explicit `multipath_negotiated` verification on both `server.connections` & `client.flows`, exact `gso_capable` matching (`true` on GSO-on/mixed/pressure, `false` on `*-off`), zero hard failures, and `foreign_cpu_s` `0.13–1.09 s` / 60 s (`host_core_attribution: untraced`).

  | Controller / Cell | Mode | Goodput med [min–max] (≥0.95) | CPU/B med [min–max] (≤1.10) | Ctrl p99 margin (≤0) | Send p99 margin (≤0) | Opted-in RSS max (≤1.10) | Raw R18 verdict / Disposition |
  | --- | --- | --- | --- | --- | --- | --- | --- |
  | `reno / stream-gso-on` | Judged | `1.0096` [0.970–1.020] | **`1.1113`** [1.109–1.163] | `-967.2 µs` | `-1008.2 µs` | `1.0098` | Raw FAIL (CPU +1.13%); accepted (`Q2-1 = A`) |
  | `reno / stream-gso-off` | Judged | `1.0421` [0.973–1.053] | `0.9497` [0.932–1.006] | `-852.5 µs` | `-852.5 µs` | `1.0096` | PASS |
  | `reno / datagram-batch-on` | Judged | `0.9804` [0.969–0.994] | `1.0747` [1.070–1.096] | `-934.5 µs` | `-1014.3 µs` | `1.0115` | PASS |
  | `reno / datagram-batch-off` | Judged | `1.0255` [1.018–1.039] | `0.9414` [0.938–0.958] | `-705.1 µs` | `-1000.0 µs` | `1.0052` | PASS |
  | `reno / mixed-bulk` | Judged | `0.9500` [0.848–0.976] | **`1.1657`** [1.157–1.269] | `-1065.5 µs` | `-942.7 µs` | `1.0233` | Raw FAIL (CPU +6.57%); accepted (`Q2-1 = A`) |
  | `reno / stateless-pressure` | Judged | `0.9914` [0.965–1.005] | **`1.1297`** [1.127–1.159] | `-1000.0 µs` | `-1008.2 µs` | `1.0141` | Raw FAIL (CPU +2.97%); accepted (`Q2-1 = A`) |
  | `bbrv3 / stream-gso-on` | Reported | `1.0353` [0.989–1.081] | `1.0687` [1.056–1.094] | `-1229.4 µs` | `-1016.4 µs` | `1.0102` | Reported; accepted (`Q2-2 = A`) |
  | `bbrv3 / datagram-batch-on` | Reported | `0.9480` [0.914–1.017] | `1.1154` [1.061–1.121] | `-672.3 µs` | `-998.0 µs` | `1.0234` | Reported; accepted (`Q2-2 = A`) |
  | `bbrv3 / mixed-bulk` | Reported | `0.9732` [0.789–1.006] | `1.1597` [1.102–1.312] | `-1065.5 µs` | `-1000.0 µs` | `1.0178` | Reported; accepted (`Q2-2 = A`) |
  | `bbrv3 / stateless-pressure` | Reported | `1.0911` [1.026–1.099] | `1.0478` [1.042–1.078] | `-1655.4 µs` | `-1147.5 µs` | `1.0092` | Reported; accepted (`Q2-2 = A`) |

  On the two syscall-heavy GSO-off Reno cells, the opted-in native endpoint used 5–6% less CPU per useful byte than unregistered (`~118.5 s → ~115.5 s`). On the three GSO-on STREAM-bearing Reno cells (~1.18 GB/s loopback throughput), the server was not syscall-saturated (`95–97 s` CPU), so the sole-writer goroutine handoff/wake overhead added `+10–13 s` CPU / 60 s (`stream-gso-on` `1.1113`, `stateless-pressure` `1.1297` with matched resets `~326k vs ~337k`, and `mixed-bulk` `1.1657` with the negotiated 2-path background flow). All goodput, control/send-call p99 latency, and RSS checks passed across every Reno cell.
- **X9 (`go1.27.4`, `--retired-lifecycle closed`, 2 runs, `0` replacements):** **PASS** (`check_lifecycle` + `match_lifecycle`), with `state_before == state_after`, path `0` live/validated/primary/active at `negotiated-idle`, backup path `1` live/validated/backup at `validated-backup` and `closed` at `retired`, separate `transport_detachment`, and complete `grant_joins`:
  - `reno`: `negotiated-idle` `491,264 B` / `15,380 kB` (`15,749,120 B`), `validated-backup` `784,808 B` / `16,008 kB` (`16,392,192 B`), `retired` `824,040 B` / `16,424 kB` (`16,818,176 B`).
  - `bbrv3`: `negotiated-idle` `2,420,568 B` / `15,716 kB` (`16,093,184 B`), `validated-backup` `3,051,112 B` / `16,712 kB` (`17,113,088 B`), `retired` `2,749,400 B` / `16,988 kB` (`17,395,712 B`).
- **X10 (`go1.27.4`, BBRv3 4-arm A/B/C/E, `udprelay-T27` SHA-256 `9e524ad41b6fd10db945607a717b868073f75d955953d4ca745af6e56b622c62`, CPUs `0-3`/`4-7`/`8-9`, counters `0-9`, 28 runs, `0` replacements):** **ALL 3 B11 GATES PASS** (`C-003` row readback verified identically on all 28 runs; `foreign_cpu_s` `0.52–1.12 s`; `disjoint` `better_single = single-a` at median `331.91 MB` vs `single-b` `331.53 MB`):
  - **Gate 1 (`disjoint` `aggregate / single-a`, ≥ `1.20`):** rounds `[2.002931, 1.990458, 2.000543]` → median **`2.000543`** (**PASS**).
  - **Gate 2 (`disjoint` `aggregate / pair`, ≥ `0.95`):** rounds `[0.993543, 0.995839, 1.001685]` → median **`0.995839`** (**PASS**).
  - **Gate 3 (`shared` competitor beside `aggregate / pair`, ≥ `0.90`):** rounds `[1.141975, 1.149895, 1.027665]` → median **`1.141975`** (**PASS**).
  - **Reported `unequal` (`N=1`, seed `1493`):** `single-a` `318.74 MB` (`303.74 MB` STREAM / `15.00 MB` DATAGRAM, obj p99 `968.5 ms`, dgram p99 `17.8 ms`, max gap `11.9 ms`), `single-b` `153.59 MB` (`138.59 MB` / `15.00 MB`, obj p99 `2,122.2 ms`, dgram p99 `41.9 ms`, max gap `32.7 ms`), `pair` `500.65 MB` (`485.65 MB` / `15.00 MB`), `aggregate` `494.33 MB` (`479.33 MB` / `15.00 MB`, obj p99 `671.1 ms`, dgram p99 `52.4 ms`, max gap `16.7 ms`).

### Combination verdicts

- **Reno primary/backup (default):** qualified under owner approval `Q2-1 = A`, `Q2-3 = A` ([#1510 comment 7304801172](https://github.com/GridCastIO/quicquic-go/issues/1510#issuecomment-7304801172)). X1–X7 and X9 passed; X8 passed goodput, latency, RSS, GSO-off, and `datagram-batch-on`, with the 3 Reno GSO-on CPU-ratio misses (`1.1113`, `1.1297`, `1.1657`) accepted as measured and recorded honestly as Linux ARM64 residuals.
- **BBR primary/backup (experimental):** qualified under owner approval `Q2-2 = A`, `Q2-3 = A`. X1–X7 (6/6 independent peer cases) and X9 passed; X8 reported BBRv3 observations accepted as measured while BBR retains its unqualified controller status.
- **BBR aggregate (experimental):** qualified under owner approval `Q2-2 = A`, `Q2-3 = A`. X1–X7 (6/6 independent peer cases with live both-role P2 peer-callback ingress on paths `0` and `1`) and all 3 X10 B11 aggregation gates (`2.000543`, `0.995839`, `1.141975`) passed.

### Post-collection changes (Freeze Rule 3)

No measurement above is relabeled as executed on the final PR head. Every native qualification result was collected on exact frozen candidate **`b5a9c86ffc4f0674e09d0f3e5e11a87ea333e819`** (`$TREE` `1739dea9d7c9787c0ba31289fc501109bac4d3cf`). The bounded post-collection diff from `b5a9c86ff` to the final PR head changes **zero** production Go files, non-retired tests, Python measurement drivers, `Dockerfile`, or GitHub Actions workflows, and contains strictly Q1 Freeze Rule 3 items:
1. Support publication and frontier metadata: this receipt (`docs/audits/2026-12-01-linux-arm64-multipath-q2-support.md`), `README.md`, `docs/usage.md`, `CHANGELOG.md`, `interop/multipath/README.md`, `docs/adr/2026-11-19-linux-arm64-multipath-implementation-plan.md`, and `docs/adr/2026-11-19-linux-arm64-multipath-program.md`.
2. Post-archive retirement (deletion) of the tag-isolated ARM-specific pre-activation verification aid `ordinary_cost_linux_arm64_private_smoke_test.go` (`-tags 'ordinarycost ordinarycost_arm64_private_smoke'`, never compiled into any qualified binary), per Q1 `D12` A and Retirement Policy. All shared tools (`Dockerfile`, `peer.c`, `run.py`, `ordinary_cost.py`, `topology_comparison.py`, `relay/`, Go measurement fixtures) and maintained `native_qualification.py` are preserved.

## Continuing native Linux ARM64 coverage

Two owner-approved maintained verification aids run on GitHub-hosted `ubuntu-24.04-arm` (`linux/arm64`) as continuing regression coverage (never a substitute for pinned-kernel qualification):

1. **[`.github/workflows/multipath-linux-arm64.yml`](../../.github/workflows/multipath-linux-arm64.yml) (`D11` A):** Runs on `push` (`main`, `v*`) and `pull_request` across Go `1.26.11` and `1.27.4` (`GOTOOLCHAIN=local`, exact PR head checkout, verified `uname -m == aarch64` and `GOVERSION`), executing skip-sensitive `-json` checks for X3 (19 tests including `TestGROReadPacketInfoInheritance`), X4 `-race` (independent 42-root + 8-ackhandler `C-013` minimum inventory), and X5a–X5c (all 23 individually named X5a witnesses, rejecting any subtest skip and allowing only exact top-level `TestMultipathPublicRefusal` & `TestMultipathHTTP3PublicRefusal` skips). Owned by transport test/integration maintainer; retires only on equivalent native ARM64 CI replacement or Linux ARM64 profile removal.
2. **[`.github/workflows/multipath-interop-linux-arm64.yml`](../../.github/workflows/multipath-interop-linux-arm64.yml) (`D12` A):** Runs `linux-arm64-docker` Reno 16-case + `negotiated-zero` on path-filtered ready PRs (`multipath*.go`, `native_*.go`, `sys_conn_*.go`, `interop/multipath/**`, `go.mod`, `.github/workflows/multipath-interop*.yml`), weekly `schedule`, and `workflow_dispatch` (with optional `include_bbr` input for BBR primary/backup 6 + BBR aggregate 6 cases). Owned by transport integration/interop maintainer; retires only on equivalent independent Linux ARM64 peer coverage or profile removal.

## Limitations and accepted residuals

- **Reno GSO-on CPU residuals (`Q2-1 = A`):** On `infra-garm-warm-linux-arm64` loopback, opted-in Reno missed the `≤ 1.10` CPU-per-useful-byte ceiling on `stream-gso-on` (`1.1113`), `stateless-pressure` (`1.1297`), and `mixed-bulk` (`1.1657`). These exact figures are accepted residuals, not relaxed tolerances for future changed workloads.
- **No hardware-NIC UDP offload claim:** Guest `eth0` reports `tx-udp-segmentation: off [fixed]` and `generic-segmentation-offload: off [requested on]`. Loopback GSO/GRO socket engagement was witnessed in X3 and X8, but no physical-NIC offload claim follows.
- **Unobserved UDP `ENOBUFS`:** X2's 1 s uninstrumented actual-pressure observation recorded `pressure_stack_waits: 0` and `pressure_sndbuf_errors: 0` on both Go pins; native UDP `ENOBUFS` remains an explicit unobserved residual.
- **Shared-guest host attribution:** Guest vCPU IDs `0-11` do not identify host Apple M4 Max performance vs efficiency core placement (`host_core_attribution: untraced`).
- **BBR status & metrics:** BBRv3 remains experimental and unqualified; `ConnectionStats().PacketsLost` is unavailable (`null`) on BBR; `go_heap_live` is live heap after a forced GC, not resident memory; the topology relay forwards payloads only (no ECN or IP metadata).
- **Bounded example-level scope:** All native results are example-level for one guest (`Ubuntu 24.04.4 LTS`, kernel `6.8.0-142-generic`), two Go pins (`1.26.11`, `1.27.4`), and candidate `b5a9c86ff`. They make no universal performance, fairness, or arbitrary-kernel guarantee.
