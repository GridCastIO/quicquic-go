# Integration and platform guide

Start with the [local stream example](../README.md#try-a-quic-stream) or [install the stable release](../README.md#adopt-quicquic-go). For existing applications, follow the [migration guide](#migrate-to-quicquic-go). The [QUIC](https://pkg.go.dev/github.com/GridCastIO/quicquic-go) and [HTTP/3](https://pkg.go.dev/github.com/GridCastIO/quicquic-go/http3) references describe published APIs. [Upstream documentation](https://quic-go.net/docs/) describes upstream quic-go.

## Choose an API

- For reliable, ordered bytes within a stream, open a bidirectional stream with `Conn.OpenStreamSync`. Write data or close the send side so the peer can accept it with `Conn.AcceptStream`.
- For messages that can tolerate loss, set `Config.EnableDatagrams` on the receiver and call `Conn.ReceiveDatagram`. On the sender, check `conn.ConnectionState().SupportsDatagrams.Remote` after the handshake. Handle errors from `Conn.SendDatagram` even when the peer advertises support. Each message must fit in one packet and successful admission does not guarantee delivery.
- For HTTP requests, use `http3.Transport` and `http3.Server`. See [error handling](../http3/README.md#error-handling) before adapting QUIC error checks.

For application-owned UDP sockets, read [packet I/O and socket ownership](#packet-io-and-socket-ownership) before enabling offloads or [experimental multipath QUIC](#experimental-multipath-quic).

## Release and main selection

| Revision | Included behavior | Evidence and adoption boundary |
| --- | --- | --- |
| `v0.62.1-fast.8` (`8095c72244755f0c1e24f4158253bf09cfbe6e17`) | Eleven-slice bundle, corrected BBR sender and Reno undo; excludes adaptive application-loss thresholds | Published October 23, 2026, with candidate-specific memory, baseline and Linux readiness decisions |
| `v0.62.1-fast.9` (`0f717339f767df5d2e4091b2515266d61f66e2ac`) | Fast.8 plus the idle path-MTU timer fix only; excludes adaptive application-loss thresholds | Published October 25, 2026, from an approved maintenance branch; inherits fast.8 limitations and adds exact-source timer-fix validation |
| `v0.62.1-fast.10` (`24d75daf288469e454f55717ec20463eaf87675a`) | Full main rollup: experimental jumbo and multipath/BBR, DATAGRAM APIs and 128-entry send queue, adaptive loss thresholds, November correctness and storage improvements | Published November 16, 2026; exact-source release validation, no consumer performance qualification; [inventory and limits](releases/v0.62.1-fast.10.md) |
| `v0.63.0` (`29e02d690fb13ef1e60756bfc5700a07a48d3cfe`) | Fast.10's source with the identity transition: module `github.com/GridCastIO/quicquic-go`; retracts inherited versions | Published November 17, 2026; exact-source release validation, no consumer performance qualification; [release record](releases/v0.63.0.md) |
| `v0.64.0` (`287dbf08b87dd36ecaf22e837dbf84f398997ddd`) | JR1 jumbo recovery, experimental macOS 27 & Linux ARM64 multipath, Darwin native batching, DATAGRAM/0-RTT alignment, complete `ReceiveStream` remote-close draining, opt-in HTTP/3 drained-connection shutdown, and 5 adopted upstream fixes | Published December 2, 2026; exact-source release validation, E3/E4 jumbo qualification waivers carried from `3bb45d0372`; [release record](releases/v0.64.0.md) |
| `v0.65.0` (`369be5b30c041b01345234fc600f8abe3a8fac60`) | Negotiated ACK Frequency, stream FIN acknowledgment and graceful DATAGRAM discard, stricter TLS session-ticket and transport-parameter errors, acknowledged-byte Reno growth, 64 KiB Handshake/1-RTT `CRYPTO` windows, and 5 adopted upstream changes | Published December 8, 2026; exact-source release validation, most new fixes have hosted CI evidence only; [release record](releases/v0.65.0.md) |
| `v0.65.1` (`a23cd5cd6dc65832af225199adb6dddc9558745a`) | Go dependency updates, path ECN fixes and experimental BBRv3 draft-07 | Published December 13, 2026 UTC. See the [release record](releases/v0.65.1.md) for validation and rebuild guidance. |
| `v0.65.2` (`5d7bdd23e18fdc19c5d4a2fb27b3e559864fc409`) | Ordinary 1-RTT bulk sender `Conn.run` CPU reduction and documentation updates | Published December 16, 2026 UTC. See the [release record](releases/v0.65.2.md) for validation and upgrade guidance. |
| `v0.66.0` (`926ee45d48687cb1d6b5adda6c143db8fc859275`) | RFC 9368 / RFC 9369 `version_information`, non-mutating `*Config` clamping, stream-limit race fix, memory/resource-exhaustion bounds, transport-parameter fixes, and control-frame coalescing | Published December 17, 2026 UTC. See the [release record](releases/v0.66.0.md) for validation and migration guidance. |
| `v0.66.1` (`5e0a3d352adf3c2c1a7cc84b812e077609475771`) | Multipath detachment, late retirement ACKs, loss statistics, HTTP/3 SETTINGS, BLOCKED frames, Retry tracing and dependencies | Published December 20, 2026 UTC. See the [release record](releases/v0.66.1.md). |
| `v0.67.0` (`e1f8e53c983ef5232bc1196b59c1c2edc56008c6`) | First-packet check `CheckInitialPacketV1`, packets no longer sent under retired connection IDs, stream acknowledgment and memory fixes, HTTP Datagram negotiation and HTTP/3 client fixes | Published December 28, 2026 UTC. See the [release record](releases/v0.67.0.md) for validation and upgrade guidance. |
| `v0.67.1` (`8909f712034a251a123c99c043b755a94a27a797`) | One setup reservation for a connection attempt that was sent a Retry | Published December 29, 2026 UTC. See the [release record](releases/v0.67.1.md) for validation and upgrade guidance. |
| `main` | Includes v0.67.1; subsequent development must be assessed at its exact revision | Development branch; release validation and historical measurements do not automatically transfer |

Select an explicit tag such as `v0.67.1`. The [changelog](../CHANGELOG.md) separates released behavior from development work. For `main` or a pseudo-version, check that exact revision. The fast series used a different module path and ended at fast.10. A higher prerelease suffix did not guarantee inclusion of every intervening change. See the [implementation closeout (#971)](https://github.com/GridCastIO/quicquic-go/issues/971) and [recovery assessment (#962)](https://github.com/GridCastIO/quicquic-go/issues/962) for the limits of the comparisons.

Reno remains the default. BBRv3 is experimental, opt-in and unqualified. The [full Q2 campaign (#599)](https://github.com/GridCastIO/quicquic-go/issues/599#issuecomment-7440220400) was retired. Earlier measurements and exceptions apply only to the recorded candidates and workloads. Each consumer owns its certification and adoption decisions.

## Negotiated ACK frequency

This API shipped in [v0.65.0](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.65.0) ([changelog](../CHANGELOG.md#v0650--2026-12-08)); `v0.64.0` and earlier releases do not include it.

Call `Config.ConfigureAckFrequencyV1(true, 0)` on a bulk receiver to advertise a minimum ACK delay of 1 ms. Call `Config.ConfigureAckFrequencyV1(true, 16)` on its sender to request groups of up to 16 ack-eliciting packets. The sender also advertises receive support. Each direction uses the peer's transport parameters from the current connection. With the zero-value configuration, both endpoints use ordinary ACKs. Selecting the extension together with multipath or a transport-wide `ConfigureAckThresholdV1` policy produces a configuration error, including refusal on a conflicting `GetConfigForClient` selection. [IETF draft-14](https://datatracker.ietf.org/doc/html/draft-ietf-quic-ack-frequency-14)

The receiver uses ordinary ACK rules until a valid request arrives. Once active, the wire threshold counts the number of ack-eliciting packets it can leave unacknowledged. A threshold of 15 therefore requests an ACK on packet 16. The requested delay runs from the oldest pending ack-eliciting packet. Reordering, the first CE mark in a run of congestion marks, resumption after idle, and an explicit immediate request can trigger earlier feedback. The advertised minimum constrains what a peer may request. The shipped local receiver policy retains its own two-packet, 1 ms timer and its 2–32 packet threshold.

While ACK Frequency protects the receiver’s ACK history, it can retain up to 64 disjoint packet-number ranges. At that limit, a packet that would add a 65th range can be refused before its frames reach the application. A packet that fills a gap can merge two ranges, and confirmation of an outstanding ACK report can free space for later packets. The sender can retransmit STREAM bytes. An application DATAGRAM in the refused packet is lost even if a later DATAGRAM is delivered.

A valid standalone 1-RTT ACK, optionally accompanied by PADDING, can still reach recovery when its carrier is refused. The receiver counts the carrier once in `Conn.UnprocessedPacketDropsV1`. Its `transport:packet_dropped` qlog event carries the packet number, the usual `dos_prevention` trigger, and `details.recovery_ack_processed: true`. The detail records successful ACK processing even when the ACK repeats earlier feedback.

After handshake confirmation and an RTT sample, the sender targets roughly four ACKs per congestion window. It chooses among groups of 2, 4, 8, and 16 within the configured cap, asks for feedback on the first packet-number gap, and requests a delay near one quarter of smoothed RTT. The delay is bounded by the peer's advertised minimum, its original maximum, and a local target ceiling of 25 ms. Only one logical request is outstanding at a time. A 1-RTT probe timeout (PTO) can request immediate feedback even when the current policy delays ordinary ACKs. While a new delay is outstanding, recovery uses the larger of the acknowledged and outstanding values to protect against premature timeouts. An ACK for any copy of the current sequence confirms the delay, including a late ACK for a packet that recovery had declared lost. If repeated losses fill the receipt history, the sender renews the same policy with a new sequence and carries the conservative delay forward.

Less frequent ACKs change the timing and size of delivery samples. Reno continues to account for newly acknowledged packets, while BBRv3 samples delivery over the packet send and acknowledgment intervals. Recovery tests use a controlled clock to check delivered bytes and BBRv3 rate samples with grouped ACKs, and the three-PTO persistent-congestion boundary across a change in requested delay. Reno remains the library default and BBRv3 is experimental.

The 15-transfer comparison ran on revision `696843d7`, before the receive-history and Windows peer-confirmation corrections. On its 600 ms RTT link with a 2 Mbit/s return path and BBRv3 at both ends, negotiated ACKs reduced receiver ACK-only packets/GiB by 85.47%, increased verified goodput by 13.85% and reduced application p95 latency by 64.79% versus ordinary ACKs. Compared with enabling the shipped local threshold of 16 on the receiver alone, negotiation used 33.92% fewer ACK-only packets, with 0.70% lower goodput and 0.35% higher p95. Each percentage is the median of five paired comparisons on this workload. [15-transfer results for #645](audits/ack-frequency-645/README.md) · [Independent peer and recovery tests](audits/ack-frequency-645/interop.md) · [Earlier two-ended local-policy measurements for #619](audits/ack-overhead-619/README.md)

The draft wire behavior, receiver logic and recovery regressions are candidates for discussion with upstream quic-go. The versioned API, transport-local threshold interaction and BBRv3 policy are specific to quicquic-go. The current IETF revision and a matching independent peer should be rechecked before an upstream submission.

## Packet I/O and socket ownership

Receive coalescing is enabled on transport-created sockets and on supported external Linux and Windows sockets explicitly registered through `ConfigureExternalPacketIOV1`. External permission requires exclusive packet I/O and terminal socket disposal by the existing owner. Registration does not transfer close ownership, and `Transport.Close` does not restore ordinary raw reads; borrowed sockets intended for reuse must not grant receive-coalescing permission. The [registration API comments](../external_packet_io.go) define the exact contract.

For reusable sockets, `NewManagedPacketEndpointV1` creates an endpoint with exclusive leases. `ConfigureManagedPacketIOV1` binds a lease to the transport. Managed Linux and Windows endpoints retain a normalizing receiver across leases, so endpoint/lease `ReadFrom` continues returning one UDP datagram. Lease close interrupts and joins its I/O and permits reuse; `Transport.Close` alone does not release the lease. Lease return discards already consumed QUIC storage without draining kernel-queued traffic. Endpoint close is terminal. See the [managed endpoint contract](../managed_packet_endpoint.go).

`ConfigureFixedPeerV1` fixes a transport's permitted UDP peer before initialization, guarding receive, ordinary/batched/stateless output and alternate paths. It does not authenticate peer identity or enable migration. The [fast.7 changes and compatibility notes](releases/v0.62.1-fast.7.md#changes-and-compatibility) describe opt-in network admission, setup admission, candidate selection and receive phases. For delegated network admission, see “Bundle behavior and consumer decisions” in the [published fast.8 notes](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.62.1-fast.8).

A program that reads datagrams from its own socket can call `CheckInitialPacketV1` before it passes one to a transport. It reports whether the datagram can start a connection at all, and whether a token proves the client's IP address. See the [function comment](../initial_packet.go) for the settings it needs and for what the result doesn't cover.

See [Experimental multipath QUIC](#experimental-multipath-quic) for socket grants, constructor behavior, transport-wide routing, shutdown and the 4,096-participant limit.

## Experimental multipath QUIC

### Supported configurations

Multipath V1 is disabled by default. It supports draft-21 over QUIC v1 on Linux amd64, Linux arm64 and Apple silicon running macOS 27 (Darwin 27). The limit is two paths, including path zero.

| Policy | Controller | How to select it |
| --- | --- | --- |
| Primary/backup | Reno (default) or BBRv3 | Call `Config.ConfigureMultipathV1(true, 2, "primary-backup")`. For BBRv3, also call `Config.SetCongestionControlV1("bbrv3")`. |
| Aggregate | BBRv3 only | Call `Config.SetCongestionControlV1("bbrv3")` and `Config.ConfigureMultipathV1(true, 2, "aggregate")` in either order. |

BBRv3 is experimental and unqualified. Review the [platform evidence and accepted costs](#platform-evidence) before adoption.

When enabling multipath, specify one or two paths and one of the two policies above. Other values return `ErrMultipathInvalidConfigV1`. Constructors recheck the controller and policy together. Switching back to Reno while aggregate is selected returns `ErrMultipathUnsupportedV1` at construction.

### Configuration and socket lifetime

Configure multipath before dialing or listening. Direct QUIC admission returns `ErrMultipathUnsupportedV1` for unsupported platforms, an explicit `Config.Versions` list containing QUIC v2, fixed-peer or network admission, candidate groups, send-thread QoS, packet ceilings and external or managed packet I/O. The HTTP/3 client rejects a list of multiple versions before QUIC admission. If `GetConfigForClient` selects an unsupported configuration, the server refuses the connection.

- The `Addr` helpers and the default HTTP/3 client grant the sockets they own.
- For your own socket, use an explicit `Transport` with an exact, unconnected `*net.UDPConn`. Before initialization, call `Transport.ConfigureMultipathIOV1(maxWriteDuration)` with a duration from 1 ms to 1 s inclusive. Check that the grant succeeds. Plain `Dial`, `Listen` and HTTP/3 `Server.Serve` refuse multipath on caller-supplied sockets.

A context error from `OpenPathV1` or `MigrateV1` can return before cleanup finishes. On `v0.66.1` and other builds with the [detachment fix (#1878)](https://github.com/GridCastIO/quicquic-go/issues/1878), a successful `Conn.WaitTransportDetachedV1(ctx, t)` after the call returns means the attempt can no longer use `t` to send for or destroy this connection.

**On `v0.66.0` and other builds without the fix**, an earlier attempt can still attach after a successful wait. If that is possible, keep the target transport open while the connection must survive.

When the fix is present or no earlier attempt can still attach, use this shutdown sequence to preserve connections on other paths.

1. Prevent new path opens, migrations and retries onto that transport through the end of `Transport.Close`. Wait for any calls already targeting it to return.
2. Abandon the paths using that transport or, on the client, migrate them to another granted transport. For each multipath connection you want to preserve, wait for `Conn.WaitTransportDetachedV1(ctx, t)` to succeed. This observes detachment without initiating it. Account for other connections and listeners before closing the transport.
3. Call `Transport.Close`. For a socket you own, wait for `Transport.WaitMultipathIOStoppedV1(ctx)` to succeed before resuming control of writes and write deadlines. A timeout on either wait only stops waiting.

### Qualification and path selection

After the handshake, check `Conn.MultipathNegotiatedV1`. A connection that negotiates QUIC v2 or whose peer does not negotiate multipath stays ordinary. Successful negotiation starts with path zero. To use a second path, configure both endpoints for two paths.

1. **Client.** Call `client.OpenPathV1(ctx, secondTransport, serverAddr)` with a granted transport whose effective local connection ID length matches the connection and a known server `*net.UDPAddr`. The address must route to the same server `Transport` that accepted the connection. A separate listener cannot route probes for this connection. Use the original dial address only if the peer permits migration to its handshake address. Success returns a validated `*Path`. Only the client can open a path. `Conn.AddPath` is for ordinary migration.
2. **Server.** Find the peer-created path in `server.PathsV1()`. Check `Path.StateV1()` for a live, validated path. Refresh the snapshot when `server.PathChangesV1()` signals a change.
3. **Each sender.** Additional validated paths start as local backups. For aggregate scheduling, call `path.SetLocalUseV1("active")` on each additional path you intend to use concurrently. Check the returned error and inspect `Path.StateV1()` for local use. While an active path is eligible, backups do not carry ordinary aggregate traffic. Probe timeouts retain precedence.

Isolate these project-specific calls in an integration adapter.

### Transport-wide effects

The grant covers every connection dialed or accepted on the transport, including ordinary connections. All of them and `Transport.WriteTo` send through the native socket writer.

For connections, an expired local queue or write deadline signals backpressure. The connection stays open subject to its usual handshake, idle and path-validation timeouts. `WriteTo` returns `ErrMultipathBackpressureV1`, plus `ErrMultipathDeadlineV1` when its deadline expired. Neither error proves the packet was unsent.

Each endpoint has a limit of 4,096 participants shared by ordinary and multipath connections. A connection takes one on its own transport and one on each other granted transport it sends from through `Conn.OpenPathV1`, `Path.MigrateV1` or `Conn.AddPath`. Closing a connection may take time to free its participant.

When a transport has no free participants, these limits apply.

- A dial on that transport fails with `ErrMultipathResourceLimitV1`. The server refuses a new connection with `CONNECTION_REFUSED` or drops the first packet if it cannot send the refusal in time.
- If a connection needs a new participant, opening a path from that transport or migrating to it returns `ErrMultipathResourceLimitV1`. An `AddPath` probe from that transport waits for its probe timer to retry.

### Platform evidence

Darwin arm64 and Linux arm64 support shipped in [v0.64.0](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.64.0) (see the [v0.64.0 changelog](../CHANGELOG.md#v0640--2026-12-02)); `v0.63.0` and `fast.10` admit only Linux amd64. Fast.9 did not include multipath.

On Linux amd64, Reno was qualified with Go 1.26.11 and 1.27.4 on the recorded Ubuntu 26.04.1 image with kernel `7.0.0-30-generic`; another toolchain or kernel is outside the tested evidence.

Linux amd64 qualification draws on the [native receipt](audits/2026-11-03-multipath-e6-receipt.md), carried to Go 1.26.11 and 1.27.4 by the [November compiler reassessment](adr/2026-10-24-multipath-endpoint-plan.md#november-go-patch-reassessment), with its [writer-yield supplement](audits/2026-11-12-native-writer-yield-r21/README.md), the [independent interoperability receipt](audits/2026-11-09-multipath-r17-receipt.md) and the [ordinary-peer cost receipt](audits/2026-11-12-multipath-r18-delivery-receipt.md), which keeps two owner-accepted CPU-per-useful-byte exceptions. BBR's public primary/backup evidence and exact accepted cost exceptions are recorded in the [B9 support receipt (#1382)](audits/2026-11-15-bbr-b9-support.md), including six native Go 1.27.4 interoperability cases through public admission. BBR aggregate is experimental after B11’s positive fixed comparison; the [B12 support record (#1385)](audits/2026-11-15-bbr-b12-support.md) owns its aggregate evidence. Reno aggregate remains refused; B5’s negative comparison concerns the retired arrival policy.

The [ordinary-flow cost comparison (#1368)](https://github.com/GridCastIO/quicquic-go/issues/1368) measured the native endpoint against an unregistered, controller-matched BBR baseline on the recorded Linux venue. Across three paired rounds per workload, ordinary goodput was 0.944295141271208 of baseline with mixed background traffic and 0.9590708299335772 under stateless-packet pressure; server CPU per useful byte was 1.2081314772756437 and 1.1593702973325581 times baseline, respectively. The CPU denominator includes useful background bytes in the mixed workload. The owner accepted these exact measured tradeoffs: mixed-bulk misses the original 0.95 goodput floor and 1.10 CPU ceiling, while stateless-pressure misses CPU; the raw verdicts remain failed. All other qualification checks and the six BBR interoperability cases pass. The [final receipt](audits/2026-11-14-bbr-ordinary-cost-1368/final-qualification/README.md) records the source, workload, measurement-only overlays and evidence limits. B9 (#1382) separately enables experimental public BBR primary/backup after checking source applicability and public peer evidence. The original measured exceptions do not become tolerances for future changed workloads. Aggregation, full Q2 (#599) and application qualification remain outside that decision.

On Linux arm64, `multipathPlatformAdmitted` admits `linux/arm64` without a runtime kernel allowlist; qualification observed one Lima `vz` guest (`infra-garm-warm-linux-arm64`) on Apple silicon running Ubuntu 24.04.4 LTS with kernel `6.8.0-142-generic` (every row with Go 1.27.4, and the endpoint, socket/offload, focused-race, public-API and ordinary-integration rows also with Go 1.26.11). Other Linux ARM64 kernels, distributions, hardware, and Go toolchains are outside the observed evidence so operators on other ARM64 systems must assess applicability themselves; no amd64 or macOS cost exception transfers, no hardware-NIC UDP offload is claimed, and the [Linux ARM64 support record](audits/2026-12-01-linux-arm64-multipath-q2-support.md) owns that evidence, owner-accepted residuals and limitations.

The historical [Linux ARM64 planning assessment (#1395)](adr/2026-11-19-linux-arm64-multipath-plan.md) retains the original pre-implementation context; the [Linux ARM64 support record](audits/2026-12-01-linux-arm64-multipath-q2-support.md) owns the completed Q2 qualification evidence and current support boundary.

On macOS, the same profile was qualified natively on one Apple-silicon host running macOS 27.2.1 (Darwin 27.2.0): every row with Go 1.27.4, and the endpoint, race and public-API rows also with Go 1.26.11; macOS 27.0 and 27.1 are admitted by an applicability assessment, not by observation, and Intel Macs, iOS and other macOS majors are refused. The [macOS support record](audits/2026-11-19-macos-multipath-q2-support.md) owns that evidence and its limitations.

## Migrate jumbo recovery for JR1

**Availability:** this behavior shipped in [v0.64.0](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.64.0) following [PR #1477 — Restore jumbo with repeatable fallback](https://github.com/GridCastIO/quicquic-go/pull/1477), implementing [JR1 (#1476)](https://github.com/GridCastIO/quicquic-go/issues/1476). It is not part of `v0.63.0`; it shipped in a minor release under the [version-aware compatibility promise](adr/0016-version-aware-compatibility.md), even though the public method signatures are unchanged. See the [v0.64.0 changelog](../CHANGELOG.md#v0640--2026-12-02) and [v0.64.0 release record](releases/v0.64.0.md).

### Who needs to migrate

Review applications that opt into jumbo packet ceilings through `Transport.ConfigurePacketCeilingV1` and assume the connection stays at standard sizes after its first fallback. Connections using the default 1452-byte ceiling, or whose peer caps them at standard sizes, retain their existing behavior. Jumbo still requires configuration before Transport initialization and remains incompatible with native multipath I/O. JR1 changes no module imports, public API signatures or minimum Go version; Go 1.26.0 remains the minimum.

In v0.63.0, the first jumbo fallback permanently prevents further jumbo searches on that connection. With JR1, confirmed fallback permits later searches on the same connection. On the same path, the first cooldown is 60 seconds from fallback confirmation. If migration interrupts that first fallback before confirmation, the first cooldown can instead start at cutover, subject to the retained-state rule below. Completed searches that do not restore jumbo near the current path ceiling schedule 120, 240, 480 and then 900 seconds from completion, saturating at 900. Successful restoration stops periodic searching but retains accumulated backoff for a later fallback. These are retry intervals, not a recovery deadline: a deadline permits a search, while only a live probe acknowledgment permits larger application packets. Discovery continues to use ordinary pacing, congestion admission and loss processing.

Migration preserves an armed absolute deadline or elapsed eligibility and accumulated backoff. A new path runs standard-size discovery under existing rules; jumbo still requires that path's successful standard-stage admission and the retained cooldown. If no deadline or elapsed eligibility survives, migration after a prior fallback schedules the next interval once from cutover. Post-fallback searches respect the destination Transport's ceiling, even when it is lower than the original negotiated ceiling.

### Update application assumptions

| Surface | JR1 behavior | Consumer action |
| --- | --- | --- |
| `PathMTUFallbackV1` | The same channel closes once on the first actual size drop. It does not confirm smaller delivery, and later growth or repeated fallback produces no new closure. It remains nil on a Transport that was not configured for jumbo. | Handle closure once as a historical first-drop event. Remove assumptions that it means jumbo is permanently disabled or that it reports every recovery episode. Remove a handled closed channel from a recurring `select` so it cannot continuously fire. |
| `PathMTUSettledV1` | The same channel closes once when discovery ends on the first path, the connection leaves that path or discovery cannot run; connection termination also settles it. Later retry, growth, shrink and migration do not reopen or replace it. | Treat closure as notification that first-path discovery is over. It is not proof that a search ran, succeeded or validated a size, and it is not a stable packet-size or DATAGRAM-limit promise. |
| Transport DATAGRAM admission | `SendDatagram` may refuse a message after shrink; live probe acknowledgments can later raise admission again. Admission does not guarantee delivery. | Continue handling `DatagramTooLargeError` and apply the application's existing fragmentation, rejection or sizing policy when a message no longer fits. Do not treat a prior successful send as a permanent size guarantee. |
| Consumer-published application DATAGRAM limit | The application's published or negotiated message limit remains fixed. JR1 does not make that application contract dynamic. | Keep the published limit fixed for its existing lifetime. A larger transport admission allowance does not authorize publishing or sending messages beyond the application's own contract. |
| `PathMTUInfoV1` | The effective ceiling remains the original negotiated observation, including after migration. The tested stage-one report survives a cooldown-driven same-path restart until a newly validated result replaces it; migration or confirmed initial-size recovery still resets it while standard discovery restarts. | Use these values as observations of negotiation and tested fallback. Neither is the current maximum application DATAGRAM payload or permission to grow it. A destination Transport can impose a lower search ceiling than the negotiated observation. |
| Idle lifetime | Retry PINGs and their ACKs refresh ordinary idle accounting. Repeated cycles with acknowledged smaller probes can extend an otherwise idle connection, including with `KeepAlivePeriod` disabled. There is no separate keepalive override or idle recovery deadline. | If the product requires an application-inactivity deadline, enforce it from application activity and close/cancel according to that policy. Transport idle timeout or `KeepAlivePeriod = 0` alone does not express that requirement. |

A changing path can now cause repeated growth and fallback interruptions. A reconnect is no longer the only supported route to jumbo recovery, but JR1 does not promise when an idle or impaired connection will regain it. If the application requires standard-sized connections, create them on a Transport with the default 1452-byte ceiling, or configure that ceiling before initialization. JR1 adds no per-connection setting that permanently disables retries after the first drop; do not mutate a sealed Transport to emulate one.

### Adoption and evidence

Check fallback handling, DATAGRAM sizing and application-inactivity policy against the assumptions above, then exercise recovery and another shrink in the application's own workload. Keep the consumer-published DATAGRAM limit fixed during that evaluation. The Evidence section of [PR #1477](https://github.com/GridCastIO/quicquic-go/pull/1477) reports repeated local and far-side recovery with Reno and BBR using streams and fixed-size application DATAGRAMs. The [JR1 finite-evidence contract](adr/2026-11-18-jumbo-reclimb-plan.md#jr1--restore-jumbo-with-repeatable-fallback) names the migration, threshold, stale-feedback and blocked-send completion cases. The [final local certification for PR #1477](https://github.com/GridCastIO/quicquic-go/pull/1477#issuecomment-6999228101) records the exact-head checks. Those are implementation evidence, not physical-link qualification, a throughput result or a general interruption bound. The [JR1 contract](adr/2026-11-18-jumbo-reclimb-plan.md) retains the policy and evidence boundary; the [completed release handoff](runbooks/release.md#jr1-minor-release-handoff) links to the v0.64.0 validation and publication record.

## CRYPTO stream receive windows

**Availability:** the 64 KiB Handshake and 1-RTT receive windows shipped in [v0.65.0](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.65.0), introduced by [PR #1694](https://github.com/GridCastIO/quicquic-go/pull/1694) ([Issue #1691](https://github.com/GridCastIO/quicquic-go/issues/1691)). Tag `v0.64.0` enforces a 16 KiB sliding receive window at all three `CRYPTO` encryption levels (Initial, Handshake, and 1-RTT).

Each `CRYPTO` stream bounds out-of-order receipt by an offset span ahead of `ReadPos` (clamped at `protocol.MaxByteCount`), rejecting any frame whose end offset exceeds `ReadPos + window` with `CRYPTO_BUFFER_EXCEEDED`:

- **Initial `CRYPTO` stream:** **16 KiB** (`16,384` bytes) ahead of `ReadPos`. Kept at 16 KiB in `v0.65.0` to limit buffering of packets protected by publicly derivable Initial keys (the 64 KiB Handshake receive window can apply before TLS verifies peer identity).
- **Handshake and 1-RTT `CRYPTO` streams:** **64 KiB** (`65,536` bytes) ahead of `ReadPos` (16 KiB in `v0.64.0`), accommodating larger post-quantum ML-DSA certificate chains and post-handshake 1-RTT session tickets under packet loss or reordering. On a server, verification of a peer's client identity depends on the server's configured TLS client-authentication policy.

In-order `CRYPTO` data can still exceed these windows as TLS consumes bytes and advances `ReadPos`.

### Large mTLS session tickets and Initial-window resumption limits

After [PR #1693](https://github.com/GridCastIO/quicquic-go/pull/1693) (ascending-offset post-handshake `CRYPTO` frame ordering), a large mTLS `NewSessionTicket` (including tickets over 16 KiB) can arrive successfully on a clean 1-RTT connection, and with the 64 KiB 1-RTT window can also survive early-packet loss or reordering. However, offering a large ticket in a resumed mTLS `ClientHello` on the next connection can still exceed the **16 KiB Initial** receive window—even when the ticket itself is slightly below 16 KiB, once combined with `ClientHello` framing, key-share overhead, and `ClientHello` SNI scrambling (which holds a small gap near the start of the `ClientHello` until its tail arrives)—and fail with `CRYPTO_BUFFER_EXCEEDED`.

In Fable's measured configuration—both endpoints running `quicquic-go` at `a0de01acf` with Go `1.27.4` on clean loopback, using one shared client session cache across five sequential connections per certificate chain—a 16,030-byte ticket produced an alternating result: connections 1, 3, and 5 succeeded with full handshakes, while resumption attempts 2 and 4 failed against the 16 KiB Initial window.

Two mitigations are available for deployments whose resumed mTLS `ClientHello` (carrying a large session ticket) can exceed the 16 KiB Initial window:

- **Server-side (`tls.Config.SessionTicketsDisabled = true`):** Prevents future post-handshake session-ticket issuance from the server and disables TLS session resumption. Because QUIC enforces the 16 KiB Initial window before passing `ClientHello` data to server TLS, a client that already cached an oversized ticket before a server-only rollout can still offer it as a PSK identity and fail its next reconnect with `CRYPTO_BUFFER_EXCEEDED` unless that client evicts the cached ticket or leaves `ClientSessionCache` nil before reconnecting. The loopback experiment verified only that the established connection stayed open with the server setting.
- **Client-side (`tls.Config.ClientSessionCache = nil`):** Leaves the client session cache unset, disabling client-side session resumption under Go's documented [`crypto/tls.Config`](https://pkg.go.dev/crypto/tls#Config) behavior. This mitigation was untested in that experiment.

## Platform controls

Offload availability depends on the host, packet-I/O path and explicit permissions. Generic platform CI does not prove native offload engagement. Qualified macOS batching uses the private `sendmsg_x` syscall with kernel qualification and a startup self-check. Build with `-tags quic_go_no_private_syscalls` to disable private-syscall paths.

On macOS, a participating wrapper implementing `ReadBatch` and `ReadBatchSlotsV1Conn` can opt into multiple datagrams per read; the default is one slot. Each buffer is one byte larger than the largest packet; a completely filled buffer is treated as truncated and dropped. The adapter owns its receive call; see the [read-slot API contract](../sys_conn.go) for bounds and platform exclusions. This is distinct from the fork's retired standalone `recvmsg_x` receive-batching experiment. Apple-silicon macOS also offers opt-in send-thread QoS through `ConfigureSendThreadQoSV1`; see its [contract and per-connection status](../send_thread_qos.go).

Set these environment variables to `true` to disable the named behavior:

| Variable | Effect |
| --- | --- |
| `QUIC_GO_DISABLE_GSO` | Disable segmented send, including Windows USO |
| `QUIC_GO_DISABLE_GRO` | Disable Linux GRO and Windows URO receive coalescing |
| `QUIC_GO_DISABLE_SHORT_GSO_SEGMENTS` | Disable equal-size short-DATAGRAM batching; full-size segmentation remains available |
| `QUIC_GO_DISABLE_SENDMSG_X` | Disable macOS batch send |
| `QUIC_GO_DISABLE_RECVMSG_X` | Keep one macOS adapter read slot |
| `QUIC_GO_DISABLE_SEND_QOS` | Disable send-thread QoS for new connections |

## Trace privacy

Qlog traces can contain sensitive HTTP headers and QUIC tokens. The QUIC and HTTP/3 default tracers create missing `QLOGDIR` directories with mode `0700` and new trace files with mode `0600`, subject to umask on Unix. Existing directory permissions are preserved; choose a trusted directory and parent path. An existing trace path, including a symlink, disables tracing for that connection instead of overwriting it. Restrict access to trace archives and review them before sharing.

## Migrate to quicquic-go

quicquic-go declares module `github.com/GridCastIO/quicquic-go` and keeps the root package name `quic` ([ADR 0014](adr/0014-independent-module-identity.md)). [v0.63.0](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.63.0), published November 17, 2026, is the first release under this path.

1. **Migrate dependencies that expose QUIC types first.** Defined types from the old and new paths are distinct, so a `*quic.Conn` from one cannot be passed where the other is expected. A dependency whose API exposes QUIC types must move to the new path before or together with your application. For example, applications using wiremux need a wiremux version that uses the new module path before passing connections across that boundary.
2. **Change imports.** Replace the `github.com/quic-go/quic-go` prefix with `github.com/GridCastIO/quicquic-go` in root and subpackage imports, for example `github.com/GridCastIO/quicquic-go/http3`. Use that exact case: `github.com/gridcastio/quicquic-go` is a different module path and fails with a path mismatch, and the module cache stores the path as `github.com/!grid!cast!i!o/quicquic-go`. Identifiers such as `quic.Config` and `http3.Server` do not change. Find references in tracked Go files with this read-only search. Matches may include comments and string literals.

   ```sh
   git grep -nF 'github.com/quic-go/quic-go' -- '*.go'
   ```

   Use your editor's Go import refactoring or inspect the matches and edit the import declarations by hand. Review the diff before cleaning up dependencies. Keep references that intentionally name upstream quic-go.

   `goimports` and the `goimports` formatter in golangci-lint write the root import as `quic "github.com/GridCastIO/quicquic-go"`. The path's last element is not the package name, so they add the explicit name. Accept it; it changes nothing else.
3. **Require the release.** Run `go get github.com/GridCastIO/quicquic-go@v0.67.1` (or another explicit tag such as `v0.67.0`) and select later versions explicitly under the [compatibility promise](adr/0016-version-aware-compatibility.md). For v0.65.1 through v0.67.1, rebuild with Go 1.26.12 or 1.27.5 or a later supported patch for the standard-library fixes. The module minimum remains Go 1.26.0. See the [v0.66.0 migration guidance](releases/v0.66.0.md#migration-and-upgrade-guidance) and the upgrade guidance for [v0.66.1](releases/v0.66.1.md#upgrade-guidance), [v0.67.0](releases/v0.67.0.md#upgrade-guidance) and [v0.67.1](releases/v0.67.1.md#upgrade-guidance). Inherited tags such as `v0.62.0` and the `v0.62.1-fast.N` prereleases are not quicquic-go releases. Those with a `go.mod` file declare an old path, so Go rejects them for the new one, as the [v0.63.0](releases/v0.63.0.md#publication-results), [v0.64.0](releases/v0.64.0.md#publication-results) and [v0.65.0](releases/v0.65.0.md#publication-results) release records show. A few pre-module tags such as `v0.10.1` can still resolve under the new path, but they are not supported versions: `v0.63.0` and later releases retract every earlier tagged version, so Go warns if one is selected.
4. **Drop the old replacement.** After migrating dependencies and imports, run `go mod tidy` with the replacement still in place; this removes your own now-unused requirement on the old path. Then check that `go mod why -m github.com/quic-go/quic-go` reports the module is not needed and `go mod graph | grep 'github.com/quic-go/quic-go@'` prints nothing. If either still shows the old path, a dependency still requires it; investigate that dependency rather than removing the replacement. Once both checks are clean, run `go mod edit -dropreplace=github.com/quic-go/quic-go` and `go mod tidy` again, and commit `go.mod` and `go.sum`.
5. **Keep existing adaptations.** Use keyed literals for `Config` and every other exported struct from this module. Positional literals are outside the compatibility promise, and some, including `Config`'s, already do not compile. Inspect HTTP/3 errors as the [error-handling guide](../http3/README.md#error-handling) describes. Go 1.26.0 remains the minimum.

Only the transition from fast.10 to [v0.63.0](releases/v0.63.0.md) was limited to project identity. For later versions check the [changelog](../CHANGELOG.md) for intervening changes, including [jumbo recovery in v0.64.0](#migrate-jumbo-recovery-for-jr1) and [TLS and transport errors in v0.65.0](releases/v0.65.0.md). From upstream v0.62.0, also expect the differences the [changelog](../CHANGELOG.md) records for the fast series, including:

- this project's additional `...V1` APIs, among them packet I/O, managed endpoints, fixed peers, admission, congestion-control selection, DATAGRAM admission, jumbo and multipath;
- the 128-entry DATAGRAM send queue and the 1,024-entry receive queue;
- the reassembly gap limit of 4,096;
- the qlog `Path` fields that break positional literals;
- HTTP/3 error conversion and stricter header validation.

The [fast.10 release record](releases/v0.62.1-fast.10.md#compatibility-and-support) documents compatibility at the end of the fork series.

To roll back, return to the previous source and dependency state through ordinary version control. To return to upstream quic-go, first remove or adapt calls to this project's additional APIs, then restore the `github.com/quic-go/quic-go` imports and requirement. Verify the selected upstream version and your application's compatibility before deployment.

## Development toolchains

Use Go 1.27.5 for repository maintenance; [`.go-version`](../.go-version) records that choice for version managers that support it. The Go command itself does not read this file. Select the exact maintainer or compatibility toolchain explicitly:

```sh
GOTOOLCHAIN=go1.27.5 go test ./...
GOTOOLCHAIN=go1.26.12 go test ./...
```

These commands may download the named toolchain but do not permit automatic upgrades beyond it. The [unit workflow](../.github/workflows/unit.yml) runs both versions on Linux, macOS and Windows. The [integration workflow](../.github/workflows/integration.yml) runs both on Linux and Go 1.27.5 on macOS and Windows, with a separate Linux race run on Go 1.27.5. Each lane installs its exact version, sets `GOTOOLCHAIN=local` to prevent automatic toolchain switching, and verifies the effective version. Integration CI also verifies the FIPS and vendor fixture modules. The root and nested integration modules retain their `go 1.26.0` language minimum. When reproducing a compatibility lane with a version manager, select Go 1.26.12 explicitly and use `GOTOOLCHAIN=local`.

For changes, follow the [maintained conventions](agents/conventions.md) and [local checks](REVIEW-LOOP.md). The [pre-commit hook](../.githooks/README.md) is optional. The [glossary](../GLOSSARY.md) defines domain terminology.
