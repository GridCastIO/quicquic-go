# quicquic-go — QUIC and HTTP/3 for Go

quicquic-go is an independently maintained QUIC and HTTP/3 implementation in Go, focused on transport performance and practical application integration.

[QUIC API](https://pkg.go.dev/github.com/GridCastIO/quicquic-go) · [HTTP/3 API](https://pkg.go.dev/github.com/GridCastIO/quicquic-go/http3) · [Integration guide](docs/usage.md) · [Releases](https://github.com/GridCastIO/quicquic-go/releases) · [Changelog](CHANGELOG.md)

Use `quic` to build clients and servers that transfer data over reliable streams or send unreliable QUIC datagrams. Use `http3` with Go’s `net/http` clients and handlers. For sustained bulk transfers, you can control UDP socket ownership, connection admission and packet batching.

**Compatibility and maturity.** Patch releases preserve the [public contract](docs/adr/0016-version-aware-compatibility.md). Minor releases can introduce breaking changes with migration instructions. Reno is the default. Multipath QUIC and BBRv3 are experimental and opt-in. BBRv3 remains unqualified. Evaluate performance on your workload.

## Try a QUIC stream

With Go 1.26.0 or newer and UDP port 4242 free on localhost, run the [echo example](example/echo/echo.go) without cloning the repository.

```sh
go run github.com/GridCastIO/quicquic-go/example/echo@v0.65.1
```

The program starts a server, opens a bidirectional stream and echoes one message. It uses a self-signed certificate and skips server certificate verification for this local demo only. Keep verification enabled in your application.

```text
Client: Sending 'foobar'
Server: Got 'foobar'
Client: Got 'foobar'
```

<a id="use-the-fork"></a>

## Adopt quicquic-go

In your Go module, choose the package you need from the [v0.65.1 stable patch](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.65.1). Rebuild with Go 1.26.12 or 1.27.5 or a later supported patch for the [v0.65.1 standard-library fixes](https://github.com/GridCastIO/quicquic-go/blob/abfd96fcddeadac143919e3f34555610070f0adc/docs/releases/v0.65.1.md#upgrade-guidance).

```sh
# QUIC streams and datagrams
go get github.com/GridCastIO/quicquic-go@v0.65.1

# HTTP/3 (also installs the QUIC transport)
go get github.com/GridCastIO/quicquic-go/http3@v0.65.1
```

- **QUIC** — Import `github.com/GridCastIO/quicquic-go` as `quic`. Start with `quic.ListenAddr` and `quic.DialAddr`. Set the same application protocol in `tls.Config.NextProtos` on both ends.
- **HTTP/3** — Import `github.com/GridCastIO/quicquic-go/http3`. Use `&http3.Transport{}` with `http.Client` or give `http3.Server` an `http.Handler`. See [HTTP/3 error handling](http3/README.md#error-handling).
- **Migration** — Use keyed struct literals. If you use upstream quic-go or the former `the-sarge/quic-go-fast` fork, follow [Migrate to quicquic-go](docs/usage.md#migrate-to-quicquic-go) before removing any module replacement.

Applications staying on fast.10 keep their `github.com/quic-go/quic-go` imports and existing module replacement. See “Adoption” in the [published fast.10 notes](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.62.1-fast.10).

## Improvements over the v0.62.0 baseline

Shipped capabilities combine this project's own work and selected upstream fixes. See the [integration guide](docs/usage.md) for API ownership and platform requirements.

- **Application-owned transport integration.** External packet I/O, reusable managed socket leases, fixed-peer filtering, bounded connection setup, candidate selection and receive-phase control give applications explicit resource and traffic ownership.
- **Managed ECN and path-MTU discovery.** Qualified managed paths preserve ECN on Linux, macOS, FreeBSD and Windows, with path-MTU discovery on qualified Linux and macOS leases.
- **Burst capacity and ACK control.** Bounded 1,024-entry received-DATAGRAM queues expose drop counters. Opt-in local ACK thresholds of 2–32 packets serve known compatible peer controllers, and v0.65.0 adds single-path [negotiated ACK Frequency](docs/usage.md#negotiated-ack-frequency).
- **Native batching across platforms.** Linux GRO, Windows USO/URO and qualified macOS batch sends move more packets per socket call. Equal-size short DATAGRAM packets share segmented sends, with capability checks and ordinary socket fallbacks.
- **Lower allocation and linear stream copying.** Reject DATAGRAM overflow before allocation and remove an intermediate parser copy. Large `TryWriteAll` transfers replace quadratic tail copying with linear copying. HTTP/3 tracing and receive cleanup reduce allocation and retained memory.
- **Recovery from spurious loss.** Reno restores a cutback when all supporting losses are proved spurious.
- **Connection lifecycle and path reliability.** Correct handshake sizing, path validation, cancellation, socket cleanup and HTTP/3 reuse/shutdown. Fast.9 also keeps idle path-MTU discovery progressing.

**Experimental BBRv3 for lossy bulk transfers.** Opt in with `Config.SetCongestionControlV1("bbrv3")`. The measured benefit below is against fast.8 Reno. BBR remains **unqualified**: higher memory use, control-message latency and adverse Reno coexistence remain limitations. **Reno remains the default.** See “Corrected BBR and subsequent recovery” in the [published fast.8 notes](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.62.1-fast.8) and the [Linux advancement decision (#990)](https://github.com/GridCastIO/quicquic-go/issues/990#issuecomment-6357898036).

**Experimental multipath QUIC.** Opt in with `Config.ConfigureMultipathV1(true, 2, "primary-backup")` and an explicit native UDP socket grant. Draft-21 QUIC v1 on Linux amd64, Linux arm64, and Apple-silicon Macs running macOS 27 (Darwin 27) supports default Reno or explicitly selected BBR. The macOS 27 and Linux arm64 profiles shipped in [v0.64.0](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.64.0); `v0.63.0` admits only Linux amd64. BBR also accepts `"aggregate"`, using uncoupled paced byte round-robin after its positive fixed comparison. BBR retains exact accepted ordinary-cost exceptions and its unqualified controller status. No universal performance, fairness or adoption claim follows. See [Experimental multipath QUIC](docs/usage.md#experimental-multipath-quic) for socket requirements and activation steps. Review the [tested profile, evidence and limitations](docs/audits/2026-11-15-bbr-b12-support.md), the [macOS support record](docs/audits/2026-11-19-macos-multipath-q2-support.md) and the [Linux ARM64 support record](docs/audits/2026-12-01-linux-arm64-multipath-q2-support.md).

## Performance evidence

These measurements compare individual changes against the baselines in the table. They predate the full fast.10 release.

| Change | Recorded result | Comparison baseline and workload |
| --- | --- | --- |
| [Short DATAGRAM batching (#743)](https://github.com/GridCastIO/quicquic-go/issues/743#issuecomment-6331858628) | **2.48× throughput**, sender/receiver CPU per GiB **−57%/−53%** | On versus off at `642f014e`; downstream Linux network namespaces |
| [Linux GRO](https://github.com/the-sarge/quic-go-fast/blob/23c83b9896980511286ca8b81cd632f7ec56afed/docs/audits/2026-09-11-g2-gro-results.md) | **1.26× throughput**, receive syscalls/datagram **×0.263** | GRO on versus off in the adoption build, peer GSO on in both; paired Linux loopback transfers |
| [Windows USO](https://github.com/the-sarge/quic-go-fast/blob/23c83b9896980511286ca8b81cd632f7ec56afed/docs/audits/2026-09-11-w2-uso-results.md) | **3.01× throughput**, send submissions/packet **×0.0815** | USO on versus off in the same Windows message-I/O build; paired hosted Windows loopback transfers |
| [macOS batch send](https://github.com/the-sarge/quic-go-fast/blob/23c83b9896980511286ca8b81cd632f7ec56afed/docs/audits/2026-09-12-d1-sendmsgx-results.md) | **1.17× throughput**, send syscalls/packet **×0.126** | Batch versus per-packet sends in the adoption build; paired Darwin 25 arm64 loopback transfers |
| [Experimental BBRv3](https://github.com/the-sarge/quic-go-fast/blob/563785cf44a6be8b36f360bdf0e80acdf59df8ae/docs/audits/2026-10-22-bundle-990-readiness/result.md) | **14.06× STREAM / 14.27× DATAGRAM useful throughput** | Fast.8 BBR versus fast.8 Reno; Linux emulation, 100 Mbps each way, 100 ms base RTT, 0.1% random forward loss; median of five paired ratios per traffic type |

These workload-specific results do not establish an aggregate speedup of the current source over current upstream quic-go. The short-DATAGRAM result also raised mean RTT by 22.7 µs and lifetime minimum RTT by 9.8 µs, accepted under the [recorded decision (#743)](https://github.com/GridCastIO/quicquic-go/issues/743#issuecomment-6331925155). The [fast.1 measurements](CHANGELOG.md#recorded-measurements) and [fast.8 release notes](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.62.1-fast.8) retain the baselines, accepted costs and limitations.

## Support and development

[Report a bug or request a feature](https://github.com/GridCastIO/quicquic-go/issues). For suspected vulnerabilities, follow the [private reporting policy](SECURITY.md).

To run the example against current development source, see [Development toolchains](docs/usage.md#development-toolchains).

```sh
git clone --single-branch --branch main https://github.com/GridCastIO/quicquic-go.git
cd quicquic-go
go run ./example/echo
```

See the [conventions](docs/agents/conventions.md), [local checks and review process](docs/REVIEW-LOOP.md) and [release runbook](docs/runbooks/release.md). Unit and integration CI run on Linux, macOS and Windows, with Linux race testing and native Linux ARM64 multipath tests. Other cross-compiled targets have build evidence only. Native offloads depend on the host and packet I/O path.

The [evidence index](docs/audit-evidence.md) and [development journal](docs/DEV-JOURNAL.md) record past work. Go module archives exclude `docs/audits/`. Use the repository to inspect those records.

## Origins and license

quicquic-go derives from [quic-go](https://github.com/quic-go/quic-go), and quic-go v0.62.0 is its historical baseline. It is maintained independently and adopts individual upstream changes only after validation here ([ADR 0015](docs/adr/0015-independent-maintenance.md)). The baseline records provenance; it does not promise upstream release tracking or API parity. The `v0.62.1-fast.N` prereleases were published as the quic-go-fast fork under the old module path, and they remain [recorded as published](CHANGELOG.md).

It began as `the-sarge/quic-go-fast`, a fork focused on DATAGRAM and bulk-transfer performance. Its changes grew to span packet I/O ownership, congestion control and loss recovery, multipath and HTTP/3 behavior, and continuing as a fork that tracks upstream releases no longer matched how the project was developed. In November 2026 the repository was detached from the quic-go fork network and moved to `GridCastIO/quicquic-go`, and starting with v0.63.0 the module path is `github.com/GridCastIO/quicquic-go`.

Built on the work of the quic-go authors and contributors. The [MIT license](LICENSE), with its copyright notice and author credits, is unchanged.

Upstream quic-go documentation describes upstream behavior, not this project's supported behavior. That includes [quic-go.net](https://quic-go.net/docs/) and the inherited [FIPS140.md](FIPS140.md) and [FUZZING.md](FUZZING.md). See [HTTP/3](http3/README.md) for this module’s API and error handling. This README, the [integration guide](docs/usage.md), the [changelog](CHANGELOG.md) and the [release records](docs/releases/) define what this project supports. The upstream logo and brand assets keep their [separate usage policy](assets/LICENSE.md).
