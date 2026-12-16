# quicquic-go — QUIC and HTTP/3 for Go

[![Go Reference](https://pkg.go.dev/badge/github.com/GridCastIO/quicquic-go.svg)](https://pkg.go.dev/github.com/GridCastIO/quicquic-go)
[![Latest Release](https://img.shields.io/github/v/release/GridCastIO/quicquic-go)](https://github.com/GridCastIO/quicquic-go/releases/latest)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An independently maintained QUIC and HTTP/3 implementation in Go, built for sustained bulk DATAGRAM and stream transfers and explicit application control over sockets, admission, and traffic delivery.

Use `quic` for reliable QUIC streams and unreliable QUIC DATAGRAMs (RFC 9221), and `http3` with Go's standard `net/http` clients and handlers (RFC 9114). `quicquic-go` preserves standard QUIC (v1/v2) and HTTP/3 wire interoperability while adding cross-platform packet batching, lower allocation and copy overhead, managed ECN and path-MTU discovery, opt-in ACK Frequency, and application-owned transport I/O.

> **Latest release:** [`v0.65.2`](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.65.2) ([release record](docs/releases/v0.65.2.md) · [changelog](CHANGELOG.md)) · **Requires Go 1.26.0+** (rebuild with Go 1.26.12, 1.27.5, or a later supported patch for the [v0.65.1 standard-library fixes](docs/releases/v0.65.1.md#upgrade-guidance)).
>
> **Compatibility & maturity:** Patch releases preserve the [public contract](docs/adr/0016-version-aware-compatibility.md); minor releases may introduce breaking changes with migration notes. Reno is the default; BBRv3 (unqualified), Multipath QUIC, and jumbo packet ceilings are experimental and opt-in. Formerly `the-sarge/quic-go-fast` ([origins and license](#origins-and-license)).

## Try a QUIC stream

With Go 1.26.0+ and UDP port 4242 free on localhost, run the [echo example](example/echo/echo.go) without cloning the repository:

```sh
go run github.com/GridCastIO/quicquic-go/example/echo@v0.65.2
```

The program starts a server, opens a bidirectional stream, and echoes one message. It uses a self-signed certificate and skips server certificate verification for this local demo only; keep verification enabled in your application.

```text
Client: Sending 'foobar'
Server: Got 'foobar'
Client: Got 'foobar'
```

<a id="use-the-fork"></a>

## Adopt quicquic-go

From your Go module (run `go mod init <module>` first in a new project), install the package you need from [`v0.65.2`](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.65.2):

```sh
# QUIC streams and datagrams
go get github.com/GridCastIO/quicquic-go@v0.65.2

# HTTP/3 (also installs the QUIC transport)
go get github.com/GridCastIO/quicquic-go/http3@v0.65.2
```

The module path is case-sensitive (`github.com/GridCastIO/quicquic-go`) and the root package name is `quic`. The client snippet below targets a compatible QUIC echo server: replace `example.com:443` and `my-app-proto` with your server's address and matching ALPN, keep TLS certificate verification enabled with a certificate trusted for that hostname, and expect the server to echo the exact request bytes before closing its send side:

```go
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
)

func run(ctx context.Context, addr string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	tlsConf := &tls.Config{NextProtos: []string{"my-app-proto"}}
	quicConf := &quic.Config{EnableDatagrams: true}

	conn, err := quic.DialAddr(ctx, addr, tlsConf, quicConf)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := stream.SetDeadline(deadline); err != nil {
			return err
		}
	}

	msg := []byte("hello over QUIC")
	if _, err := stream.Write(msg); err != nil {
		return err
	}
	if err := stream.Close(); err != nil {
		return err
	}

	reply, err := io.ReadAll(io.LimitReader(stream, int64(len(msg)+1)))
	if err != nil {
		return err
	}
	if len(reply) != len(msg) {
		return fmt.Errorf("unexpected reply length %d (want %d)", len(reply), len(msg))
	}
	if !bytes.Equal(reply, msg) {
		return fmt.Errorf("unexpected echo %q", reply)
	}
	fmt.Println(string(reply))
	return nil
}

func main() {
	if err := run(context.Background(), "example.com:443"); err != nil {
		log.Fatal(err)
	}
}
```

- **QUIC:** Start with `quic.ListenAddr` and `quic.DialAddr`, setting the same application protocol in `tls.Config.NextProtos` on both ends.
- **HTTP/3:** Import `github.com/GridCastIO/quicquic-go/http3`, use `&http3.Transport{}` with `http.Client`, or give `http3.Server` an `http.Handler`. Inspect HTTP/3 errors with `errors.As` / `errors.Is` against `*http3.Error` ([HTTP/3 error handling](http3/README.md#error-handling)).
- **Keyed struct literals:** Use keyed literals for `quic.Config` and other exported structs. Positional literals are outside the compatibility promise, and some—including `quic.Config`—already fail to compile.
- **Migrating from `quic-go` or `quic-go-fast`:** Follow [Migrate to quicquic-go](docs/usage.md#migrate-to-quicquic-go) before removing any `replace` directive. Applications staying on `v0.62.1-fast.10` keep their `github.com/quic-go/quic-go` imports and existing replacement (see "Adoption" in the [fast.10 release notes](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.62.1-fast.10)).

## Key capabilities

See the [integration and platform guide](docs/usage.md) for API ownership contracts, platform requirements, and environment overrides.

- **Cross-platform packet batching and coalescing.** Linux GSO/GRO, Windows USO/URO, and qualified macOS `sendmsg_x` batch sends move more packets per socket call—including equal-size short-DATAGRAM segmentation—with capability checks and ordinary socket fallbacks.
- **Application-owned transport I/O and admission.** External packet I/O (`ConfigureExternalPacketIOV1`), reusable managed socket leases (`NewManagedPacketEndpointV1`, `ConfigureManagedPacketIOV1`), fixed-peer filtering (`ConfigureFixedPeerV1`), bounded connection-setup admission, candidate selection (`CandidateGroupV1`), and receive-phase control give applications explicit ownership of sockets and traffic.
- **Bulk DATAGRAM and stream efficiency.** Bounded 128-entry DATAGRAM send queue and 1,024-entry receive queue (`Conn.DatagramReceiveDropsV1` exposes receive-overflow drops), pre-allocation overflow rejection, removal of an intermediate DATAGRAM parser copy, graceful DATAGRAM admission sealing/discard, linear-cost large `TryWriteAll` stream writes, stream FIN acknowledgment (`WaitFINAckedV1`), and a 4,096-entry reassembly gap limit.
- **Managed ECN and path-MTU discovery.** Qualified managed paths preserve ECN on Linux, macOS, FreeBSD, and Windows. Standard path-MTU discovery runs on qualified Linux and macOS leases (including idle progress). Experimental opt-in jumbo packet ceilings (`Transport.ConfigurePacketCeilingV1`) and JR1 post-fallback recovery carry limited physical-link evidence and add no real-link qualification or recovery-time guarantee ([JR1 guide](docs/usage.md#migrate-jumbo-recovery-for-jr1)).
- **ACK control and loss recovery.** Default Reno can restore its latest cutback when every supporting loss has surviving proof that it was spurious, and grows windows from acknowledged bytes. Opt-in local ACK thresholds (2–32 packets) serve compatible peers, and single-path [negotiated ACK Frequency](docs/usage.md#negotiated-ack-frequency) (`draft-ietf-quic-ack-frequency-14`, `ConfigureAckFrequencyV1`) can reduce return-path ACK overhead on bulk transfers.
- **Connection lifecycle and HTTP/3 reliability.** Structured `*http3.Error` conversion, opt-in drained-connection shutdown, complete `ReceiveStream` buffer draining on qualifying remote close, 64 KiB Handshake and 1-RTT `CRYPTO` receive windows, and lower tracing and receive allocation overhead.

## Experimental features

These features are **opt-in and disabled by default** (single-path Reno with the standard 1,452-byte packet ceiling remains the default). None carries a blanket performance, fairness, or production-adoption claim—evaluate against your own workloads.

| Feature | Opt-in API | Availability / profile | Caveats and records |
| --- | --- | --- | --- |
| **BBRv3 congestion control** (`draft-07`) | `Config.SetCongestionControlV1("bbrv3")` | Selectable across platforms; no qualified controller profile | Unqualified: higher memory use, control-message latency, adverse Reno coexistence, and a measured Startup trade-off in [v0.65.1](docs/releases/v0.65.1.md). See "Corrected BBR and subsequent recovery" in the [fast.8 notes](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.62.1-fast.8) and [Linux advancement decision (#990)](https://github.com/GridCastIO/quicquic-go/issues/990#issuecomment-6357898036). |
| **Multipath QUIC** (`draft-21`, QUIC v1) | `Config.ConfigureMultipathV1(true, 2, "primary-backup")`; caller-owned sockets also require an explicit `Transport` with `Transport.ConfigureMultipathIOV1` on an unconnected `*net.UDPConn` | Linux `amd64` (`v0.63.0+`), Linux `arm64` and macOS 27 (`darwin/arm64`, `v0.64.0+`); up to 2 paths; Reno or BBR (`"primary-backup"`), BBR only (`"aggregate"`) | The `Addr` helpers and default HTTP/3 client grant sockets they own; plain `Dial`, `Listen`, and HTTP/3 `Server.Serve` refuse multipath on supplied sockets. Additional validated paths start as backups—with `"aggregate"`, each sender must call `Path.SetLocalUseV1("active")` on paths used concurrently. Against an unregistered, controller-matched BBR baseline in the recorded Linux venue, the native multipath endpoint retains three owner-accepted ordinary-traffic cost exceptions: mixed-bulk goodput 0.944 and server CPU/useful-byte 1.21×, plus stateless-pressure CPU/useful-byte 1.16× (0.959 goodput passed). See [Experimental multipath QUIC](docs/usage.md#experimental-multipath-quic), [BBR / Linux amd64 record](docs/audits/2026-11-15-bbr-b12-support.md), [macOS record](docs/audits/2026-11-19-macos-multipath-q2-support.md), and [Linux ARM64 record](docs/audits/2026-12-01-linux-arm64-multipath-q2-support.md). |
| **Jumbo packet ceilings** (JR1 recovery) | `Transport.ConfigurePacketCeilingV1(n)` (`1452–8972` bytes) | Operator-managed MTU 9000 links; incompatible with `ConfigureMultipathIOV1` | Limited physical-link evidence with exceptions; JR1 post-fallback recovery adds no real-link qualification or recovery-time guarantee. See [Migrate jumbo recovery for JR1](docs/usage.md#migrate-jumbo-recovery-for-jr1). |

## Performance evidence

Historical measurements comparing individual changes against the baselines listed below (predating the full `fast.10` release):

| Change | Recorded result | Baseline and workload |
| --- | --- | --- |
| [Short DATAGRAM batching (#743)](https://github.com/GridCastIO/quicquic-go/issues/743#issuecomment-6331858628) | **2.48× throughput**, sender/receiver CPU per GiB **−57% / −53%** | On vs. off at `642f014e`; downstream Linux network namespaces |
| [Linux GRO](https://github.com/the-sarge/quic-go-fast/blob/23c83b9896980511286ca8b81cd632f7ec56afed/docs/audits/2026-09-11-g2-gro-results.md) | **1.26× throughput**, receive syscalls/datagram **×0.263** | GRO on vs. off in adoption build (peer GSO on in both); paired Linux loopback |
| [Windows USO](https://github.com/the-sarge/quic-go-fast/blob/23c83b9896980511286ca8b81cd632f7ec56afed/docs/audits/2026-09-11-w2-uso-results.md) | **3.01× throughput**, send submissions/packet **×0.0815** | USO on vs. off in same Windows message-I/O build; paired hosted Windows loopback |
| [macOS batch send](https://github.com/the-sarge/quic-go-fast/blob/23c83b9896980511286ca8b81cd632f7ec56afed/docs/audits/2026-09-12-d1-sendmsgx-results.md) | **1.17× throughput**, send syscalls/packet **×0.126** | Batch vs. per-packet sends in adoption build; paired Darwin 25 `arm64` loopback |
| [Experimental BBRv3](https://github.com/the-sarge/quic-go-fast/blob/563785cf44a6be8b36f360bdf0e80acdf59df8ae/docs/audits/2026-10-22-bundle-990-readiness/result.md) | **14.06× STREAM / 14.27× DATAGRAM useful throughput** | Fast.8 BBR vs. fast.8 Reno; Linux emulation, 100 Mbps each way, 100 ms base RTT, 0.1% random forward loss (median of 5 paired ratios per traffic type) |

These workload-specific results do not establish an aggregate speedup of current source over current upstream `quic-go`. Short-DATAGRAM batching also raised mean RTT by 22.7 µs and lifetime minimum RTT by 9.8 µs ([decision #743](https://github.com/GridCastIO/quicquic-go/issues/743#issuecomment-6331925155)). Full baselines, accepted costs, and limitations live in [CHANGELOG.md](CHANGELOG.md#recorded-measurements) and the [fast.8 release notes](https://github.com/GridCastIO/quicquic-go/releases/tag/v0.62.1-fast.8).

## Packages and documentation

| Package | Purpose |
| --- | --- |
| [`github.com/GridCastIO/quicquic-go`](https://pkg.go.dev/github.com/GridCastIO/quicquic-go) (`quic`) | Core QUIC transport, streams, DATAGRAMs, and `...V1` integration APIs |
| [`github.com/GridCastIO/quicquic-go/http3`](https://pkg.go.dev/github.com/GridCastIO/quicquic-go/http3) | HTTP/3 client, server, QPACK, and HTTP Datagrams ([HTTP/3 guide](http3/README.md)) |
| `github.com/GridCastIO/quicquic-go/qlog`, `qlogwriter`, `http3/qlog` | QLOG event tracing |
| `github.com/GridCastIO/quicquic-go/quicvarint` | QUIC variable-length integer encoding |

**Documentation:**
[Integration & platform guide](docs/usage.md) · [Releases](https://github.com/GridCastIO/quicquic-go/releases) · [Release records](docs/releases/) · [Changelog](CHANGELOG.md) · [Compatibility promise](docs/adr/0016-version-aware-compatibility.md) · [Security policy](SECURITY.md) · [Glossary](GLOSSARY.md)

## Support and development

[Report a bug or request a feature](https://github.com/GridCastIO/quicquic-go/issues). For suspected vulnerabilities, follow the [private reporting policy](SECURITY.md).

To work on the current development source, clone `main` and see [Development toolchains](docs/usage.md#development-toolchains):

```sh
git clone --single-branch --branch main https://github.com/GridCastIO/quicquic-go.git
cd quicquic-go
go run ./example/echo
```

Unit and integration CI run on Linux, macOS, and Windows, with Linux `-race` testing and native Linux ARM64 multipath coverage. Other cross-compiled targets have build evidence only, and native offloads depend on the host and packet-I/O path.

See [maintained conventions](docs/agents/conventions.md), [local checks and review process](docs/REVIEW-LOOP.md), [release runbook](docs/runbooks/release.md), [evidence index](docs/audit-evidence.md), and [development journal](docs/DEV-JOURNAL.md). Go module archives exclude `docs/audits/`; use the repository to inspect those records.

## Origins and license

`quicquic-go` derives from [quic-go](https://github.com/quic-go/quic-go), with `quic-go` v0.62.0 as its historical baseline. It began as `the-sarge/quic-go-fast`, a fork focused on DATAGRAM and bulk-transfer performance, and grew to span packet I/O ownership, congestion control, loss recovery, multipath, and HTTP/3 behavior. In November 2026 it detached from the `quic-go` fork network into `GridCastIO/quicquic-go`, starting its own release series at `v0.63.0`.

The project is maintained independently and adopts individual upstream changes only after validation here ([ADR 0015](docs/adr/0015-independent-maintenance.md)). The v0.62.0 baseline records provenance—not upstream release tracking or API parity. Historical `v0.62.1-fast.N` prereleases remain recorded in [CHANGELOG.md](CHANGELOG.md).

**Authoritative documentation:** This README, [HTTP/3](http3/README.md), [docs/usage.md](docs/usage.md), [CHANGELOG.md](CHANGELOG.md), and [docs/releases/](docs/releases/) define what `quicquic-go` supports. Upstream [quic-go.net](https://quic-go.net/docs/) documentation and inherited files ([FIPS140.md](FIPS140.md), [FUZZING.md](FUZZING.md)) describe upstream behavior.

Built on the work of the `quic-go` authors and contributors. The [MIT License](LICENSE), with its copyright notice and author credits, is unchanged. The inherited logo and brand assets keep their [separate usage policy](assets/LICENSE.md).
