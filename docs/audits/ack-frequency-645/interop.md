# ACK Frequency transfer and interoperability results for [issue #645](https://github.com/GridCastIO/quicquic-go/issues/645)

Both independent-peer roles passed on integrated runtime `696843d7b9bb3ac1a1d3b888335e395d6d2d6c0c` (Git tree `9c74f5cd16fa4e6a1a1cc317491bd1fbde475e48`) against picoquic `27cd40d9db0cb01789eee2cb0deff356225230d6`. The test ran with Go 1.27.4 on native Darwin 27.2.0 arm64.

## Independent peer

Go and picoquic established QUIC v1 with an authenticated local TLS peer in both client/server arrangements. Each endpoint advertised a minimum ACK delay of 1 ms in both handshakes. Each transfer compared all 4,194,304 received bytes with the fixed payload (SHA-256 `3a904e01002c9c290f08a2706fcbd0087a1c6df41a6816aaca8e0d763297ef04`). The trace recorded these 1-RTT requests and the ACK ranges covering their carrier packets. The threshold column gives the wire value. [Independent peer test](../../../integrationtests/self/ack_frequency_picoquic_test.go)

| Go role | Data sender and request origin | Carrier packet | Sequence | Threshold | Requested delay | Reordering threshold |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Client | picoquic | 2 | 0 | 6 | 1ms | 0 |
| Server | Go | 1 | 0 | 7 | 1ms | 1 |

During the Go server transfer, the loopback proxy interrupted the feedback path after 32 outbound short-header datagrams of at least 1,000 bytes. It reopened the path on the Go sender’s first post-interruption `IMMEDIATE_ACK` probe. The picoquic client's ACK ranges covered that probe's packet number, 87. This exercise covers interoperable frame exchange and recovery for positive minima and thresholds. [picoquic frame implementation](https://github.com/private-octopus/picoquic/blob/27cd40d9db0cb01789eee2cb0deff356225230d6/picoquic/frames.c#L5636) · [Draft-14](https://datatracker.ietf.org/doc/html/draft-ietf-quic-ack-frequency-14)

## Go transfer and loss recovery

The standard and race-detector transfer tests passed on `dc60a28307251537f630d76553debb4a94a16886` (Git tree `035188cc21b2c0ccb453e49c5c99601f2e145ae9`). Two Go endpoints transferred a 1,900,544-byte stream (SHA-256 `0bb5751f85740585403ec622b09cd1a75857d209984958313822c67cae7de89e`) over a simulated 40 ms RTT link, verifying every received byte. The ordinary arm used the default ACK policy. In the negotiated arm the sender selected a cap of 16 and the receiver advertised support. In the lossy scenario the router dropped the 64th qualifying client datagram. In each lossy arm the sender declared exactly one 1-RTT packet lost, and the receiver delivered the original stream within the fixture deadline. The lossless runs had zero declared 1-RTT losses. The counts below are the receiver’s 1-RTT ACK-only packets during each run. [Go transfer test](../../../integrationtests/self/ack_frequency_test.go)

| Go run | Link | Ordinary | Negotiated |
| --- | --- | ---: | ---: |
| Standard | Lossless | 176 | 86 |
| Standard | One dropped packet | 555 | 100 |
| Race detector | Lossless | 168 | 79 |
| Race detector | One dropped packet | 545 | 97 |

The campaign registration defines the separate workloads for goodput and tail latency on a constrained receiver uplink. [Measurement protocol](registration.md)

## Reproduction

Use the issue #645 candidate checkout and Go 1.27.4. The two independent-peer cases require the published picoquic release at commit `27cd40d9db0cb01789eee2cb0deff356225230d6`. Its source archive has SHA-256 `d83c9dcddaeaba8960e2a12aca6ad257dd063eca2795a39223b5aac032b3393f`. The native build used Apple Clang 21.0.0, CMake 3.31.10, pkgconf 2.4.3, OpenSSL 3.5.10, and PicoTLS at `e446233b4100ebcdec60901c05bfb7f4cd369c5d`. [picoquic release](https://github.com/private-octopus/picoquic/releases/tag/v2026.12.04.27cd40d) · [PicoTLS source](https://github.com/h2o/picotls/tree/e446233b4100ebcdec60901c05bfb7f4cd369c5d)

From the Go checkout, build the independent peer outside the repository and run the three focused invocations. Set `OPENSSL_ROOT_DIR` or `PKG_CONFIG_EXECUTABLE` as CMake cache entries when discovery requires local installation paths.

```sh
set -e
peer_build=$(mktemp -d)
pico_sha=27cd40d9db0cb01789eee2cb0deff356225230d6
ptls_sha=e446233b4100ebcdec60901c05bfb7f4cd369c5d
curl --fail --location --output "$peer_build/picoquic.tgz" "https://codeload.github.com/private-octopus/picoquic/tar.gz/$pico_sha"
(cd "$peer_build" && printf '%s  %s\n' d83c9dcddaeaba8960e2a12aca6ad257dd063eca2795a39223b5aac032b3393f picoquic.tgz | shasum -a 256 -c -)
tar -xzf "$peer_build/picoquic.tgz" -C "$peer_build"
cmake -S "$peer_build/picoquic-$pico_sha" -B "$peer_build/build" -DCMAKE_BUILD_TYPE=Release -DPICOQUIC_FETCH_PTLS=ON -DPICOQUIC_FETCH_PTLS_TAG="$ptls_sha" -DBUILD_TESTING=OFF
cmake --build "$peer_build/build" --target picoquicdemo -j4
export ACK_FREQUENCY_PICOQUIC_BINARY="$peer_build/build/picoquicdemo"
export GOTOOLCHAIN=local
go test ./integrationtests/self -run '^TestAckFrequencyTransfer$' -count=1 -timeout=2m -v
go test -race ./integrationtests/self -run '^TestAckFrequencyTransfer$' -count=1 -timeout=3m -v
go test -tags picoquic,ackfrequencyinterop ./integrationtests/self -run '^TestPicoquicAckFrequency$' -count=1 -timeout=2m -v
```

The SHA-256 of the native picoquic executable used here was `bd135413eda423f0c1ff2ff1d485364e0265e19b146b5fae46b824b025c62f27`. The table identifies the original verbose command outputs. Packet counts, packet numbers and elapsed times can vary across executions.

| Output | Tested runtime | SHA-256 |
| --- | --- | --- |
| functional | `dc60a283` | `ecf2d499dc0b65bb882feb81b033e10324c312fe44b02c1f50e8334a5fcbaa15` |
| race | `dc60a283` | `30a04a847fe532a5e32079abd0a710f10d15db965f45fc435a6849aa39ae6516` |
| interop | `696843d7` | `90a84dc7298a3af8363abeb37814cd8ea2ab50cecc1fbd75253b38a816e99dcc` |
