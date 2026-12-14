// Package quic implements QUIC clients and servers in Go with reliable
// streams and unreliable datagrams.
//
// Use [ListenAddr] and [Listener.Accept] on the server and [DialAddr] on
// the client. Set a common application protocol in tls.Config.NextProtos.
// Use [Conn.OpenStreamSync] and [Conn.AcceptStream] for a bidirectional
// stream. For messages that can tolerate loss, enable Config.EnableDatagrams
// on the receiver and use [Conn.SendDatagram] and [Conn.ReceiveDatagram].
//
// The [echo example] runs both endpoints locally. Use [Transport] for
// control over the UDP socket. For HTTP/3, see the [http3 package].
//
// quicquic-go is independently maintained and derives from quic-go v0.62.0.
// It supports QUIC v1 (RFC 9000, RFC 9001 and RFC 9002), QUIC v2 (RFC 9369)
// and DATAGRAM (RFC 9221). Reno is the default congestion controller.
// Multipath QUIC and BBRv3 are experimental and opt-in. See the
// [integration guide] for platform and ownership requirements.
//
// [echo example]: https://github.com/GridCastIO/quicquic-go/blob/main/example/echo/echo.go
// [http3 package]: https://pkg.go.dev/github.com/GridCastIO/quicquic-go/http3
// [integration guide]: https://github.com/GridCastIO/quicquic-go/blob/main/docs/usage.md
package quic
