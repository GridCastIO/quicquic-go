// Package http3 implements HTTP/3 clients and servers in Go over
// quicquic-go's QUIC transport.
//
// Use a [Transport] as the RoundTripper of an http.Client and a [Server]
// with an http.Handler to serve requests. Use [errors.As] to inspect a
// wrapped [*Error] and [errors.Is] to match its code and Remote flag.
//
// This package is part of the independently maintained quicquic-go module.
// It supports HTTP/3 (RFC 9114), QPACK (RFC 9204) and HTTP Datagrams
// (RFC 9297). See the [error handling guide] for migration from QUIC errors.
//
// [error handling guide]: https://github.com/GridCastIO/quicquic-go/blob/main/http3/README.md#error-handling
package http3
