---
status: accepted
---

# Drain complete `ReceiveStream` buffers on qualifying remote close

When a QUIC peer finishes sending a stream (`FIN`) and then closes the connection cleanly once transport acknowledgments arrive—such as an HTTP/3 server running with `CloseDrainedConnectionsOnShutdown: true` sending `CONNECTION_CLOSE(H3_NO_ERROR)`—the receiving transport has already buffered every byte through `FIN` (`Data Recvd`), yet the receiving application may not have finished calling `Read` within one round-trip. Rather than discarding those complete buffers on connection teardown, opened or accepted `ReceiveStream`s in `Data Recvd` now drain their remaining buffered bytes to sticky `io.EOF` when the connection closes with a remote `ApplicationError` (any code) or a remote `TransportError` carrying `NoError`.

This intentionally diverges from upstream `quic-go` (which discards unread stream buffers on all `CONNECTION_CLOSE` frames) and refines the `shutdown/unread FIN` rule from the [receive STREAM lifetime plan](2026-09-13-receive-stream-lifetime-plan.md) (R3) for qualifying remote closures, while shipping in a minor release under [ADR 0016](0016-version-aware-compatibility.md).

## Considered Options

- **Keep immediate buffer retirement on all closures:** preserves upstream parity and strict R3 teardown, but leaves `quicquic-go` HTTP/3 and QUIC clients losing already-received complete responses during graceful server shutdowns whenever application reads trail transport ACKs by even one round-trip.
- **Hardcode `H3_NO_ERROR` (`0x100`) or `0` in `quic`:** violates transport/application layering (`0x100` is HTTP/3-specific and may be a fatal error in other protocols) or misses HTTP/3 entirely (`0` alone).
- **Add an opt-in `quic.Config` flag or error-code classifier:** adds permanent public API surface and two shutdown state machines, and does not cover `http3.NewClientConn` wrapping caller-dialed connections.

## Consequences

- **Bounded memory and cleanup:** incomplete streams (missing `FIN` or gapped reassembly), unaccepted incoming streams (`id >= nextStreamToAccept`), `RESET_STREAM_AT` streams whose reliable stream prefix still has unread bytes, local `Conn.CloseWithError`, non-`NoError` transport errors, timeouts, stateless resets, and `Err0RTTRejected` immediately retire all buffered storage and return the shutdown error; an already-effective remote reset (including plain `RESET_STREAM`) preserves its remote `*quic.StreamError`. Calling `CancelRead` (including `http.Response.Body.Close`) on a draining post-shutdown stream immediately retires its remaining storage without emitting `STOP_SENDING`, and closing stream maps, the framer, and ordinary recovery histories releases retained stream references so `*quic.Conn` never pins abandoned streams.
- **Dead-connection isolation:** draining reads emit no flow-control window updates or `streamSender` callbacks, `Conn.Context()` and send halves still cancel immediately, and `ClientConn`'s connection-close hook retires receive-stream tracking (releasing `rawConn.streams` and qlog shutdown across both `RoundTrip` and direct `OpenRequestStream` callers) without calling `CancelRead` on the underlying QUIC receive half, while `requestLifetime` still aborts `RoundTrip` request uploads and releases pooled connection usage.
- **Interop boundary:** this protects `quicquic-go` receivers only; external QUIC implementations may still drop unread buffers on `CONNECTION_CLOSE`, so `http3.Server.CloseDrainedConnectionsOnShutdown` remains opt-in (`false` by default).
