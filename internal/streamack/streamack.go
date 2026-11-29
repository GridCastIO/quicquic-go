// Package streamack is a private module-internal bridge between root package
// quic and package http3 for transport-level SendStream acknowledgment signals.
//
// Root package quic registers concrete handlers during package init. Because
// internal packages cannot import root quic, streams cross the bridge as narrow
// interfaces and root quic asserts the concrete stream types at runtime.
package streamack

import "context"

// SendStream is the narrow interface satisfied by *quic.SendStream.
type SendStream interface {
	Write([]byte) (int, error)
	Context() context.Context
}

// Stream is the narrow interface satisfied by *quic.Stream.
type Stream interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Context() context.Context
}

var (
	waitWrittenAcked  func(ctx context.Context, sendStream SendStream) error
	notifyTerminalAck func(stream Stream, onDone func(error))
)

// Register installs the root quic implementations of the stream ACK hooks.
func Register(
	waitWritten func(ctx context.Context, sendStream SendStream) error,
	notifyTerminal func(stream Stream, onDone func(error)),
) {
	waitWrittenAcked = waitWritten
	notifyTerminalAck = notifyTerminal
}

// WaitWrittenAcked blocks until all bytes already accepted by sendStream up to
// its quiescent written offset are transport-acknowledged by the peer, or until
// the stream is reset/shut down or ctx is canceled.
// Callers must invoke this when no Write is concurrently in progress.
func WaitWrittenAcked(ctx context.Context, sendStream SendStream) error {
	if waitWrittenAcked == nil {
		panic("streamack: quic hooks not registered")
	}
	return waitWrittenAcked(ctx, sendStream)
}

// NotifyTerminalAck invokes onDone exactly once when stream's send side reaches
// its terminal transport-acknowledged disposition (FIN acknowledged, or
// RESET_STREAM / RESET_STREAM_AT plus any required reliable prefix acknowledged),
// or with a non-nil error if the connection shuts down abruptly.
func NotifyTerminalAck(stream Stream, onDone func(error)) {
	if notifyTerminalAck == nil {
		panic("streamack: quic hooks not registered")
	}
	notifyTerminalAck(stream, onDone)
}
