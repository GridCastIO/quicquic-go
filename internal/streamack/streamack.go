// Package streamack is a private module-internal bridge between root package
// quic and package http3 for transport-level stream acknowledgment and
// application-observed receive completion signals.
//
// Root package quic registers concrete handlers during package init. Because
// internal packages cannot import root quic, streams cross the bridge as narrow
// interfaces and root quic asserts the concrete stream types at runtime.
package streamack

import (
	"context"
	"sync/atomic"
)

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
	waitWrittenAcked        func(ctx context.Context, sendStream SendStream) error
	notifyTerminalAck       func(stream Stream, onDone func(error))
	notifyReceiveDone       func(stream Stream, onDone func(err error, abrupt bool))
	onWaitWrittenRegistered atomic.Pointer[func()]
)

// Register installs the root quic implementations of the stream hooks.
func Register(
	waitWritten func(ctx context.Context, sendStream SendStream) error,
	notifyTerminal func(stream Stream, onDone func(error)),
	notifyRecvDone func(stream Stream, onDone func(err error, abrupt bool)),
) {
	waitWrittenAcked = waitWritten
	notifyTerminalAck = notifyTerminal
	notifyReceiveDone = notifyRecvDone
}

// SetOnWaitWrittenRegisteredForTest installs a test-only callback invoked when
// WaitWrittenAcked registers an outstanding waiter. Pass nil to clear.
func SetOnWaitWrittenRegisteredForTest(fn func()) {
	if fn == nil {
		onWaitWrittenRegistered.Store(nil)
		return
	}
	onWaitWrittenRegistered.Store(&fn)
}

// NotifyWaitWrittenRegistered invokes the test-only registration callback if set.
func NotifyWaitWrittenRegistered() {
	if p := onWaitWrittenRegistered.Load(); p != nil {
		(*p)()
	}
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

// NotifyReceiveDone invokes onDone at most once when stream's receive side
// reaches application-observed completion (Read returned io.EOF or a remote
// reset error, or CancelRead was called; abrupt=false), or on abrupt connection
// shutdown (abrupt=true). Unread buffered data does not trigger onDone.
func NotifyReceiveDone(stream Stream, onDone func(err error, abrupt bool)) {
	if notifyReceiveDone == nil {
		panic("streamack: quic hooks not registered")
	}
	notifyReceiveDone(stream, onDone)
}
