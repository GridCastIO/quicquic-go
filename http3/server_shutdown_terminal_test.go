package http3

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/qlog"
	"github.com/GridCastIO/quicquic-go/qlogwriter"
	"github.com/stretchr/testify/require"
)

type terminalCloseRecorder struct {
	published chan struct{}
	resume    chan struct{}
}

func (r *terminalCloseRecorder) RecordEvent(e qlogwriter.Event) {
	if _, ok := e.(qlog.ConnectionClosed); ok {
		close(r.published)
		<-r.resume
	}
}

func (*terminalCloseRecorder) Close() error { return nil }

type cancelWritePacketConn struct {
	net.PacketConn
	cancelWrites atomic.Bool
}

func (c *cancelWritePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.cancelWrites.Load() {
		return 0, context.Canceled
	}
	return c.PacketConn.WriteTo(p, addr)
}

func TestServerOptInShutdownTerminalAcceptResult(t *testing.T) {
	for _, tc := range []struct {
		name           string
		peerCode       ErrCode
		transportErr   *quic.TransportError
		socketCanceled bool
	}{
		{name: "peer_error", peerCode: ErrCodeInternalError},
		{name: "peer_clean_close", peerCode: ErrCodeNoError},
		{
			name: "transport_error", peerCode: ErrCodeInternalError,
			transportErr: &quic.TransportError{Remote: true, ErrorCode: quic.InternalError},
		},
		{name: "socket_cancellation", socketCanceled: true},
		{name: "accept_cancellation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &terminalCloseRecorder{published: make(chan struct{}), resume: make(chan struct{})}
			resumeQUIC := sync.OnceFunc(func() { close(rec.resume) })
			defer resumeQUIC()
			opts := []connPairOpt{withServerRecorder(rec)}
			var socket *cancelWritePacketConn
			if tc.socketCanceled {
				socket = &cancelWritePacketConn{PacketConn: newUDPConnLocalhost(t)}
				opts = append(opts, withDatagrams(), func(o *connPairOpts) { o.serverPacketConn = socket })
			}
			client, server := newConnPair(t, opts...)

			// QUIC emits the close event after closing the stream maps and
			// before canceling Conn.Context. Sample before releasing the recorder
			// so deferred cleanup can't mask a missing wait. The stop at local
			// close initiation can see a live context. The final stop runs on exit.
			var canceledAtLastStop atomic.Bool
			s := &Server{
				CloseDrainedConnectionsOnShutdown: true,
				IdleTimeout:                       time.Hour,
				Logger: slog.New(&idleTimerLogHandler{onStop: func() {
					canceledAtLastStop.Store(server.Context().Err() == context.Canceled)
					resumeQUIC()
				}}),
			}
			postGoAway := make(chan struct{})
			acceptResult := make(chan error, 1)
			readResult := make(chan struct{})
			resumeHTTP := sync.OnceFunc(func() { close(readResult) })
			defer resumeHTTP()
			s.testAcceptStream = func(ctx context.Context, c *quic.Conn) (*quic.Stream, error) {
				if ctx != s.closeCtx {
					return c.AcceptStream(ctx)
				}
				close(postGoAway)
				str, err := c.AcceptStream(ctx)
				acceptResult <- err
				<-readResult
				// The peer close drives real teardown in the typed transport case.
				// Inject a transport error only to check its serving-error mapping.
				if tc.transportErr != nil {
					return nil, tc.transportErr
				}
				return str, err
			}
			// Keep the local drain worker from initiating a close before escalation.
			s.testAfterGoAwayAcked = func() { <-s.closeCtx.Done() }

			served, shutdown := make(chan error, 1), make(chan error, 1)
			go func() { served <- s.ServeQUICConn(server) }()
			ctrl := acceptServerControlStreamAndSettings(t, client)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { shutdown <- s.Shutdown(ctx) }()
			require.Equal(t, &goAwayFrame{StreamID: 0}, readControlStreamFrame(t, ctrl))
			waitShutdownSignal(t, postGoAway, "post-GOAWAY accept", 5*time.Second)
			if socket != nil {
				socket.cancelWrites.Store(true)
				// Queue a write if QUIC has not already hit the socket error.
				if err := server.SendDatagram([]byte{1}); err != nil {
					require.ErrorIs(t, err, context.Canceled)
				}
				waitShutdownSignal(t, rec.published, "stream-map close publication", 5*time.Second)
				require.Equal(t, context.Canceled, waitServerResult(t, acceptResult))
				require.NoError(t, s.closeCtx.Err())
			} else if tc.peerCode != 0 {
				require.NoError(t, client.CloseWithError(quic.ApplicationErrorCode(tc.peerCode), "peer closed"))
				waitShutdownSignal(t, rec.published, "stream-map close publication", 5*time.Second)
				rawErr := waitServerResult(t, acceptResult)
				var appErr *quic.ApplicationError
				require.ErrorAs(t, rawErr, &appErr)
				require.True(t, appErr.Remote)
				require.Equal(t, quic.ApplicationErrorCode(tc.peerCode), appErr.ErrorCode)
				require.Equal(t, "peer closed", appErr.ErrorMessage)
				require.NoError(t, s.closeCtx.Err())
			}
			cancel()
			waitShutdownSignal(t, s.closeCtx.Done(), "escalation", 5*time.Second)
			if tc.peerCode == 0 && socket == nil {
				require.ErrorIs(t, waitServerResult(t, acceptResult), context.Canceled)
			}
			require.NoError(t, server.Context().Err())
			resumeHTTP()
			serveErr := waitServerResult(t, served)
			require.True(t, canceledAtLastStop.Load(), "final idle-timer stop must observe QUIC teardown")
			require.ErrorIs(t, waitServerResult(t, shutdown), context.Canceled)
			switch {
			case tc.transportErr != nil:
				var transportErr *quic.TransportError
				require.ErrorAs(t, serveErr, &transportErr)
				require.Same(t, tc.transportErr, transportErr)
			case socket != nil:
				require.ErrorIs(t, serveErr, context.Canceled)
			case tc.peerCode == 0:
				require.ErrorIs(t, serveErr, http.ErrServerClosed)
				requireRemoteH3NoError(t, client)
			case tc.peerCode == ErrCodeNoError:
				require.NoError(t, serveErr)
			default:
				var h3Err *Error
				require.ErrorAs(t, serveErr, &h3Err)
				require.True(t, h3Err.Remote)
				require.Equal(t, tc.peerCode, h3Err.ErrorCode)
				require.Equal(t, "peer closed", h3Err.ErrorMessage)
			}
		})
	}
}
