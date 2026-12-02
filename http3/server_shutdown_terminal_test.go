package http3

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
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
	if ev, ok := e.(qlog.ConnectionClosed); ok && ev.Initiator == qlog.InitiatorRemote {
		close(r.published)
		<-r.resume
	}
}

func (*terminalCloseRecorder) Close() error { return nil }

type terminalCloseIdleTimerObserver struct {
	idleTimerLogHandler
	resume func()
}

func (h *terminalCloseIdleTimerObserver) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "HTTP idle timer" {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "action" && a.Value.String() == "stop" {
				h.resume()
			}
			return true
		})
	}
	return nil
}

func TestServerOptInShutdownTerminalAcceptResult(t *testing.T) {
	for _, tc := range []struct {
		name         string
		peerCode     ErrCode
		transportErr *quic.TransportError
	}{
		{name: "peer_error", peerCode: ErrCodeInternalError},
		{name: "peer_clean_close", peerCode: ErrCodeNoError},
		{
			name: "transport_error", peerCode: ErrCodeInternalError,
			transportErr: &quic.TransportError{Remote: true, ErrorCode: quic.InternalError},
		},
		{name: "accept_cancellation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			await := func(ch <-chan struct{}, what string) {
				t.Helper()
				select {
				case <-ch:
				case <-time.After(5 * time.Second):
					t.Fatalf("timed out waiting for %s", what)
				}
			}
			rec := &terminalCloseRecorder{published: make(chan struct{}), resume: make(chan struct{})}
			resumeQUIC := sync.OnceFunc(func() { close(rec.resume) })
			defer resumeQUIC()
			client, server := newConnPair(t, withServerRecorder(rec))

			// QUIC emits the remote close event after closing the stream maps and
			// before canceling Conn.Context. Release it once HTTP/3 has chosen a
			// branch, either at local close initiation or on return from handleConn.
			s := &Server{
				CloseDrainedConnectionsOnShutdown: true,
				IdleTimeout:                       time.Hour,
				Logger:                            slog.New(&terminalCloseIdleTimerObserver{resume: resumeQUIC}),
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
				// The peer's close drives real teardown in every terminal case.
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
			await(postGoAway, "post-GOAWAY accept")
			if tc.peerCode != 0 {
				require.NoError(t, client.CloseWithError(quic.ApplicationErrorCode(tc.peerCode), "peer closed"))
				await(rec.published, "stream-map close publication")
				rawErr := waitServerResult(t, acceptResult)
				var appErr *quic.ApplicationError
				require.ErrorAs(t, rawErr, &appErr)
				require.True(t, appErr.Remote)
				require.Equal(t, quic.ApplicationErrorCode(tc.peerCode), appErr.ErrorCode)
				require.Equal(t, "peer closed", appErr.ErrorMessage)
				require.NoError(t, s.closeCtx.Err())
			}
			cancel()
			await(s.closeCtx.Done(), "escalation")
			if tc.peerCode == 0 {
				require.ErrorIs(t, waitServerResult(t, acceptResult), context.Canceled)
			}
			require.NoError(t, server.Context().Err())
			resumeHTTP()
			serveErr := waitServerResult(t, served)
			require.ErrorIs(t, waitServerResult(t, shutdown), context.Canceled)
			switch {
			case tc.transportErr != nil:
				var transportErr *quic.TransportError
				require.ErrorAs(t, serveErr, &transportErr)
				require.Same(t, tc.transportErr, transportErr)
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
