package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/http3/qlog"
	"github.com/GridCastIO/quicquic-go/internal/streamack"
	quicqlog "github.com/GridCastIO/quicquic-go/qlog"
	"github.com/GridCastIO/quicquic-go/qlogwriter"
	"github.com/GridCastIO/quicquic-go/quicvarint"
	"github.com/GridCastIO/quicquic-go/testutils/events"

	"github.com/stretchr/testify/require"
)

func readControlStreamFrame(t *testing.T, controlStr *quic.ReceiveStream) frame {
	t.Helper()
	fp := &frameParser{r: controlStr}
	f, err := fp.ParseNext(nil)
	require.NoError(t, err)
	return f
}

func acceptServerControlStreamAndSettings(t *testing.T, clientConn *quic.Conn) *quic.ReceiveStream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	controlStr, err := clientConn.AcceptUniStream(ctx)
	require.NoError(t, err)
	typ, err := quicvarint.Read(quicvarint.NewReader(controlStr))
	require.NoError(t, err)
	require.EqualValues(t, streamTypeControlStream, typ)
	f := readControlStreamFrame(t, controlStr)
	require.IsType(t, &settingsFrame{}, f)
	return controlStr
}

func readFullResponse(t *testing.T, str io.Reader) (map[string][]string, []byte) {
	t.Helper()
	hfs := decodeHeader(t, str)
	fp := &frameParser{r: str}
	var body []byte
	for {
		f, err := fp.ParseNext(nil)
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		df, ok := f.(*dataFrame)
		require.True(t, ok, "expected DATA frame, got %T", f)
		chunk := make([]byte, df.Length)
		_, err = io.ReadFull(str, chunk)
		require.NoError(t, err)
		body = append(body, chunk...)
	}
	return hfs, body
}

// consumeRequestBodyEOF drains r.Body to EOF before a test handler returns so
// normal response completion does not send STOP_SENDING(H3_NO_ERROR) while the
// client is still closing its raw request stream.
func consumeRequestBodyEOF(r *http.Request) error {
	_, err := io.Copy(io.Discard, r.Body)
	return err
}

func requireReqBodyRead(t *testing.T, ch <-chan error) {
	t.Helper()
	select {
	case err := <-ch:
		require.NoError(t, err)
	default:
		t.Fatal("handler did not report request body read result")
	}
}

func requireRemoteH3NoError(t *testing.T, conn *quic.Conn) {
	t.Helper()
	select {
	case <-conn.Context().Done():
		var appErr *quic.ApplicationError
		require.ErrorAs(t, context.Cause(conn.Context()), &appErr)
		require.True(t, appErr.Remote)
		require.Equal(t, quic.ApplicationErrorCode(ErrCodeNoError), appErr.ErrorCode)
	case <-time.After(2 * time.Second):
		t.Fatal("client did not observe remote H3_NO_ERROR close")
	}
}

func requireGoAwayQlogEvent(t *testing.T, rec *events.Recorder, expectedStreamID quic.StreamID) {
	t.Helper()
	var found []qlog.GoAwayFrame
	for _, ev := range rec.Events(qlog.FrameCreated{}) {
		fc := ev.(qlog.FrameCreated)
		if ga, ok := fc.Frame.Frame.(qlog.GoAwayFrame); ok {
			found = append(found, ga)
		}
	}
	require.Len(t, found, 1, "expected exactly one GOAWAY FrameCreated event")
	require.Equal(t, expectedStreamID, found[0].StreamID)
}

// udpPacketRelay relays UDP packets between one client address and a fixed
// server address, allowing tests to hold client->server packets (such as ACKs)
// deterministically without sleeps.
type udpPacketRelay struct {
	frontend  *net.UDPConn
	backend   *net.UDPConn
	dropC2S   atomic.Bool
	c2sDropCh chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func newUDPPacketRelay(t *testing.T, serverAddr *net.UDPAddr) *udpPacketRelay {
	t.Helper()
	r := &udpPacketRelay{
		frontend:  newUDPConnLocalhost(t),
		backend:   newUDPConnLocalhost(t),
		c2sDropCh: make(chan struct{}, 16),
	}
	var clientAddr atomic.Pointer[net.UDPAddr]
	r.wg.Add(2)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 64<<10)
		for {
			n, addr, err := r.frontend.ReadFromUDP(buf)
			if err != nil {
				return
			}
			clientAddr.Store(addr)
			if r.dropC2S.Load() {
				select {
				case r.c2sDropCh <- struct{}{}:
				default:
				}
				continue
			}
			if _, err := r.backend.WriteToUDP(buf[:n], serverAddr); err != nil {
				return
			}
		}
	}()
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 64<<10)
		for {
			n, _, err := r.backend.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if dst := clientAddr.Load(); dst != nil {
				if _, err := r.frontend.WriteToUDP(buf[:n], dst); err != nil {
					return
				}
			}
		}
	}()
	t.Cleanup(func() { r.Close() })
	return r
}

func (r *udpPacketRelay) Addr() net.Addr { return r.frontend.LocalAddr() }

func (r *udpPacketRelay) drainDroppedC2S() {
	for {
		select {
		case <-r.c2sDropCh:
		default:
			return
		}
	}
}

func (r *udpPacketRelay) Close() {
	r.closeOnce.Do(func() {
		_ = r.frontend.Close()
		_ = r.backend.Close()
		r.wg.Wait()
	})
}

func newCustomConnPair(t *testing.T, clientConf, serverConf *quic.Config, useRelay bool) (*quic.Conn, *quic.Conn, *udpPacketRelay) {
	t.Helper()
	ln, err := quic.ListenEarly(newUDPConnLocalhost(t), getTLSConfig(), serverConf)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	dialAddr := ln.Addr()
	var relay *udpPacketRelay
	if useRelay {
		relay = newUDPPacketRelay(t, ln.Addr().(*net.UDPAddr))
		dialAddr = relay.Addr()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cl, err := quic.DialEarly(ctx, newUDPConnLocalhost(t), dialAddr, getTLSClientConfig(), clientConf)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cl.CloseWithError(0, "") })

	srv, err := ln.Accept(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.CloseWithError(0, "") })
	select {
	case <-srv.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal("handshake timeout")
	}
	return cl, srv, relay
}

func TestServerOptInShutdownClosesDrainedNonClosingPeer(t *testing.T) {
	var serverRecorder events.Recorder
	handlerDone := make(chan struct{})
	reqBodyErrCh := make(chan error, 1)
	goAwayAcked := make(chan struct{})
	var goAwayAckOnce sync.Once
	s := &Server{
		CloseDrainedConnectionsOnShutdown: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			reqBodyErrCh <- consumeRequestBodyEOF(r)
			_, _ = w.Write([]byte("ok"))
		}),
		testAfterGoAwayAcked: func() {
			goAwayAckOnce.Do(func() { close(goAwayAcked) })
		},
	}

	clientConn, serverConn := newConnPair(t, withServerRecorder(&serverRecorder))
	served := make(chan error, 1)
	go func() { served <- s.ServeQUICConn(serverConn) }()

	acceptServerControlStreamAndSettings(t, clientConn)

	reqStr, err := clientConn.OpenStream()
	require.NoError(t, err)
	_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil)))
	require.NoError(t, err)
	require.NoError(t, reqStr.Close())

	// Read full response, but never close clientConn (Firefox-like non-closing peer).
	hfs, body := readFullResponse(t, reqStr)
	require.Equal(t, []string{"200"}, hfs[":status"])
	require.Equal(t, []byte("ok"), body)
	<-handlerDone
	requireReqBodyRead(t, reqBodyErrCh)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	shutdownErr := make(chan error, 1)
	go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

	// Observe transport-acknowledged GOAWAY and remote H3_NO_ERROR close without
	// racing controlStr application Read against CONNECTION_CLOSE.
	select {
	case <-goAwayAcked:
	case <-time.After(2 * time.Second):
		t.Fatal("GOAWAY was not transport-acknowledged")
	}
	require.NoError(t, waitServerResult(t, shutdownErr))
	require.NoError(t, waitServerResult(t, served))
	requireRemoteH3NoError(t, clientConn)
	requireGoAwayQlogEvent(t, &serverRecorder, 4)
}

// Decisive test 1a: hold GOAWAY ACK while the response is complete and ACKed.
// Proves the server cannot close until control-stream bytes through GOAWAY are acknowledged.
func TestServerOptInShutdownHoldsUntilGoAwayAcked(t *testing.T) {
	respAcked := make(chan error, 1)
	workerDone := make(chan struct{})
	waitRegistered := make(chan struct{})
	var waitRegOnce sync.Once
	streamack.SetOnWaitWrittenRegisteredForTest(func() {
		waitRegOnce.Do(func() { close(waitRegistered) })
	})
	t.Cleanup(func() { streamack.SetOnWaitWrittenRegisteredForTest(nil) })

	goAwayAcked := make(chan struct{})
	drainDecision := make(chan bool, 1)
	reqBodyErrCh := make(chan error, 1)
	var goAwayAckOnce sync.Once
	s := &Server{
		CloseDrainedConnectionsOnShutdown: true,
		IdleTimeout:                       0,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqBodyErrCh <- consumeRequestBodyEOF(r)
			_, _ = w.Write([]byte("done"))
		}),
		testBeforeTrackStream: func(str *quic.Stream) {
			streamack.NotifyTerminalAck(str, func(err error) { respAcked <- err })
		},
		testAfterWorkerDone: func() {
			close(workerDone)
		},
		testAfterGoAwayAcked: func() {
			goAwayAckOnce.Do(func() { close(goAwayAcked) })
		},
		testOnDrainDecision: func(authorized bool) {
			drainDecision <- authorized
		},
	}

	clientConn, serverConn, relay := newCustomConnPair(t, &quic.Config{}, &quic.Config{}, true)
	served := make(chan error, 1)
	go func() { served <- s.ServeQUICConn(serverConn) }()

	controlStr := acceptServerControlStreamAndSettings(t, clientConn)

	reqStr, err := clientConn.OpenStream()
	require.NoError(t, err)
	_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil)))
	require.NoError(t, err)
	require.NoError(t, reqStr.Close())

	hfs, body := readFullResponse(t, reqStr)
	require.Equal(t, []string{"200"}, hfs[":status"])
	require.Equal(t, []byte("done"), body)

	// Wait for worker completion AND transport ACK of the response stream before holding ACKs.
	select {
	case <-workerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not finish")
	}
	requireReqBodyRead(t, reqBodyErrCh)
	select {
	case err := <-respAcked:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("response FIN was not transport-acknowledged")
	}

	// Block client->server packets after response FIN is ACKed and clear any pre-GOAWAY tokens.
	relay.dropC2S.Store(true)
	relay.drainDroppedC2S()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shutdownErr := make(chan error, 1)
	go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

	// Confirm WaitWrittenAcked actually registered an outstanding control-stream
	// waiter (detects any mutation that bypasses WaitWrittenAcked), and confirm
	// the client received GOAWAY while reverse ACKs are held.
	select {
	case <-waitRegistered:
	case <-time.After(2 * time.Second):
		t.Fatal("WaitWrittenAcked did not register an outstanding control-stream waiter")
	}
	require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))

	// While GOAWAY ACK is held, Shutdown and the connection must stay open.
	select {
	case <-goAwayAcked:
		t.Fatal("GOAWAY ACK hook fired while client->server ACKs were blocked")
	default:
	}
	select {
	case auth := <-drainDecision:
		t.Fatalf("drain decision ran (%v) before GOAWAY was acknowledged", auth)
	default:
	}
	select {
	case err := <-shutdownErr:
		t.Fatalf("Shutdown returned before GOAWAY was acknowledged: %v", err)
	default:
	}
	require.NoError(t, serverConn.Context().Err(), "server closed connection before GOAWAY ACK")

	// Release client->server packets so the server receives the GOAWAY ACK.
	relay.dropC2S.Store(false)

	select {
	case <-goAwayAcked:
	case <-time.After(2 * time.Second):
		t.Fatal("GOAWAY was not acknowledged after releasing relay")
	}
	require.True(t, <-drainDecision)
	require.NoError(t, waitServerResult(t, shutdownErr))
	require.NoError(t, waitServerResult(t, served))
	requireRemoteH3NoError(t, clientConn)
}

// Decisive test 1b: hold response FIN unacknowledged (via stream flow control after
// worker return, clearStream, and str.Close have all completed) while GOAWAY is sent
// and transport-acknowledged. Proves response FIN ACK is the sole remaining obligation
// (pending == 1) and detects bypassed waits even under delayed shutdown-worker schedules.
func TestServerOptInShutdownHoldsUntilResponseFinAcked(t *testing.T) {
	workerDone := make(chan struct{})
	serverStrCh := make(chan *quic.Stream, 1)
	goAwayAcked := make(chan struct{})
	drainBlockedPending := make(chan int, 1)
	drainDecision := make(chan bool, 1)
	allowClose := make(chan struct{})
	var allowCloseOnce sync.Once
	releaseClose := func() { allowCloseOnce.Do(func() { close(allowClose) }) }
	t.Cleanup(releaseClose)
	var goAwayAckOnce sync.Once

	// 1024 fills the client's InitialStreamReceiveWindow; the remaining 256 bytes
	// plus FIN stay buffered in SendStream.nextFrame so the worker exits and
	// clearStream runs while FIN is still unacknowledged.
	payload := bytes.Repeat([]byte("a"), 1024+256)
	reqBodyErrCh := make(chan error, 1)
	writeErrCh := make(chan error, 1)
	s := &Server{
		CloseDrainedConnectionsOnShutdown: true,
		IdleTimeout:                       0,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqBodyErrCh <- consumeRequestBodyEOF(r)
			_, err := w.Write(payload)
			writeErrCh <- err
		}),
		testBeforeTrackStream: func(str *quic.Stream) {
			serverStrCh <- str
		},
		testAfterWorkerDone: func() {
			close(workerDone)
		},
		testAfterGoAwayAcked: func() {
			goAwayAckOnce.Do(func() { close(goAwayAcked) })
		},
		testOnDrainBlocked: func(pending int) {
			drainBlockedPending <- pending
		},
		testOnDrainDecision: func(authorized bool) {
			drainDecision <- authorized
			if authorized {
				<-allowClose
			}
		},
	}

	clientConf := &quic.Config{
		InitialStreamReceiveWindow:     1024,
		InitialConnectionReceiveWindow: 1 << 20,
	}
	clientConn, serverConn, _ := newCustomConnPair(t, clientConf, &quic.Config{}, false)
	served := make(chan error, 1)
	go func() { served <- s.ServeQUICConn(serverConn) }()

	controlStr := acceptServerControlStreamAndSettings(t, clientConn)

	reqStr, err := clientConn.OpenStream()
	require.NoError(t, err)
	_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil)))
	require.NoError(t, err)
	require.NoError(t, reqStr.Close())

	var serverStr *quic.Stream
	select {
	case serverStr = <-serverStrCh:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not accept request stream")
	}

	// Wait until worker goroutine returned (after defer drain.done(nil)) AND
	// stateTrackingStream.Close/clearStream completed, while the client has NOT
	// read from reqStr so stream flow control still holds tail+FIN.
	select {
	case <-serverStr.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("server stream Close did not complete")
	}
	select {
	case <-workerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not complete")
	}
	requireReqBodyRead(t, reqBodyErrCh)
	select {
	case err := <-writeErrCh:
		require.NoError(t, err)
	default:
		t.Fatal("handler did not report response write result")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shutdownErr := make(chan error, 1)
	go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

	// Observe GOAWAY delivered & ACKed, AND waitDrained explicitly blocking on
	// pending == 1 (solely the response FIN ACK obligation, zero extra obligations).
	require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
	select {
	case <-goAwayAcked:
	case <-time.After(2 * time.Second):
		t.Fatal("GOAWAY was not transport-acknowledged")
	}
	select {
	case pending := <-drainBlockedPending:
		require.Equal(t, 1, pending, "response FIN ACK must be the sole remaining drain obligation")
	case auth := <-drainDecision:
		t.Fatalf("drain decision ran (%v) without blocking on unacknowledged response FIN", auth)
	case <-time.After(2 * time.Second):
		t.Fatal("waitDrained did not reach the blocked drain decision point")
	}
	select {
	case err := <-shutdownErr:
		t.Fatalf("Shutdown returned before response FIN was acknowledged: %v", err)
	default:
	}
	require.NoError(t, serverConn.Context().Err(), "server closed connection before response FIN ACK")

	// Grant MAX_STREAM_DATA by reading the full response; allowClose keeps
	// CONNECTION_CLOSE ordered after the application finishes reading the payload.
	hfs, body := readFullResponse(t, reqStr)
	require.Equal(t, []string{"200"}, hfs[":status"])
	require.Equal(t, payload, body)

	select {
	case auth := <-drainDecision:
		require.True(t, auth)
	case <-time.After(2 * time.Second):
		t.Fatal("drain decision did not authorize close after response FIN ACK")
	}
	releaseClose()

	require.NoError(t, waitServerResult(t, shutdownErr))
	require.NoError(t, waitServerResult(t, served))
	requireRemoteH3NoError(t, clientConn)
}

// Decisive test 2: pause the worker goroutine (not the accept loop) before TrackStream,
// let handleConn send GOAWAY and confirm its ACK, assert Shutdown stays blocked, then
// release the worker and verify clean drained close.
func TestServerOptInShutdownWorkerPausedBeforeTrackStream(t *testing.T) {
	workerEntered := make(chan struct{})
	releaseWorker := make(chan struct{})
	var releaseOnce sync.Once
	unblockWorker := func() { releaseOnce.Do(func() { close(releaseWorker) }) }
	t.Cleanup(unblockWorker)

	allowClose := make(chan struct{})
	var allowCloseOnce sync.Once
	releaseClose := func() { allowCloseOnce.Do(func() { close(allowClose) }) }
	t.Cleanup(releaseClose)

	goAwayAcked := make(chan struct{})
	drainBlockedPending := make(chan int, 1)
	var goAwayAckOnce sync.Once

	s := &Server{
		CloseDrainedConnectionsOnShutdown: true,
		IdleTimeout:                       0,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("survived"))
		}),
		testBeforeTrackStream: func(str *quic.Stream) {
			close(workerEntered)
			<-releaseWorker
		},
		testAfterGoAwayAcked: func() {
			goAwayAckOnce.Do(func() { close(goAwayAcked) })
		},
		testOnDrainBlocked: func(pending int) {
			drainBlockedPending <- pending
		},
		testOnDrainDecision: func(authorized bool) {
			if authorized {
				<-allowClose
			}
		},
	}

	clientConn, serverConn := newConnPair(t)
	served := make(chan error, 1)
	go func() { served <- s.ServeQUICConn(serverConn) }()

	controlStr := acceptServerControlStreamAndSettings(t, clientConn)

	reqStr, err := clientConn.OpenStream()
	require.NoError(t, err)
	_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil)))
	require.NoError(t, err)
	require.NoError(t, reqStr.Close())

	// Worker goroutine has spawned and paused before calling TrackStream.
	select {
	case <-workerEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not reach pre-TrackStream pause")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shutdownErr := make(chan error, 1)
	go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

	// handleConn enters graceful shutdown, sends GOAWAY(4), receives its ACK,
	// and blocks in waitDrained with all 3 reserved obligations still pending.
	require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
	select {
	case <-goAwayAcked:
	case <-time.After(2 * time.Second):
		t.Fatal("GOAWAY was not transport-acknowledged")
	}
	select {
	case pending := <-drainBlockedPending:
		require.Equal(t, 3, pending)
	case <-time.After(2 * time.Second):
		t.Fatal("waitDrained did not block while worker was paused before TrackStream")
	}
	select {
	case err := <-shutdownErr:
		t.Fatalf("Shutdown closed prematurely before worker called TrackStream: %v", err)
	default:
	}
	require.NoError(t, serverConn.Context().Err(), "server closed connection while worker paused before TrackStream")

	// Release the worker; read full response before releasing CONNECTION_CLOSE.
	unblockWorker()

	hfs, body := readFullResponse(t, reqStr)
	require.Equal(t, []string{"200"}, hfs[":status"])
	require.Equal(t, []byte("survived"), body)
	releaseClose()

	require.NoError(t, waitServerResult(t, shutdownErr))
	require.NoError(t, waitServerResult(t, served))
	requireRemoteH3NoError(t, clientConn)
}

func TestServerShutdownSlowReader(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 32<<10)

	t.Run("default preserves unread buffered response bytes", func(t *testing.T) {
		respAcked := make(chan error, 1)
		reqBodyErrCh := make(chan error, 1)
		s := &Server{
			CloseDrainedConnectionsOnShutdown: false,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reqBodyErrCh <- consumeRequestBodyEOF(r)
				_, _ = w.Write(payload)
			}),
			testBeforeTrackStream: func(str *quic.Stream) {
				streamack.NotifyTerminalAck(str, func(err error) { respAcked <- err })
			},
		}

		clientConn, serverConn := newConnPair(t)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		controlStr := acceptServerControlStreamAndSettings(t, clientConn)

		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil)))
		require.NoError(t, err)
		require.NoError(t, reqStr.Close())

		// Slow reader consumes response headers and 1 byte of the DATA payload, leaving the rest buffered.
		hfs := decodeHeader(t, reqStr)
		require.Equal(t, []string{"200"}, hfs[":status"])
		fp := &frameParser{r: reqStr}
		f, err := fp.ParseNext(nil)
		require.NoError(t, err)
		df, ok := f.(*dataFrame)
		require.True(t, ok)
		require.EqualValues(t, len(payload), df.Length)

		firstByte := make([]byte, 1)
		_, err = io.ReadFull(reqStr, firstByte)
		require.NoError(t, err)

		// Synchronize deterministically on transport ACK + FIN of the 32 KiB response.
		select {
		case err := <-respAcked:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("response FIN was not transport-acknowledged")
		}
		requireReqBodyRead(t, reqBodyErrCh)

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
		require.NoError(t, serverConn.Context().Err(), "default Shutdown must not close connection prematurely")

		// Slow reader finishes reading all remaining unread buffered bytes.
		rest := make([]byte, len(payload)-1)
		_, err = io.ReadFull(reqStr, rest)
		require.NoError(t, err)
		require.Equal(t, payload, append(firstByte, rest...))
		_, err = fp.ParseNext(nil)
		require.ErrorIs(t, err, io.EOF)

		// Peer closes cleanly -> Shutdown returns nil.
		require.NoError(t, clientConn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), ""))
		require.NoError(t, waitServerResult(t, shutdownErr))
		require.NoError(t, waitServerResult(t, served))
	})

	t.Run("opt-in closes after transport ACK and FIN", func(t *testing.T) {
		var serverRecorder events.Recorder
		respAcked := make(chan error, 1)
		reqBodyErrCh := make(chan error, 1)
		goAwayAcked := make(chan struct{})
		var goAwayAckOnce sync.Once
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reqBodyErrCh <- consumeRequestBodyEOF(r)
				_, _ = w.Write(payload)
			}),
			testBeforeTrackStream: func(str *quic.Stream) {
				streamack.NotifyTerminalAck(str, func(err error) { respAcked <- err })
			},
			testAfterGoAwayAcked: func() {
				goAwayAckOnce.Do(func() { close(goAwayAcked) })
			},
		}

		clientConn, serverConn := newConnPair(t, withServerRecorder(&serverRecorder))
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		acceptServerControlStreamAndSettings(t, clientConn)

		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil)))
		require.NoError(t, err)
		require.NoError(t, reqStr.Close())

		hfs := decodeHeader(t, reqStr)
		require.Equal(t, []string{"200"}, hfs[":status"])
		fp := &frameParser{r: reqStr}
		f, err := fp.ParseNext(nil)
		require.NoError(t, err)
		df, ok := f.(*dataFrame)
		require.True(t, ok)
		require.EqualValues(t, len(payload), df.Length)

		firstByte := make([]byte, 1)
		_, err = io.ReadFull(reqStr, firstByte)
		require.NoError(t, err)

		// Synchronize on transport ACK + FIN before calling Shutdown; keep response unread.
		select {
		case err := <-respAcked:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("response FIN was not transport-acknowledged")
		}
		requireReqBodyRead(t, reqBodyErrCh)

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		select {
		case <-goAwayAcked:
		case <-time.After(2 * time.Second):
			t.Fatal("GOAWAY was not transport-acknowledged")
		}
		require.NoError(t, waitServerResult(t, shutdownErr))
		require.NoError(t, waitServerResult(t, served))
		requireRemoteH3NoError(t, clientConn)
		requireGoAwayQlogEvent(t, &serverRecorder, 4)

		// Because the full response through FIN was already buffered before
		// H3_NO_ERROR arrived, the quicquic-go receiver drains it cleanly (#1607).
		remaining, readErr := io.ReadAll(reqStr)
		require.NoError(t, readErr)
		require.Equal(t, payload[1:], remaining)
	})
}

func TestServerOptInShutdownServeQUICConnOwnership(t *testing.T) {
	var serverRecorder events.Recorder
	goAwayAcked := make(chan struct{})
	var goAwayAckOnce sync.Once
	s := &Server{
		CloseDrainedConnectionsOnShutdown: true,
		testAfterGoAwayAcked: func() {
			goAwayAckOnce.Do(func() { close(goAwayAcked) })
		},
	}

	admittedClient, admittedServer := newConnPair(t, withServerRecorder(&serverRecorder))
	served := make(chan error, 1)
	go func() { served <- s.ServeQUICConn(admittedServer) }()

	acceptServerControlStreamAndSettings(t, admittedClient)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	shutdownErr := make(chan error, 1)
	go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

	select {
	case <-goAwayAcked:
	case <-time.After(2 * time.Second):
		t.Fatal("GOAWAY was not transport-acknowledged")
	}
	require.NoError(t, waitServerResult(t, shutdownErr))
	require.NoError(t, waitServerResult(t, served))
	requireRemoteH3NoError(t, admittedClient)
	requireGoAwayQlogEvent(t, &serverRecorder, 0)

	// Unadmitted / rejected ServeQUICConn call must return http.ErrServerClosed
	// without closing the caller-owned connection.
	_, rejectedServer := newConnPair(t)
	require.ErrorIs(t, s.ServeQUICConn(rejectedServer), http.ErrServerClosed)
	require.NoError(t, rejectedServer.Context().Err(), "rejected ServeQUICConn connection must remain caller-owned")
}

// C-011: Verify admitted connection ownership from admission through SETTINGS
// setup under both zero uni-stream credit and flow-blocked SETTINGS writes.
func TestServerServeQUICConnSetupOwnership(t *testing.T) {
	t.Run("zero uni-stream credit default leaves live conn caller-owned", func(t *testing.T) {
		clientConf := &quic.Config{MaxIncomingUniStreams: -1}
		_, serverConn, _ := newCustomConnPair(t, clientConf, &quic.Config{}, false)

		var s Server
		err := s.ServeQUICConn(serverConn)
		require.ErrorContains(t, err, "opening the control stream failed")
		require.NoError(t, serverConn.Context().Err(), "default mode leaves live conn caller-owned on setup error")
		require.NoError(t, s.Close())
		require.NoError(t, serverConn.Context().Err())
	})

	t.Run("zero uni-stream credit opt-in retains ownership and denies drained close", func(t *testing.T) {
		clientConf := &quic.Config{MaxIncomingUniStreams: -1}
		clientConn, serverConn, _ := newCustomConnPair(t, clientConf, &quic.Config{}, false)

		connContextEntered := make(chan struct{})
		rawConnCh := make(chan *RawServerConn, 1)
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       time.Hour,
			ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context {
				close(connContextEntered)
				return ctx
			},
			testOnRawServerConn: func(c *RawServerConn) {
				rawConnCh <- c
			},
		}
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()
		<-connContextEntered
		hconn := <-rawConnCh

		// Shutdown must NOT authorize drained close after live setup failure;
		// instead it escalates to Close when the Shutdown context expires, and
		// stops the setup-owned HTTP idle timer cleanly.
		shutdownCtx, cancel := context.WithTimeout(context.Background(), scaleDuration(40*time.Millisecond))
		defer cancel()
		deadline, ok := shutdownCtx.Deadline()
		require.True(t, ok)

		err := s.Shutdown(shutdownCtx)
		require.False(t, time.Now().Before(deadline), "opt-in Shutdown must not drain-close after setup failure")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.ErrorIs(t, waitServerResult(t, served), http.ErrServerClosed)
		requireRemoteH3NoError(t, clientConn)
		require.False(t, hconn.idleTimer.Stop(), "setup-owned idleTimer must be stopped after escalation")
	})

	t.Run("flow-blocked SETTINGS write interrupted by Close in opt-in mode", func(t *testing.T) {
		// Build AdditionalSettings larger than MaxPacketBufferSize so ctrlStr.Write
		// blocks against a 1-byte client stream receive window.
		additional := make(map[uint64]uint64, 512)
		for i := range uint64(512) {
			additional[0x10000+i] = 1<<60 + i
		}
		clientConf := &quic.Config{
			InitialStreamReceiveWindow:     1,
			InitialConnectionReceiveWindow: 1 << 20,
		}
		clientConn, serverConn, _ := newCustomConnPair(t, clientConf, &quic.Config{}, false)

		connContextEntered := make(chan struct{})
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			AdditionalSettings:                additional,
			ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context {
				close(connContextEntered)
				return ctx
			},
		}
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()
		<-connContextEntered

		// Wait until the server opens the control stream (meaning ctrlStr.Write is in progress/blocked).
		acceptCtx, cancelAccept := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelAccept()
		_, err := clientConn.AcceptUniStream(acceptCtx)
		require.NoError(t, err)

		// Escalating Shutdown context (or Close) must interrupt blocked SETTINGS without peer intervention.
		shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
		cancelShutdown()
		require.ErrorIs(t, s.Shutdown(shutdownCtx), context.Canceled)
		require.ErrorIs(t, waitServerResult(t, served), http.ErrServerClosed)
		requireRemoteH3NoError(t, clientConn)
	})
}

func TestServerOptInShutdownWaitsForActiveHeaderRead(t *testing.T) {
	fullReq := encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil))
	require.Greater(t, len(fullReq), 4)

	t.Run("completes headers then drains", func(t *testing.T) {
		streamAccepted := make(chan struct{})
		goAwayAcked := make(chan struct{})
		drainBlocked := make(chan int, 1)
		drainDecision := make(chan bool, 1)
		allowClose := make(chan struct{})
		var allowCloseOnce sync.Once
		releaseClose := func() { allowCloseOnce.Do(func() { close(allowClose) }) }
		t.Cleanup(releaseClose)
		var goAwayAckOnce sync.Once
		reqBodyErrCh := make(chan error, 1)
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       0,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reqBodyErrCh <- consumeRequestBodyEOF(r)
				_, _ = w.Write([]byte("headers-finished"))
			}),
			testBeforeTrackStream: func(*quic.Stream) {
				close(streamAccepted)
			},
			testAfterGoAwayAcked: func() {
				goAwayAckOnce.Do(func() { close(goAwayAcked) })
			},
			testOnDrainBlocked: func(pending int) {
				drainBlocked <- pending
			},
			testOnDrainDecision: func(authorized bool) {
				drainDecision <- authorized
				if authorized {
					<-allowClose
				}
			},
		}

		clientConn, serverConn := newConnPair(t)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		controlStr := acceptServerControlStreamAndSettings(t, clientConn)

		// Send only the first 2 bytes of the HEADERS frame so server blocks reading headers.
		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr.Write(fullReq[:2])
		require.NoError(t, err)

		select {
		case <-streamAccepted:
		case <-time.After(2 * time.Second):
			t.Fatal("server did not accept request stream")
		}

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
		select {
		case <-goAwayAcked:
		case <-time.After(2 * time.Second):
			t.Fatal("GOAWAY was not acknowledged")
		}
		select {
		case pending := <-drainBlocked:
			require.Equal(t, 3, pending)
		case auth := <-drainDecision:
			t.Fatalf("drain decision ran (%v) while header read was still active", auth)
		case <-time.After(2 * time.Second):
			t.Fatal("waitDrained did not report blocked while header read was active")
		}
		select {
		case err := <-shutdownErr:
			t.Fatalf("Shutdown returned while header read was active: %v", err)
		default:
		}
		require.NoError(t, serverConn.Context().Err())

		// Finish sending headers -> handler runs -> read full response before releasing close.
		_, err = reqStr.Write(fullReq[2:])
		require.NoError(t, err)
		require.NoError(t, reqStr.Close())

		hfs, body := readFullResponse(t, reqStr)
		require.Equal(t, []string{"200"}, hfs[":status"])
		require.Equal(t, []byte("headers-finished"), body)
		requireReqBodyRead(t, reqBodyErrCh)
		require.True(t, <-drainDecision)
		releaseClose()

		require.NoError(t, waitServerResult(t, shutdownErr))
		require.NoError(t, waitServerResult(t, served))
		requireRemoteH3NoError(t, clientConn)
	})

	t.Run("header read failure releases drain", func(t *testing.T) {
		streamAccepted := make(chan struct{})
		goAwayAcked := make(chan struct{})
		allowClose := make(chan struct{})
		var allowCloseOnce sync.Once
		releaseClose := func() { allowCloseOnce.Do(func() { close(allowClose) }) }
		t.Cleanup(releaseClose)
		var goAwayAckOnce sync.Once
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       0,
			testBeforeTrackStream: func(*quic.Stream) {
				close(streamAccepted)
			},
			testAfterGoAwayAcked: func() {
				goAwayAckOnce.Do(func() { close(goAwayAcked) })
			},
			testOnDrainDecision: func(authorized bool) {
				if authorized {
					<-allowClose
				}
			},
		}

		clientConn, serverConn := newConnPair(t)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		controlStr := acceptServerControlStreamAndSettings(t, clientConn)

		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr.Write(fullReq[:2])
		require.NoError(t, err)

		select {
		case <-streamAccepted:
		case <-time.After(2 * time.Second):
			t.Fatal("server did not accept request stream")
		}

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
		select {
		case <-goAwayAcked:
		case <-time.After(2 * time.Second):
			t.Fatal("GOAWAY was not acknowledged")
		}
		require.NoError(t, serverConn.Context().Err())

		// Client aborts stream mid-headers before activeRequests activation.
		reqStr.CancelWrite(1337)
		expectStreamReadReset(t, reqStr, quic.StreamErrorCode(ErrCodeRequestIncomplete))
		releaseClose()

		require.NoError(t, waitServerResult(t, shutdownErr))
		require.NoError(t, waitServerResult(t, served))
		requireRemoteH3NoError(t, clientConn)
	})

	t.Run("context expiry escalates while reading headers", func(t *testing.T) {
		streamAccepted := make(chan struct{})
		goAwayAcked := make(chan struct{})
		var goAwayAckOnce sync.Once
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       0,
			testBeforeTrackStream: func(*quic.Stream) {
				close(streamAccepted)
			},
			testAfterGoAwayAcked: func() {
				goAwayAckOnce.Do(func() { close(goAwayAcked) })
			},
		}

		clientConn, serverConn := newConnPair(t)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		controlStr := acceptServerControlStreamAndSettings(t, clientConn)

		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr.Write(fullReq[:2])
		require.NoError(t, err)

		select {
		case <-streamAccepted:
		case <-time.After(2 * time.Second):
			t.Fatal("server did not accept request stream")
		}

		shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
		select {
		case <-goAwayAcked:
		case <-time.After(2 * time.Second):
			t.Fatal("GOAWAY was not acknowledged")
		}
		require.NoError(t, serverConn.Context().Err())

		cancelShutdown()
		require.ErrorIs(t, waitServerResult(t, shutdownErr), context.Canceled)
		require.ErrorIs(t, waitServerResult(t, served), http.ErrServerClosed)
		requireRemoteH3NoError(t, clientConn)
	})
}

func TestServerOptInShutdownWaitsForHijackedStream(t *testing.T) {
	t.Run("closes after hijacked stream finishes", func(t *testing.T) {
		hijackedCh := make(chan *Stream, 1)
		workerDone := make(chan struct{})
		goAwayAcked := make(chan struct{})
		drainBlocked := make(chan int, 1)
		drainDecision := make(chan bool, 1)
		allowClose := make(chan struct{})
		var allowCloseOnce sync.Once
		releaseClose := func() { allowCloseOnce.Do(func() { close(allowClose) }) }
		t.Cleanup(releaseClose)
		var goAwayAckOnce sync.Once
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       0,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hijackedCh <- w.(HTTPStreamer).HTTPStream()
			}),
			testAfterWorkerDone: func() {
				close(workerDone)
			},
			testAfterGoAwayAcked: func() {
				goAwayAckOnce.Do(func() { close(goAwayAcked) })
			},
			testOnDrainBlocked: func(pending int) {
				drainBlocked <- pending
			},
			testOnDrainDecision: func(authorized bool) {
				drainDecision <- authorized
				if authorized {
					<-allowClose
				}
			},
		}

		clientConn, serverConn := newConnPair(t)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		controlStr := acceptServerControlStreamAndSettings(t, clientConn)

		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodPost, "https://www.example.com", nil)))
		require.NoError(t, err)

		var hijacked *Stream
		select {
		case hijacked = <-hijackedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("handler did not hijack stream")
		}
		// Wait for worker defer drain.done(nil) to finish before starting Shutdown.
		<-workerDone

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
		select {
		case <-goAwayAcked:
		case <-time.After(2 * time.Second):
			t.Fatal("GOAWAY was not acknowledged")
		}
		select {
		case pending := <-drainBlocked:
			require.Equal(t, 2, pending)
		case auth := <-drainDecision:
			t.Fatalf("drain decision ran (%v) while hijacked stream was still active", auth)
		case <-time.After(2 * time.Second):
			t.Fatal("waitDrained did not report blocked while hijacked stream was active")
		}
		select {
		case err := <-shutdownErr:
			t.Fatalf("Shutdown returned while hijacked stream was active: %v", err)
		default:
		}
		require.NoError(t, serverConn.Context().Err())

		// Complete both directions of the hijacked stream via the wrapper.
		require.NoError(t, reqStr.Close())
		_, err = io.ReadAll(hijacked)
		require.NoError(t, err)
		_, err = hijacked.Write([]byte("hijacked-reply"))
		require.NoError(t, err)
		require.NoError(t, hijacked.Close())

		hfs, body := readFullResponse(t, reqStr)
		require.Equal(t, []string{"200"}, hfs[":status"])
		require.Equal(t, []byte("hijacked-reply"), body)
		require.True(t, <-drainDecision)
		releaseClose()

		require.NoError(t, waitServerResult(t, shutdownErr))
		require.NoError(t, waitServerResult(t, served))
		requireRemoteH3NoError(t, clientConn)
	})

	t.Run("default mode raw takeover preserves existing IdleTimeout behavior", func(t *testing.T) {
		hijackedCh := make(chan *Stream, 1)
		rawConnCh := make(chan *RawServerConn, 1)
		s := &Server{
			CloseDrainedConnectionsOnShutdown: false,
			IdleTimeout:                       time.Hour,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hijackedCh <- w.(HTTPStreamer).HTTPStream()
			}),
			testOnRawServerConn: func(c *RawServerConn) {
				rawConnCh <- c
			},
		}

		clientConn, serverConn := newConnPair(t)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		acceptServerControlStreamAndSettings(t, clientConn)
		hconn := <-rawConnCh

		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodPost, "https://www.example.com", nil)))
		require.NoError(t, err)

		var hijacked *Stream
		select {
		case hijacked = <-hijackedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("handler did not hijack stream")
		}

		// Close and CancelRead directly on raw QUICStream() in default mode:
		// must NOT install raw receive observer or trigger activeRequests removal / idle-timeout close.
		require.NoError(t, hijacked.QUICStream().Close())
		hijacked.QUICStream().CancelRead(quic.StreamErrorCode(ErrCodeNoError))

		// Wait until the asynchronous send-side context.AfterFunc has recorded
		// closeSend before checking activeRequests so a false receive observer
		// would deterministically clear the stream here.
		sts, ok := hijacked.datagramStream.(*stateTrackingStream)
		require.True(t, ok)
		require.Eventually(t, func() bool {
			sts.mx.Lock()
			defer sts.mx.Unlock()
			return sts.sendErr != nil
		}, 2*time.Second, time.Millisecond)

		hconn.rawConn.streamMx.Lock()
		_, stillActive := hconn.activeRequests[hijacked.StreamID()]
		hconn.rawConn.streamMx.Unlock()
		require.True(t, stillActive, "default mode raw takeover must not alter activeRequests/IdleTimeout behavior")

		require.NoError(t, s.Close())
		require.ErrorIs(t, waitServerResult(t, served), http.ErrServerClosed)
	})

	// C-016 & C-018: Takeover completed through HTTPStream().QUICStream() (raw EOF
	// and raw CancelRead), unread receive side stays active, and positive IdleTimeout
	// timer is stopped after the final reset opportunity.
	for _, tc := range []struct {
		name        string
		cancelRead  bool
		idleTimeout time.Duration
	}{
		{name: "raw QUICStream EOF drains once", cancelRead: false, idleTimeout: 0},
		{name: "raw QUICStream CancelRead drains once", cancelRead: true, idleTimeout: 0},
		{name: "raw QUICStream EOF with positive IdleTimeout stops timer after final reset", cancelRead: false, idleTimeout: time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hijackedCh := make(chan *Stream, 1)
			workerDone := make(chan struct{})
			rawConnCh := make(chan *RawServerConn, 1)
			respAcked := make(chan error, 1)
			goAwayAcked := make(chan struct{})
			drainBlockedPending := make(chan int, 1)
			var goAwayAckOnce sync.Once
			s := &Server{
				CloseDrainedConnectionsOnShutdown: true,
				IdleTimeout:                       tc.idleTimeout,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hijackedCh <- w.(HTTPStreamer).HTTPStream()
				}),
				testOnRawServerConn: func(c *RawServerConn) {
					rawConnCh <- c
				},
				testBeforeTrackStream: func(str *quic.Stream) {
					streamack.NotifyTerminalAck(str, func(err error) { respAcked <- err })
				},
				testAfterWorkerDone: func() {
					close(workerDone)
				},
				testAfterGoAwayAcked: func() {
					goAwayAckOnce.Do(func() { close(goAwayAcked) })
				},
				testOnDrainBlocked: func(pending int) {
					drainBlockedPending <- pending
				},
			}

			clientConn, serverConn := newConnPair(t)
			served := make(chan error, 1)
			go func() { served <- s.ServeQUICConn(serverConn) }()

			controlStr := acceptServerControlStreamAndSettings(t, clientConn)
			hconn := <-rawConnCh

			// Client writes request + small body + FIN so unread data sits on the raw receive stream.
			reqStr, err := clientConn.OpenStream()
			require.NoError(t, err)
			_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodPost, "https://www.example.com", bytes.NewBufferString("unread-body"))))
			require.NoError(t, err)
			require.NoError(t, reqStr.Close())

			var hijacked *Stream
			select {
			case hijacked = <-hijackedCh:
			case <-time.After(2 * time.Second):
				t.Fatal("handler did not hijack stream")
			}
			<-workerDone

			// Close the send side and wait for FIN ACK while leaving the receive side unread!
			require.NoError(t, hijacked.QUICStream().Close())
			select {
			case err := <-respAcked:
				require.NoError(t, err)
			case <-time.After(2 * time.Second):
				t.Fatal("hijacked stream FIN was not acknowledged")
			}

			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			shutdownErr := make(chan error, 1)
			go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

			require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
			select {
			case <-goAwayAcked:
			case <-time.After(2 * time.Second):
				t.Fatal("GOAWAY was not acknowledged")
			}
			// Receive side is still unread -> pending == 1 (only clearStream remains).
			select {
			case pending := <-drainBlockedPending:
				require.Equal(t, 1, pending)
			case <-time.After(2 * time.Second):
				t.Fatal("waitDrained did not block while raw receive side had unread data")
			}
			require.NoError(t, serverConn.Context().Err(), "unread raw receive side must keep connection open")

			// Complete the receive side directly through QUICStream().
			rawStr := hijacked.QUICStream()
			if tc.cancelRead {
				rawStr.CancelRead(quic.StreamErrorCode(ErrCodeNoError))
			} else {
				data, err := io.ReadAll(rawStr)
				require.NoError(t, err)
				require.Contains(t, string(data), "unread-body")
			}

			require.NoError(t, waitServerResult(t, shutdownErr))
			require.NoError(t, waitServerResult(t, served))
			requireRemoteH3NoError(t, clientConn)

			if tc.idleTimeout > 0 {
				// Confirm CloseWithError stopped idleTimer AFTER onStreamClosed's final Reset.
				require.False(t, hconn.idleTimer.Stop(), "idleTimer must already be stopped after drained close")
			}
		})
	}

	t.Run("immediate Close with unread taken-over stream does not rearm IdleTimeout", func(t *testing.T) {
		hijackedCh := make(chan *Stream, 1)
		workerDone := make(chan struct{})
		rawConnCh := make(chan *RawServerConn, 1)
		respAcked := make(chan error, 1)
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       time.Hour,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hijackedCh <- w.(HTTPStreamer).HTTPStream()
			}),
			testOnRawServerConn: func(c *RawServerConn) {
				rawConnCh <- c
			},
			testBeforeTrackStream: func(str *quic.Stream) {
				streamack.NotifyTerminalAck(str, func(err error) { respAcked <- err })
			},
			testAfterWorkerDone: func() {
				close(workerDone)
			},
		}

		clientConn, serverConn := newConnPair(t)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		acceptServerControlStreamAndSettings(t, clientConn)
		hconn := <-rawConnCh

		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodPost, "https://www.example.com", bytes.NewBufferString("unread"))))
		require.NoError(t, err)
		require.NoError(t, reqStr.Close())

		hijacked := <-hijackedCh
		<-workerDone
		require.NoError(t, hijacked.QUICStream().Close())
		require.NoError(t, <-respAcked)

		// Immediate Server.Close stops idleTimer before QUIC closes and runs abrupt
		// receive cleanup; onStreamClosed must not rearm idleTimer.
		require.NoError(t, s.Close())
		require.ErrorIs(t, waitServerResult(t, served), http.ErrServerClosed)
		require.False(t, hconn.idleTimer.Stop(), "idleTimer must remain stopped after immediate Close with unread takeover")
	})

	t.Run("context expiry escalates while hijacked stream open", func(t *testing.T) {
		hijackedCh := make(chan *Stream, 1)
		handlerReturned := make(chan struct{})
		goAwayAcked := make(chan struct{})
		var goAwayAckOnce sync.Once
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       0,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(handlerReturned)
				hijackedCh <- w.(HTTPStreamer).HTTPStream()
			}),
			testAfterGoAwayAcked: func() {
				goAwayAckOnce.Do(func() { close(goAwayAcked) })
			},
		}

		clientConn, serverConn := newConnPair(t)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		controlStr := acceptServerControlStreamAndSettings(t, clientConn)

		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodPost, "https://www.example.com", nil)))
		require.NoError(t, err)

		select {
		case <-hijackedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("handler did not hijack stream")
		}
		<-handlerReturned

		shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
		select {
		case <-goAwayAcked:
		case <-time.After(2 * time.Second):
			t.Fatal("GOAWAY was not acknowledged")
		}
		require.NoError(t, serverConn.Context().Err())

		cancelShutdown()
		require.ErrorIs(t, waitServerResult(t, shutdownErr), context.Canceled)
		require.ErrorIs(t, waitServerResult(t, served), http.ErrServerClosed)
		requireRemoteH3NoError(t, clientConn)
	})
}

func TestServerOptInShutdownPostGoAwayRejectedStreams(t *testing.T) {
	t.Run("rejected streams while active request finishes", func(t *testing.T) {
		handlerStarted := make(chan struct{})
		releaseHandler := make(chan struct{})
		var releaseOnce sync.Once
		unblockHandler := func() { releaseOnce.Do(func() { close(releaseHandler) }) }
		t.Cleanup(unblockHandler)

		allowClose := make(chan struct{})
		var allowCloseOnce sync.Once
		releaseClose := func() { allowCloseOnce.Do(func() { close(allowClose) }) }
		t.Cleanup(releaseClose)

		goAwayAcked := make(chan struct{})
		var goAwayAckOnce sync.Once
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       0,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(handlerStarted)
				<-releaseHandler
				_, _ = w.Write([]byte("accepted"))
			}),
			testAfterGoAwayAcked: func() {
				goAwayAckOnce.Do(func() { close(goAwayAcked) })
			},
			testOnDrainDecision: func(authorized bool) {
				if authorized {
					<-allowClose
				}
			},
		}

		clientConn, serverConn := newConnPair(t)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		controlStr := acceptServerControlStreamAndSettings(t, clientConn)

		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil)))
		require.NoError(t, err)
		require.NoError(t, reqStr.Close())

		<-handlerStarted

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
		select {
		case <-goAwayAcked:
		case <-time.After(2 * time.Second):
			t.Fatal("GOAWAY was not acknowledged")
		}

		// Open multiple post-GOAWAY streams; each must be rejected with H3_REQUEST_REJECTED
		// and must not prevent drained close once stream 0 finishes.
		for range 3 {
			rejectedStr, err := clientConn.OpenStream()
			require.NoError(t, err)
			_, _ = rejectedStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil)))
			expectStreamReadReset(t, rejectedStr, quic.StreamErrorCode(ErrCodeRequestRejected))
			expectStreamWriteReset(t, rejectedStr, quic.StreamErrorCode(ErrCodeRequestRejected))
		}

		unblockHandler()

		hfs, body := readFullResponse(t, reqStr)
		require.Equal(t, []string{"200"}, hfs[":status"])
		require.Equal(t, []byte("accepted"), body)
		releaseClose()

		require.NoError(t, waitServerResult(t, shutdownErr))
		require.NoError(t, waitServerResult(t, served))
		requireRemoteH3NoError(t, clientConn)
	})

	// C-001: Already-open request crossing GOAWAY on an otherwise drained connection
	// may observe either H3_REQUEST_REJECTED or CONNECTION_CLOSE(H3_NO_ERROR), and
	// Shutdown still completes promptly independent of rejection ACKs.
	t.Run("already-open request crossing GOAWAY on idle connection", func(t *testing.T) {
		var serverRecorder events.Recorder
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       0,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Error("handler must not execute for post-GOAWAY crossing stream")
			}),
		}

		clientConn, serverConn, relay := newCustomConnPair(t, &quic.Config{}, &quic.Config{
			Tracer: func(ctx context.Context, isClient bool, connID quic.ConnectionID) qlogwriter.Trace {
				return &qlogTrace{recorder: &serverRecorder}
			},
		}, true)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		controlStr := acceptServerControlStreamAndSettings(t, clientConn)

		// Hold client->server packets, queue an already-open request stream on the client,
		// start Shutdown, and observe GOAWAY(0) while forwarding is held so the crossing
		// request is deterministically ordered after GOAWAY(0) admission cutoff.
		relay.dropC2S.Store(true)
		crossingStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = crossingStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil)))
		require.NoError(t, err)

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		require.Equal(t, &goAwayFrame{StreamID: 0}, readControlStreamFrame(t, controlStr))

		// Release client->server traffic so the crossing request and GOAWAY ACK race to the server.
		relay.dropC2S.Store(false)

		require.NoError(t, waitServerResult(t, shutdownErr))
		require.NoError(t, waitServerResult(t, served))
		requireRemoteH3NoError(t, clientConn)
		requireGoAwayQlogEvent(t, &serverRecorder, 0)

		// Allow either wire outcome on the crossing stream: H3_REQUEST_REJECTED or remote H3_NO_ERROR.
		_, readErr := crossingStr.Read(make([]byte, 16))
		require.Error(t, readErr)
		if strErr, ok := errors.AsType[*quic.StreamError](readErr); ok {
			require.Equal(t, quic.StreamErrorCode(ErrCodeRequestRejected), strErr.ErrorCode)
		} else if appErr, ok := errors.AsType[*quic.ApplicationError](readErr); ok {
			require.True(t, appErr.Remote)
			require.Equal(t, quic.ApplicationErrorCode(ErrCodeNoError), appErr.ErrorCode)
		} else {
			t.Fatalf("unexpected error on crossing stream: %v", readErr)
		}
	})
}

// C-003: Entering graceful shutdown must happen at most once per connection even
// if AcceptStream(s.closeCtx) returns a terminal error before conn.Context() cancels.
func TestServerShutdownSingleGoAwayOnStreamMapTeardown(t *testing.T) {
	for _, optIn := range []bool{false, true} {
		name := "default"
		if optIn {
			name = "opt_in"
		}
		t.Run(name, func(t *testing.T) {
			var serverRecorder events.Recorder
			var acceptCalls atomic.Int32
			syntheticErr := &quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(ErrCodeNoError)}
			teardownReturned := make(chan struct{})
			s := &Server{
				CloseDrainedConnectionsOnShutdown: optIn,
				testAcceptStream: func(ctx context.Context, conn *quic.Conn) (*quic.Stream, error) {
					call := acceptCalls.Add(1)
					if call == 1 {
						// Initial graceful accept: wait for s.graceCtx cancellation.
						<-ctx.Done()
						return nil, ctx.Err()
					}
					// Simulate stream-map teardown returning a terminal error while
					// conn.Context() is still live.
					if call == 2 {
						close(teardownReturned)
					}
					return nil, syntheticErr
				},
			}

			clientConn, serverConn := newConnPair(t, withServerRecorder(&serverRecorder))
			served := make(chan error, 1)
			go func() { served <- s.ServeQUICConn(serverConn) }()

			acceptServerControlStreamAndSettings(t, clientConn)

			shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			shutdownErr := make(chan error, 1)
			go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

			select {
			case <-teardownReturned:
			case <-time.After(2 * time.Second):
				t.Fatal("accept loop did not reach post-graceful teardown error")
			}
			// Complete the simulated teardown so AcceptUniStream exits in both modes.
			require.NoError(t, serverConn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), ""))

			require.NoError(t, waitServerResult(t, shutdownErr))
			require.NoError(t, waitServerResult(t, served))
			require.Equal(t, int32(2), acceptCalls.Load(), "accept loop must exit on first post-graceful terminal error")
			requireGoAwayQlogEvent(t, &serverRecorder, 0)
		})
	}
}

// C-015 & C-017: Verify fail-closed behavior on control-stream ACK error,
// TrackStream registration failure, response terminal-ACK callback error
// propagation, and connDrainTracker sticky failure / context cancellation.
func TestServerOptInShutdownFailClosed(t *testing.T) {
	t.Run("control stream ACK wait error denies drained close", func(t *testing.T) {
		waitRegistered := make(chan struct{})
		var waitRegOnce sync.Once
		streamack.SetOnWaitWrittenRegisteredForTest(func() {
			waitRegOnce.Do(func() { close(waitRegistered) })
		})
		t.Cleanup(func() { streamack.SetOnWaitWrittenRegisteredForTest(nil) })

		// Build SETTINGS so control stream type + SETTINGS exactly exhausts the
		// client's small InitialStreamReceiveWindow. While the client does not
		// read controlStr, GOAWAY stays buffered in SendStream.nextFrame (ctrlStr.Write
		// succeeds, WaitWrittenAcked registers, and GOAWAY cannot be sent/ACKed before
		// STOP_SENDING arrives).
		additional := make(map[uint64]uint64, 60)
		for i := range uint64(60) {
			additional[0x10000+i] = 1<<60 + i
		}
		probeServer := &Server{AdditionalSettings: additional}
		settingsWire := quicvarint.Append(nil, streamTypeControlStream)
		settingsWire = probeServer.settings().Append(settingsWire)
		streamWindow := uint64(len(settingsWire))

		drainDecision := make(chan bool, 1)
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       0,
			AdditionalSettings:                additional,
			testOnDrainDecision: func(authorized bool) {
				drainDecision <- authorized
			},
		}

		clientConf := &quic.Config{
			InitialStreamReceiveWindow:     streamWindow,
			InitialConnectionReceiveWindow: 1 << 20,
		}
		clientConn, serverConn, _ := newCustomConnPair(t, clientConf, &quic.Config{}, false)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		// Accept controlStr without reading from it so the stream receive window stays at 0.
		acceptCtx, cancelAccept := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelAccept()
		controlStr, err := clientConn.AcceptUniStream(acceptCtx)
		require.NoError(t, err)

		shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		select {
		case <-waitRegistered:
		case <-time.After(2 * time.Second):
			t.Fatal("WaitWrittenAcked did not register a control-stream waiter")
		}
		// Cancel controlStr while the receive window is still exhausted: GOAWAY cannot
		// be sent or ACKed, so STOP_SENDING deterministically fails WaitWrittenAcked.
		controlStr.CancelRead(123)

		select {
		case auth := <-drainDecision:
			require.False(t, auth, "control-stream ACK wait error must deny drained close")
		case <-time.After(2 * time.Second):
			t.Fatal("did not observe fail-closed drain decision on control-stream ACK wait error")
		}
		select {
		case err := <-shutdownErr:
			t.Fatalf("Shutdown returned early despite control-stream ACK error: %v", err)
		default:
		}
		require.NoError(t, serverConn.Context().Err(), "connection must stay open until Shutdown ctx escalates")

		cancelShutdown()
		require.ErrorIs(t, waitServerResult(t, shutdownErr), context.Canceled)
		require.ErrorIs(t, waitServerResult(t, served), http.ErrServerClosed)
	})

	t.Run("TrackStream registration failure settles reservation and fails closed", func(t *testing.T) {
		var serverRecorder events.Recorder
		workerPaused := make(chan struct{})
		releaseWorker := make(chan struct{})
		var releaseOnce sync.Once
		unblockWorker := func() { releaseOnce.Do(func() { close(releaseWorker) }) }
		t.Cleanup(unblockWorker)

		workerDone := make(chan struct{})
		rawConnCh := make(chan *RawServerConn, 1)
		drainCh := make(chan *connDrainTracker, 1)
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       0,
			testOnRawServerConn: func(c *RawServerConn) {
				rawConnCh <- c
			},
			testOnDrainTracker: func(d *connDrainTracker) {
				drainCh <- d
			},
			// Isolate drain.failed from abrupt send-side teardown so ONLY
			// drain.done(errStreamRegistrationFailed) can set drain.failed = true.
			testWrapTerminalAckCallback: func(_ *quic.Stream, cb func(error)) func(error) {
				return func(error) {
					cb(nil)
				}
			},
			testBeforeTrackStream: func(*quic.Stream) {
				close(workerPaused)
				<-releaseWorker
			},
			testAfterWorkerDone: func() {
				close(workerDone)
			},
		}

		clientConn, serverConn := newConnPair(t, withServerRecorder(&serverRecorder))
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		acceptServerControlStreamAndSettings(t, clientConn)
		hconn := <-rawConnCh
		drain := <-drainCh

		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil)))
		require.NoError(t, err)
		require.NoError(t, reqStr.Close())

		<-workerPaused
		// Close the connection so conn.Context() cancels and closeQlogger seals qlog
		// admission naturally, causing TrackStream inside the worker to fail cleanly.
		require.NoError(t, serverConn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), ""))
		<-serverConn.Context().Done()
		require.Eventually(t, func() bool {
			hconn.rawConn.qloggerMx.Lock()
			defer hconn.rawConn.qloggerMx.Unlock()
			return hconn.rawConn.qloggerClosing
		}, 2*time.Second, time.Millisecond)

		unblockWorker()
		<-workerDone

		require.NoError(t, waitServerResult(t, served))
		require.NoError(t, s.Shutdown(context.Background()))

		// Directly verify the worker's drain tracker settled all 3 obligations
		// (balanced reservation) and stays failed SOLELY from errStreamRegistrationFailed.
		drain.seal()
		drain.mx.Lock()
		pending, failed := drain.pending, drain.failed
		drain.mx.Unlock()
		require.Zero(t, pending, "TrackStream failure must balance the clearStream reservation")
		require.True(t, failed, "TrackStream registration failure alone must mark drain tracker failed")
		require.False(t, drain.waitDrained(context.Background(), nil))
	})

	t.Run("abrupt raw receive teardown denies drained close even with concurrent wrapper CancelRead", func(t *testing.T) {
		hijackedCh := make(chan *Stream, 1)
		rawConnCh := make(chan *RawServerConn, 1)
		workerDone := make(chan struct{})
		respAcked := make(chan error, 1)
		goAwayAcked := make(chan struct{})
		drainBlocked := make(chan int, 1)
		drainDecision := make(chan bool, 1)
		abruptEntered := make(chan struct{})
		releaseAbrupt := make(chan struct{})
		var abruptOnce, releaseAbruptOnce, goAwayAckOnce sync.Once
		unblockAbrupt := func() { releaseAbruptOnce.Do(func() { close(releaseAbrupt) }) }
		defer unblockAbrupt()

		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       time.Hour,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hijackedCh <- w.(HTTPStreamer).HTTPStream()
			}),
			testOnRawServerConn: func(c *RawServerConn) {
				rawConnCh <- c
				// Wrap onAbruptTakeoverReceive before any stream is accepted so
				// HTTPStream() captures this wrapper and we can pause real abrupt
				// ReceiveStream teardown right before drain.markFailed() runs.
				origAbrupt := c.rawConn.onAbruptTakeoverReceive
				c.rawConn.onAbruptTakeoverReceive = func(err error) {
					abruptOnce.Do(func() { close(abruptEntered) })
					<-releaseAbrupt
					origAbrupt(err)
				}
			},
			testBeforeTrackStream: func(str *quic.Stream) {
				streamack.NotifyTerminalAck(str, func(err error) { respAcked <- err })
			},
			testAfterWorkerDone: func() {
				close(workerDone)
			},
			testAfterGoAwayAcked: func() {
				goAwayAckOnce.Do(func() { close(goAwayAcked) })
			},
			testOnDrainBlocked: func(pending int) {
				drainBlocked <- pending
			},
			testOnDrainDecision: func(authorized bool) {
				drainDecision <- authorized
			},
		}

		clientConn, serverConn := newConnPair(t)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		controlStr := acceptServerControlStreamAndSettings(t, clientConn)
		hconn := <-rawConnCh

		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodPost, "https://www.example.com", bytes.NewBufferString("unread"))))
		require.NoError(t, err)
		require.NoError(t, reqStr.Close())

		hijacked := <-hijackedCh
		<-workerDone
		require.NoError(t, hijacked.QUICStream().Close())
		require.NoError(t, <-respAcked)

		shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
		<-goAwayAcked
		require.Equal(t, 1, <-drainBlocked)

		// Trigger real abrupt peer close so ReceiveStream.closeForShutdown enters
		// the paused abrupt callback before drain.markFailed() or closeReceive runs.
		require.NoError(t, clientConn.CloseWithError(0x42, "abrupt peer close"))
		select {
		case <-abruptEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("abrupt raw receive teardown callback did not fire")
		}

		// While abrupt teardown is paused before markFailed(), call wrapper CancelRead.
		// Because stateTrackingStream delegates observed takeovers to ReceiveStream,
		// CancelRead must NOT clear the stream early and authorize drained close.
		hijacked.CancelRead(quic.StreamErrorCode(ErrCodeNoError))
		sts, ok := hijacked.datagramStream.(*stateTrackingStream)
		require.True(t, ok)
		sts.mx.Lock()
		recvErr := sts.recvErr
		sts.mx.Unlock()
		require.NoError(t, recvErr, "wrapper CancelRead must leave stateTrackingStream.recvErr nil while abrupt teardown is paused")
		select {
		case auth := <-drainDecision:
			t.Fatalf("wrapper CancelRead must not publish a drain decision (got %v) while abrupt teardown is in flight", auth)
		default:
		}

		unblockAbrupt()
		select {
		case auth := <-drainDecision:
			require.False(t, auth, "abrupt teardown with concurrent wrapper CancelRead must deny drained close")
		case <-time.After(2 * time.Second):
			t.Fatal("did not observe fail-closed drain decision")
		}
		cancelShutdown()
		_ = waitServerResult(t, shutdownErr)
		_ = waitServerResult(t, served)

		hconn.rawConn.streamMx.Lock()
		idleTimerClosed := hconn.idleTimerClosed
		hconn.rawConn.streamMx.Unlock()
		require.True(t, idleTimerClosed)
		require.False(t, hconn.idleTimer.Stop(), "idle timer must stay stopped after abrupt peer teardown")
	})

	// C-017: Inject a non-nil error through the ACTUAL response terminal-ACK
	// callback created in handleConn while the drain wait is live; release all
	// remaining obligations and confirm drained close is denied.
	t.Run("response terminal-ACK callback error propagates to deny drained close", func(t *testing.T) {
		handlerStarted := make(chan struct{})
		releaseHandler := make(chan struct{})
		var releaseOnce sync.Once
		unblockHandler := func() { releaseOnce.Do(func() { close(releaseHandler) }) }
		t.Cleanup(unblockHandler)

		goAwayAcked := make(chan struct{})
		drainBlocked := make(chan int, 1)
		drainDecision := make(chan bool, 1)
		var goAwayAckOnce sync.Once
		injectedErr := errors.New("injected terminal ack failure")

		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       0,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(handlerStarted)
				<-releaseHandler
				_, _ = w.Write([]byte("ok"))
			}),
			testWrapTerminalAckCallback: func(_ *quic.Stream, cb func(error)) func(error) {
				return func(error) {
					cb(injectedErr)
				}
			},
			testAfterGoAwayAcked: func() {
				goAwayAckOnce.Do(func() { close(goAwayAcked) })
			},
			testOnDrainBlocked: func(pending int) {
				drainBlocked <- pending
			},
			testOnDrainDecision: func(authorized bool) {
				drainDecision <- authorized
			},
		}

		clientConn, serverConn := newConnPair(t)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		controlStr := acceptServerControlStreamAndSettings(t, clientConn)

		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil)))
		require.NoError(t, err)
		require.NoError(t, reqStr.Close())

		<-handlerStarted

		shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
		<-goAwayAcked
		<-drainBlocked

		// Release handler so all 3 obligations settle, with the actual handleConn
		// terminal-ACK callback receiving injectedErr instead of nil.
		unblockHandler()
		hfs, body := readFullResponse(t, reqStr)
		require.Equal(t, []string{"200"}, hfs[":status"])
		require.Equal(t, []byte("ok"), body)

		select {
		case auth := <-drainDecision:
			require.False(t, auth, "non-nil terminal-ACK callback error must deny drained close")
		case <-time.After(2 * time.Second):
			t.Fatal("did not observe fail-closed drain decision")
		}
		require.NoError(t, serverConn.Context().Err(), "connection must stay open after callback error")

		cancelShutdown()
		require.ErrorIs(t, waitServerResult(t, shutdownErr), context.Canceled)
		require.ErrorIs(t, waitServerResult(t, served), http.ErrServerClosed)
	})

	t.Run("connDrainTracker sticky failure and canceled wait", func(t *testing.T) {
		// Failure before seal stays failed after seal and reaching zero pending.
		d1 := newConnDrainTracker()
		d1.addStream()
		d1.done(errors.New("pre-seal fail"))
		d1.seal()
		d1.done(nil)
		d1.done(nil)
		require.False(t, d1.waitDrained(context.Background(), nil))

		// Failure after seal immediately wakes waitDrained with false.
		d2 := newConnDrainTracker()
		d2.addStream()
		d2.seal()
		d2.done(errors.New("post-seal fail"))
		require.False(t, d2.waitDrained(context.Background(), nil))

		// Canceled context returns false while obligations remain pending.
		d3 := newConnDrainTracker()
		d3.addStream()
		d3.seal()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		require.False(t, d3.waitDrained(ctx, nil))
	})
}

func waitShutdownSignal(t *testing.T, signal <-chan struct{}, event string, timeout time.Duration) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for %s", event)
	}
}

func TestServerOptInShutdownCloseInitiation(t *testing.T) {
	for _, tc := range []struct {
		name             string
		drainedFirst     bool
		cancelParent     bool
		acceptCtxErrOnly bool
	}{
		{name: "escalation_first"},
		{name: "drained_close_first", drainedFirst: true},
		{name: "drained_close_first_with_accept_cancellation", drainedFirst: true, acceptCtxErrOnly: true},
		{name: "escalation_first_with_canceled_connection_parent", cancelParent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts []connPairOpt
			var cancelParent context.CancelFunc
			if tc.cancelParent {
				var parent context.Context
				parent, cancelParent = context.WithCancel(t.Context())
				defer cancelParent()
				opts = append(opts, withServerConnContext(func(context.Context, *quic.ClientInfo) (context.Context, error) {
					return parent, nil
				}))
			}
			client, server := newConnPair(t, opts...)
			acceptPaused, allowAccept := make(chan struct{}), make(chan struct{})
			authorized, allowClose := make(chan struct{}), make(chan struct{})
			workerDone := make(chan struct{})
			releaseAccept := sync.OnceFunc(func() { close(allowAccept) })
			releaseClose := sync.OnceFunc(func() { close(allowClose) })
			defer releaseAccept()
			defer releaseClose()

			s := &Server{
				CloseDrainedConnectionsOnShutdown: true,
				testAfterDrainWorkerDone:          func() { close(workerDone) },
			}
			s.testAcceptStream = func(ctx context.Context, conn *quic.Conn) (*quic.Stream, error) {
				if ctx == s.closeCtx {
					close(acceptPaused)
					<-allowAccept
					if tc.acceptCtxErrOnly {
						return nil, ctx.Err()
					}
				}
				return conn.AcceptStream(ctx)
			}
			s.testOnDrainDecision = func(ok bool) {
				if ok {
					close(authorized)
					<-allowClose
				}
			}
			served, shutdown := make(chan error, 1), make(chan error, 1)
			go func() { served <- s.ServeQUICConn(server) }()
			control := acceptServerControlStreamAndSettings(t, client)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { shutdown <- s.Shutdown(ctx) }()
			require.Equal(t, &goAwayFrame{StreamID: 0}, readControlStreamFrame(t, control))
			waitShutdownSignal(t, acceptPaused, "accept loop after GOAWAY", 3*time.Second)
			waitShutdownSignal(t, authorized, "drain authorization", 3*time.Second)

			if tc.cancelParent {
				cancelParent()
				waitShutdownSignal(t, server.Context().Done(), "connection context cancellation", 3*time.Second)
			} else {
				req, err := client.OpenStream()
				require.NoError(t, err)
				acked := make(chan error, 1)
				streamack.NotifyTerminalAck(req, func(err error) { acked <- err })
				_, err = req.Write([]byte("queued"))
				require.NoError(t, err)
				require.NoError(t, req.Close())
				require.NoError(t, waitServerResult(t, acked))
			}
			if !tc.drainedFirst {
				cancel()
				waitShutdownSignal(t, s.closeCtx.Done(), "server escalation", 3*time.Second)
				if !tc.cancelParent {
					require.NoError(t, server.Context().Err(), "connection must still be open at escalation")
				}
			}
			releaseClose()
			waitShutdownSignal(t, workerDone, "drain worker completion", 3*time.Second)
			if tc.drainedFirst {
				requireRemoteH3NoError(t, client)
				cancel()
				waitShutdownSignal(t, s.closeCtx.Done(), "server escalation", 3*time.Second)
				if tc.acceptCtxErrOnly {
					require.Equal(t, context.Canceled, s.closeCtx.Err())
				}
			}
			releaseAccept()
			shutdownErr, serveErr := waitServerResult(t, shutdown), waitServerResult(t, served)
			requireRemoteH3NoError(t, client)
			require.ErrorIs(t, shutdownErr, context.Canceled)
			if !tc.drainedFirst {
				require.ErrorIs(t, serveErr, http.ErrServerClosed)
			} else {
				require.NoError(t, serveErr)
			}
		})
	}
}

func TestServerOptInCloseObservesCloseCtxAfterQueuedAccept(t *testing.T) {
	t.Run("pre-graceful Close exits without dispatching queued stream", func(t *testing.T) {
		var acceptCalls atomic.Int32
		var handlerCalls atomic.Int32
		var trackCalls atomic.Int32
		acceptPaused := make(chan struct{})
		releaseAccept := make(chan struct{})
		var releaseOnce sync.Once
		unblockAccept := func() { releaseOnce.Do(func() { close(releaseAccept) }) }
		defer unblockAccept()
		acceptedCh := make(chan *quic.Stream, 1)
		acceptErrCh := make(chan error, 1)

		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handlerCalls.Add(1)
				_, _ = w.Write([]byte("ok"))
			}),
			testBeforeTrackStream: func(*quic.Stream) {
				trackCalls.Add(1)
			},
			testAcceptStream: func(ctx context.Context, conn *quic.Conn) (*quic.Stream, error) {
				call := acceptCalls.Add(1)
				if call == 1 {
					close(acceptPaused)
					<-releaseAccept
					select {
					case <-ctx.Done():
					case <-conn.Context().Done():
						return nil, context.Cause(conn.Context())
					}
					// Exercise the real incomingStreamsMap.AcceptStream with an already-canceled
					// context while the client's request stream is queued.
					str, err := conn.AcceptStream(ctx)
					acceptErrCh <- err
					if err == nil {
						acceptedCh <- str
					}
					return str, err
				}
				return conn.AcceptStream(ctx)
			},
		}

		clientConn, serverConn := newConnPair(t)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		acceptServerControlStreamAndSettings(t, clientConn)

		select {
		case <-acceptPaused:
		case <-time.After(2 * time.Second):
			t.Fatal("server accept loop did not pause before first AcceptStream")
		}

		reqStr, err := clientConn.OpenStream()
		require.NoError(t, err)
		reqAcked := make(chan error, 1)
		streamack.NotifyTerminalAck(reqStr, func(err error) { reqAcked <- err })
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil)))
		require.NoError(t, err)
		require.NoError(t, reqStr.Close())

		// Wait for the server to transport-ACK the client's request FIN so the
		// stream is genuinely queued in serverConn's incomingStreamsMap before Close.
		select {
		case err := <-reqAcked:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("client request FIN was not transport-acknowledged before Close")
		}

		closeErr := make(chan error, 1)
		go func() { closeErr <- s.Close() }()
		unblockAccept()

		require.NoError(t, waitServerResult(t, closeErr))
		require.ErrorIs(t, waitServerResult(t, served), http.ErrServerClosed)
		requireRemoteH3NoError(t, clientConn)

		select {
		case err := <-acceptErrCh:
			require.NoError(t, err, "real queued AcceptStream must succeed after closeCtx cancellation")
		case <-time.After(2 * time.Second):
			t.Fatal("queued AcceptStream did not return")
		}
		var acceptedStr *quic.Stream
		select {
		case acceptedStr = <-acceptedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("queued AcceptStream did not capture accepted stream")
		}
		require.Equal(t, reqStr.StreamID(), acceptedStr.StreamID())
		require.Zero(t, handlerCalls.Load(), "queued stream must not dispatch handler after closeCtx cancellation")
		require.Zero(t, trackCalls.Load(), "queued stream must not launch request worker after closeCtx cancellation")
		require.Equal(t, int32(1), acceptCalls.Load(), "accept loop must exit immediately after observing canceled closeCtx")

		var streamErr *quic.StreamError
		require.False(t, errors.As(context.Cause(acceptedStr.Context()), &streamErr),
			"queued stream send side must not be rejected with a stream error; got %v",
			context.Cause(acceptedStr.Context()))
		_, readErr := acceptedStr.Read(make([]byte, 1))
		require.Error(t, readErr)
		require.False(t, errors.As(readErr, &streamErr),
			"queued stream receive side must not be canceled with a stream error; got %v", readErr)
	})

	t.Run("graceful escalation exits without rejecting queued stream", func(t *testing.T) {
		var acceptCalls, handlerCalls atomic.Int32
		handlerStarted := make(chan struct{})
		acceptPaused := make(chan struct{})
		releaseAccept := make(chan struct{})
		var releaseOnce sync.Once
		unblockAccept := func() { releaseOnce.Do(func() { close(releaseAccept) }) }
		defer unblockAccept()
		queuedStreamCh := make(chan *quic.Stream, 1)
		acceptErrCh := make(chan error, 1)

		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if handlerCalls.Add(1) == 1 {
					close(handlerStarted)
				}
				<-r.Context().Done()
			}),
			testAcceptStream: func(ctx context.Context, conn *quic.Conn) (*quic.Stream, error) {
				call := acceptCalls.Add(1)
				if call <= 2 {
					return conn.AcceptStream(ctx)
				}
				if call == 3 {
					// In graceful shutdown (ctx == s.closeCtx): pause before calling the
					// real AcceptStream so the post-GOAWAY stream is queued when escalation
					// cancels closeCtx, then call AcceptStream with that canceled context.
					close(acceptPaused)
					<-releaseAccept
					select {
					case <-ctx.Done():
					case <-conn.Context().Done():
						return nil, context.Cause(conn.Context())
					}
					str, err := conn.AcceptStream(ctx)
					acceptErrCh <- err
					if err == nil {
						queuedStreamCh <- str
					}
					return str, err
				}
				return conn.AcceptStream(ctx)
			},
		}

		clientConn, serverConn := newConnPair(t)
		served := make(chan error, 1)
		go func() { served <- s.ServeQUICConn(serverConn) }()

		controlStr := acceptServerControlStreamAndSettings(t, clientConn)

		// Open one active request to keep graceful shutdown open until escalation.
		reqStr1, err := clientConn.OpenStream()
		require.NoError(t, err)
		_, err = reqStr1.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com/hold", nil)))
		require.NoError(t, err)
		require.NoError(t, reqStr1.Close())
		select {
		case <-handlerStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("initial request handler did not start")
		}

		shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
		defer cancelShutdown()
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
		select {
		case <-acceptPaused:
		case <-time.After(2 * time.Second):
			t.Fatal("server accept loop did not pause before post-GOAWAY AcceptStream")
		}

		// Open a post-GOAWAY stream and wait for its FIN to be transport-ACKed so it
		// is queued in serverConn's incomingStreamsMap before escalation cancels closeCtx.
		reqStr2, err := clientConn.OpenStream()
		require.NoError(t, err)
		req2Acked := make(chan error, 1)
		streamack.NotifyTerminalAck(reqStr2, func(err error) { req2Acked <- err })
		_, err = reqStr2.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com/queued", nil)))
		require.NoError(t, err)
		require.NoError(t, reqStr2.Close())

		select {
		case err := <-req2Acked:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("post-GOAWAY request FIN was not transport-acknowledged before escalation")
		}

		cancelShutdown()
		unblockAccept()

		require.ErrorIs(t, waitServerResult(t, shutdownErr), context.Canceled)
		require.ErrorIs(t, waitServerResult(t, served), http.ErrServerClosed)
		require.Equal(t, int32(1), handlerCalls.Load(), "only the initial handler may run")
		requireRemoteH3NoError(t, clientConn)
		require.Equal(t, int32(3), acceptCalls.Load(), "accept loop must exit immediately on canceled closeCtx")

		select {
		case err := <-acceptErrCh:
			require.NoError(t, err, "real queued post-GOAWAY AcceptStream must succeed after closeCtx cancellation")
		case <-time.After(2 * time.Second):
			t.Fatal("queued post-GOAWAY AcceptStream did not return")
		}
		var queuedServerStr *quic.Stream
		select {
		case queuedServerStr = <-queuedStreamCh:
		case <-time.After(2 * time.Second):
			t.Fatal("queued post-GOAWAY AcceptStream did not capture accepted stream")
		}
		require.Equal(t, reqStr2.StreamID(), queuedServerStr.StreamID())

		var streamErr *quic.StreamError
		require.False(t, errors.As(context.Cause(queuedServerStr.Context()), &streamErr),
			"queued stream must not be rejected with CancelWrite(H3_REQUEST_REJECTED) after closeCtx cancellation; got %v",
			context.Cause(queuedServerStr.Context()))
		_, readErr := queuedServerStr.Read(make([]byte, 1))
		require.Error(t, readErr)
		require.False(t, errors.As(readErr, &streamErr),
			"queued stream must not be rejected with CancelRead(H3_REQUEST_REJECTED) after closeCtx cancellation; got %v",
			readErr)
	})
}

type idleTimerLogHandler struct {
	onStop  func()
	mx      sync.Mutex
	actions []string
}

func (h *idleTimerLogHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *idleTimerLogHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Message != "HTTP idle timer" {
		return nil
	}
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "action" {
			action := a.Value.String()
			h.mx.Lock()
			h.actions = append(h.actions, action)
			h.mx.Unlock()
			if action == "stop" && h.onStop != nil {
				h.onStop()
			}
			return false
		}
		return true
	})
	return nil
}

func (h *idleTimerLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *idleTimerLogHandler) WithGroup(string) slog.Handler      { return h }

func (h *idleTimerLogHandler) snapshot() []string {
	h.mx.Lock()
	defer h.mx.Unlock()
	out := make([]string, len(h.actions))
	copy(out, h.actions)
	return out
}

func TestServerOptInAbruptTakeoverSkipsIdleTimerResetAndLog(t *testing.T) {
	logHandler := &idleTimerLogHandler{}
	hijackedCh := make(chan *Stream, 1)
	workerDone := make(chan struct{})
	respAcked := make(chan error, 1)
	drainCh := make(chan *connDrainTracker, 1)
	type clearSnapshot struct {
		drainFailed         bool
		idleTimerClosed     bool
		idleTimerWasRunning bool
		logActionsAtClear   []string
	}
	clearSnapCh := make(chan clearSnapshot, 1)
	var abruptLogCountBefore atomic.Int32
	var abruptLogCountAfterClear atomic.Int32

	s := &Server{
		CloseDrainedConnectionsOnShutdown: true,
		IdleTimeout:                       time.Hour,
		Logger:                            slog.New(logHandler),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hijackedCh <- w.(HTTPStreamer).HTTPStream()
		}),
		testOnDrainTracker: func(d *connDrainTracker) {
			drainCh <- d
		},
		testOnRawServerConn: func(c *RawServerConn) {
			origAbrupt := c.rawConn.onAbruptTakeoverReceive
			c.rawConn.onAbruptTakeoverReceive = func(err error) {
				abruptLogCountBefore.Store(int32(len(logHandler.snapshot())))
				origAbrupt(err)
			}
			origClosed := c.onTrackedStreamClosed
			c.onTrackedStreamClosed = func(id quic.StreamID) {
				drain := <-drainCh
				drain.mx.Lock()
				failed := drain.failed
				drain.mx.Unlock()
				actions := logHandler.snapshot()
				abruptLogCountAfterClear.Store(int32(len(actions)))
				clearSnapCh <- clearSnapshot{
					drainFailed:         failed,
					idleTimerClosed:     c.idleTimerClosed,
					idleTimerWasRunning: c.idleTimer.Stop(),
					logActionsAtClear:   actions,
				}
				origClosed(id)
			}
		},
		testBeforeTrackStream: func(str *quic.Stream) {
			streamack.NotifyTerminalAck(str, func(err error) { respAcked <- err })
		},
		testAfterWorkerDone: func() {
			close(workerDone)
		},
	}

	clientConn, serverConn := newConnPair(t)
	served := make(chan error, 1)
	go func() { served <- s.ServeQUICConn(serverConn) }()

	acceptServerControlStreamAndSettings(t, clientConn)

	reqStr, err := clientConn.OpenStream()
	require.NoError(t, err)
	_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodPost, "https://www.example.com", bytes.NewBufferString("unread"))))
	require.NoError(t, err)
	require.NoError(t, reqStr.Close())

	var hijacked *Stream
	select {
	case hijacked = <-hijackedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not hijack request stream")
	}
	select {
	case <-workerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("request worker did not return after stream takeover")
	}
	// Close through the HTTP/3 stream wrapper so stateTrackingStream.sendErr is
	// settled synchronously while the receive side remains unread; abrupt peer
	// teardown then invokes clearStream directly from ReceiveStream.closeForShutdown
	// before handleConn exits and runs defer hconn.stopIdleTimer().
	require.NoError(t, hijacked.Close())
	select {
	case err := <-respAcked:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("hijacked response FIN was not transport-acknowledged")
	}

	// Trigger abrupt peer teardown while the hijacked stream's receive side is still unread.
	require.NoError(t, clientConn.CloseWithError(0x42, "abrupt peer close"))

	var snap clearSnapshot
	select {
	case snap = <-clearSnapCh:
	case <-time.After(2 * time.Second):
		t.Fatal("abrupt takeover cleanup did not release stream tracking")
	}

	_ = waitServerResult(t, served)

	require.True(t, snap.drainFailed, "drain tracker must be marked failed before stream tracking is released")
	require.True(t, snap.idleTimerClosed, "idleTimerClosed must be set before clearStream finishes during abrupt takeover")
	require.False(t, snap.idleTimerWasRunning, "idleTimer must not be rearmed during abrupt takeover cleanup")
	require.NotContains(t, snap.logActionsAtClear, "reset", "abrupt takeover cleanup must not emit an idle-timer reset log")
	require.Equal(t, abruptLogCountBefore.Load(), abruptLogCountAfterClear.Load(),
		"abrupt takeover cleanup must not invoke logger while holding QUIC stream-map mutex")
	require.NotContains(t, logHandler.snapshot(), "reset", "no idle-timer reset log may be emitted after abrupt peer teardown")
}

type deadlineTriggerContext struct {
	context.Context
	done   chan struct{}
	expire sync.Once
	err    atomic.Pointer[error]
}

func newDeadlineTriggerContext(parent context.Context) (*deadlineTriggerContext, func()) {
	c := &deadlineTriggerContext{
		Context: parent,
		done:    make(chan struct{}),
	}
	return c, func() {
		c.expire.Do(func() {
			err := context.DeadlineExceeded
			c.err.Store(&err)
			close(c.done)
		})
	}
}

func (c *deadlineTriggerContext) Done() <-chan struct{} { return c.done }

func (c *deadlineTriggerContext) Err() error {
	if p := c.err.Load(); p != nil {
		return *p
	}
	return nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func acceptServerControlStreamAndSettingsWithCount(t *testing.T, clientConn *quic.Conn) (*quic.ReceiveStream, *countingReader) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	controlStr, err := clientConn.AcceptUniStream(ctx)
	require.NoError(t, err)
	cr := &countingReader{r: controlStr}
	typ, err := quicvarint.Read(quicvarint.NewReader(cr))
	require.NoError(t, err)
	require.EqualValues(t, streamTypeControlStream, typ)
	f, err := (&frameParser{r: cr}).ParseNext(nil)
	require.NoError(t, err)
	require.IsType(t, &settingsFrame{}, f)
	return controlStr, cr
}

func requireReceivedStreamBytes(t *testing.T, rec *events.Recorder, streamID quic.StreamID, expected int64) {
	t.Helper()
	var maxEnd int64
	for _, ev := range rec.Events(quicqlog.PacketReceived{}) {
		pr := ev.(quicqlog.PacketReceived)
		for _, f := range pr.Frames {
			sf, ok := f.Frame.(*quicqlog.StreamFrame)
			if !ok || sf.StreamID != streamID {
				continue
			}
			if end := sf.Offset + sf.Length; end > maxEnd {
				maxEnd = end
			}
		}
	}
	require.Equal(t, expected, maxEnd, "unexpected received byte extent on stream %d", streamID)
}

func TestServerOptInShutdownGracefulEntryWithCanceledConnParent(t *testing.T) {
	awaitSignal := func(t *testing.T, signal <-chan struct{}, event string) {
		t.Helper()
		select {
		case <-signal:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %s", event)
		}
	}

	for _, tc := range []struct {
		name         string
		cancelParent bool
	}{
		{name: "canceled_parent_before_shutdown", cancelParent: true},
		{name: "live_parent_control"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var clientRecorder events.Recorder
			parent, cancelParent := context.WithCancel(t.Context())
			defer cancelParent()
			client, server := newConnPair(
				t,
				withClientRecorder(&clientRecorder),
				withServerConnContext(func(context.Context, *quic.ClientInfo) (context.Context, error) {
					return parent, nil
				}),
			)

			handlerStarted := make(chan struct{})
			handlerDone := make(chan struct{})
			initialAcceptEntered := make(chan struct{})
			postGoAwayAcceptEntered := make(chan struct{})
			var initialAcceptOnce, postGoAwayAcceptOnce sync.Once
			var acceptCalls atomic.Int32

			s := &Server{
				CloseDrainedConnectionsOnShutdown: true,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					close(handlerStarted)
					defer close(handlerDone)
					// Read from the live request stream so drained completion stays
					// pending across parent-context cancellation and unblocks only on
					// transport closure.
					_, _ = io.ReadAll(r.Body)
				}),
			}
			s.testAcceptStream = func(ctx context.Context, conn *quic.Conn) (*quic.Stream, error) {
				call := acceptCalls.Add(1)
				if call == 2 && ctx == s.graceCtx {
					initialAcceptOnce.Do(func() { close(initialAcceptEntered) })
				}
				if ctx == s.closeCtx {
					postGoAwayAcceptOnce.Do(func() { close(postGoAwayAcceptEntered) })
				}
				return conn.AcceptStream(ctx)
			}

			served, shutdown := make(chan error, 1), make(chan error, 1)
			go func() { served <- s.ServeQUICConn(server) }()

			control, controlReader := acceptServerControlStreamAndSettingsWithCount(t, client)

			// Open an active request without FIN to keep drained completion pending.
			reqStr, err := client.OpenStream()
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPost, "https://www.example.com/hold", nil)
			req.ContentLength = -1
			req.Body = nil
			_, err = reqStr.Write(encodeRequest(t, req))
			require.NoError(t, err)

			awaitSignal(t, handlerStarted, "active request handler start")
			awaitSignal(t, initialAcceptEntered, "initial graceful accept entry")

			if tc.cancelParent {
				cancelParent()
				awaitSignal(t, server.Context().Done(), "server connection context cancellation")
				require.NoError(t, client.Context().Err(), "QUIC transport must stay live after parent cancellation")
			}

			shutdownCtx, expireShutdown := newDeadlineTriggerContext(context.Background())
			defer expireShutdown()
			go func() { shutdown <- s.Shutdown(shutdownCtx) }()

			// Distinguish graceful entry from escalation via wire GOAWAY and post-GOAWAY accept entry.
			require.NoError(t, control.SetReadDeadline(time.Now().Add(2*time.Second)))
			f, err := (&frameParser{r: controlReader}).ParseNext(nil)
			require.NoError(t, err, "peer must receive GOAWAY during graceful entry")
			require.NoError(t, control.SetReadDeadline(time.Time{}))
			require.Equal(t, &goAwayFrame{StreamID: 4}, f)

			awaitSignal(t, postGoAwayAcceptEntered, "post-GOAWAY accept loop entry")
			require.NoError(t, s.closeCtx.Err(), "escalation must not occur before shutdown deadline expiry")
			require.NoError(t, client.Context().Err(), "peer connection must remain open before escalation")
			select {
			case err := <-shutdown:
				t.Fatalf("Shutdown returned before deadline expiry: %v", err)
			case err := <-served:
				t.Fatalf("ServeQUICConn returned before deadline expiry: %v", err)
			default:
			}

			// Trigger shutdown context deadline expiry without any peer-side cleanup.
			expireShutdown()

			require.ErrorIs(t, waitServerResult(t, shutdown), context.DeadlineExceeded)
			require.ErrorIs(t, waitServerResult(t, served), http.ErrServerClosed)
			requireRemoteH3NoError(t, client)
			awaitSignal(t, handlerDone, "handler exit after escalation")

			// Verify via received QUIC STREAM frame offsets that no bytes arrived on
			// the control stream past stream type + SETTINGS + the single GOAWAY.
			requireReceivedStreamBytes(t, &clientRecorder, control.StreamID(), controlReader.n)
		})
	}

	t.Run("genuine_transport_teardown_concurrent_with_shutdown", func(t *testing.T) {
		var clientRecorder events.Recorder
		client, server := newConnPair(t, withClientRecorder(&clientRecorder))
		initialAcceptEntered := make(chan struct{})
		releaseAccept := make(chan struct{})
		releaseOnce := sync.OnceFunc(func() { close(releaseAccept) })
		defer releaseOnce()
		var acceptCalls atomic.Int32

		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
		}
		s.testAcceptStream = func(ctx context.Context, conn *quic.Conn) (*quic.Stream, error) {
			if acceptCalls.Add(1) == 1 {
				close(initialAcceptEntered)
				<-releaseAccept
			}
			return conn.AcceptStream(ctx)
		}

		served, shutdown := make(chan error, 1), make(chan error, 1)
		go func() { served <- s.ServeQUICConn(server) }()
		control, controlReader := acceptServerControlStreamAndSettingsWithCount(t, client)
		awaitSignal(t, initialAcceptEntered, "initial accept entry")

		// Peer closes the connection with a non-zero HTTP/3 error, and Shutdown
		// cancels s.graceCtx before handleConn reads the AcceptStream result.
		require.NoError(t, client.CloseWithError(quic.ApplicationErrorCode(ErrCodeInternalError), "peer fault"))
		awaitSignal(t, server.Context().Done(), "server transport close")

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		go func() { shutdown <- s.Shutdown(shutdownCtx) }()
		awaitSignal(t, s.graceCtx.Done(), "graceful context cancellation")
		releaseOnce()

		require.NoError(t, waitServerResult(t, shutdown))
		serveErr := waitServerResult(t, served)
		var h3Err *Error
		require.ErrorAs(t, serveErr, &h3Err)
		require.True(t, h3Err.Remote)
		require.Equal(t, ErrCodeInternalError, h3Err.ErrorCode)
		require.Equal(t, int32(1), acceptCalls.Load(), "genuine terminal error must exit without entering graceful shutdown")
		requireReceivedStreamBytes(t, &clientRecorder, control.StreamID(), controlReader.n)
	})

	t.Run("concurrent_transport_close_after_grace_cancel", func(t *testing.T) {
		var clientRecorder events.Recorder
		client, server := newConnPair(t, withClientRecorder(&clientRecorder))
		initialAcceptEntered := make(chan struct{})
		releaseAccept := make(chan struct{})
		releaseOnce := sync.OnceFunc(func() { close(releaseAccept) })
		defer releaseOnce()
		var acceptCalls atomic.Int32

		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
		}
		s.testAcceptStream = func(ctx context.Context, conn *quic.Conn) (*quic.Stream, error) {
			if acceptCalls.Add(1) == 1 {
				close(initialAcceptEntered)
				<-releaseAccept
				// Simulate incomingStreamsMap.AcceptStream selecting <-ctx.Done()
				// simultaneously with transport closure.
				return nil, ctx.Err()
			}
			return conn.AcceptStream(ctx)
		}

		served, shutdown := make(chan error, 1), make(chan error, 1)
		go func() { served <- s.ServeQUICConn(server) }()
		control, controlReader := acceptServerControlStreamAndSettingsWithCount(t, client)
		awaitSignal(t, initialAcceptEntered, "initial accept entry")

		require.NoError(t, client.CloseWithError(quic.ApplicationErrorCode(ErrCodeInternalError), "peer fault"))
		awaitSignal(t, server.Context().Done(), "server transport close")

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		go func() { shutdown <- s.Shutdown(shutdownCtx) }()
		awaitSignal(t, s.graceCtx.Done(), "graceful context cancellation")
		releaseOnce()

		require.NoError(t, waitServerResult(t, shutdown))
		serveErr := waitServerResult(t, served)
		var h3Err *Error
		require.ErrorAs(t, serveErr, &h3Err)
		require.True(t, h3Err.Remote)
		require.Equal(t, ErrCodeInternalError, h3Err.ErrorCode)
		require.Equal(t, int32(2), acceptCalls.Load(), "subsequent AcceptStream(s.closeCtx) must immediately observe terminal close")
		requireReceivedStreamBytes(t, &clientRecorder, control.StreamID(), controlReader.n)
	})
}

var _ qlogwriter.Recorder = (*events.Recorder)(nil)
