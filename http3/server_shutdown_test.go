package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/internal/streamack"
	"github.com/GridCastIO/quicquic-go/quicvarint"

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
	handlerDone := make(chan struct{})
	s := &Server{
		CloseDrainedConnectionsOnShutdown: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			_, _ = w.Write([]byte("ok"))
		}),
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

	// Read full response, but never close clientConn (Firefox-like non-closing peer).
	hfs, body := readFullResponse(t, reqStr)
	require.Equal(t, []string{"200"}, hfs[":status"])
	require.Equal(t, []byte("ok"), body)
	<-handlerDone

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	shutdownErr := make(chan error, 1)
	go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

	require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
	require.NoError(t, waitServerResult(t, shutdownErr))
	require.NoError(t, waitServerResult(t, served))
	requireRemoteH3NoError(t, clientConn)
}

// Decisive test 1a: hold GOAWAY ACK while the response is complete and ACKed.
// Proves the server cannot close until control-stream bytes through GOAWAY are acknowledged.
func TestServerOptInShutdownHoldsUntilGoAwayAcked(t *testing.T) {
	respAcked := make(chan error, 1)
	goAwayAcked := make(chan struct{})
	var goAwayAckOnce sync.Once
	s := &Server{
		CloseDrainedConnectionsOnShutdown: true,
		IdleTimeout:                       0,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("done"))
		}),
		testBeforeTrackStream: func(str *quic.Stream) {
			streamack.NotifyTerminalAck(str, func(err error) { respAcked <- err })
		},
		testAfterGoAwayAcked: func() {
			goAwayAckOnce.Do(func() { close(goAwayAcked) })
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

	// Synchronize on transport ACK of the completed response stream before holding ACKs.
	select {
	case err := <-respAcked:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("response FIN was not transport-acknowledged")
	}

	// Block client->server packets so GOAWAY reaches the client, but its ACK is held.
	relay.dropC2S.Store(true)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shutdownErr := make(chan error, 1)
	go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

	// Confirm the client received GOAWAY and emitted at least one client->server ACK packet.
	require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
	select {
	case <-relay.c2sDropCh:
	case <-time.After(2 * time.Second):
		t.Fatal("did not observe client ACK packet for GOAWAY at relay")
	}

	// While GOAWAY ACK is held, Shutdown and the connection must stay open.
	select {
	case <-goAwayAcked:
		t.Fatal("GOAWAY ACK hook fired while client->server ACKs were blocked")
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
	require.NoError(t, waitServerResult(t, shutdownErr))
	require.NoError(t, waitServerResult(t, served))
	requireRemoteH3NoError(t, clientConn)
}

// Decisive test 1b: hold response FIN unacknowledged (via stream flow control after
// r.finishResponse, clearStream, and str.Close have all completed) while GOAWAY is
// sent and transport-acknowledged. Proves the server cannot close while response FIN
// remains unacknowledged.
func TestServerOptInShutdownHoldsUntilResponseFinAcked(t *testing.T) {
	handlerDone := make(chan struct{})
	serverStrCh := make(chan *quic.Stream, 1)
	goAwayAcked := make(chan struct{})
	var goAwayAckOnce sync.Once
	// 1024 fills the client's InitialStreamReceiveWindow; the remaining 256 bytes
	// plus FIN stay buffered in SendStream.nextFrame so the handler returns,
	// clearStream runs, and str.Close completes while FIN is still unacknowledged.
	payload := bytes.Repeat([]byte("a"), 1024+256)
	s := &Server{
		CloseDrainedConnectionsOnShutdown: true,
		IdleTimeout:                       0,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			_, err := w.Write(payload)
			require.NoError(t, err)
		}),
		testBeforeTrackStream: func(str *quic.Stream) {
			serverStrCh <- str
		},
		testAfterGoAwayAcked: func() {
			goAwayAckOnce.Do(func() { close(goAwayAcked) })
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

	// Wait until Handler returned AND stateTrackingStream.Close (which runs
	// clearStream before quic.Stream.Close cancels serverStr.Context) has finished,
	// while the client has NOT read from reqStr so its stream receive window is full.
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not complete")
	}
	select {
	case <-serverStr.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("server stream Close did not complete")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shutdownErr := make(chan error, 1)
	go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

	// Wait until GOAWAY is BOTH received by the client AND transport-acknowledged at the server.
	require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
	select {
	case <-goAwayAcked:
	case <-time.After(2 * time.Second):
		t.Fatal("GOAWAY was not transport-acknowledged")
	}

	// Handler is finished and GOAWAY is ACKed, yet response FIN is unacknowledged:
	// Shutdown and serverConn must stay open.
	select {
	case err := <-shutdownErr:
		t.Fatalf("Shutdown returned before response FIN was acknowledged: %v", err)
	default:
	}
	require.NoError(t, serverConn.Context().Err(), "server closed connection before response FIN ACK")

	// Now drain the response on the client, granting MAX_STREAM_DATA so FIN is sent and ACKed.
	hfs, body := readFullResponse(t, reqStr)
	require.Equal(t, []string{"200"}, hfs[":status"])
	require.Equal(t, payload, body)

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

	goAwayAcked := make(chan struct{})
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

	// handleConn enters graceful shutdown, sends GOAWAY(4), and receives its ACK
	// while the accepted stream is still untracked in rawConn.streams.
	require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
	select {
	case <-goAwayAcked:
	case <-time.After(2 * time.Second):
		t.Fatal("GOAWAY was not transport-acknowledged")
	}

	select {
	case err := <-shutdownErr:
		t.Fatalf("Shutdown closed prematurely before worker called TrackStream: %v", err)
	default:
	}
	require.NoError(t, serverConn.Context().Err(), "server closed connection while worker paused before TrackStream")

	// Release the worker; request completes cleanly and then connection drains and closes.
	unblockWorker()

	hfs, body := readFullResponse(t, reqStr)
	require.Equal(t, []string{"200"}, hfs[":status"])
	require.Equal(t, []byte("survived"), body)

	require.NoError(t, waitServerResult(t, shutdownErr))
	require.NoError(t, waitServerResult(t, served))
	requireRemoteH3NoError(t, clientConn)
}

func TestServerShutdownSlowReader(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 32<<10)

	t.Run("default preserves unread buffered response bytes", func(t *testing.T) {
		respAcked := make(chan error, 1)
		s := &Server{
			CloseDrainedConnectionsOnShutdown: false,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		respAcked := make(chan error, 1)
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

		// Synchronize on transport ACK + FIN before calling Shutdown.
		select {
		case err := <-respAcked:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("response FIN was not transport-acknowledged")
		}

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

		require.Equal(t, &goAwayFrame{StreamID: 4}, readControlStreamFrame(t, controlStr))
		require.NoError(t, waitServerResult(t, shutdownErr))
		require.NoError(t, waitServerResult(t, served))
		requireRemoteH3NoError(t, clientConn)

		// Record what the slow receiver observes after server close without
		// hard-requiring truncation so future ReceiveStream improvements (#1607)
		// remain compatible with this server regression test.
		remaining, readErr := io.ReadAll(reqStr)
		t.Logf("opt-in slow reader post-close read: %d/%d remaining bytes, err=%v", len(remaining), len(payload)-1, readErr)
	})
}

func TestServerOptInShutdownServeQUICConnOwnership(t *testing.T) {
	s := &Server{
		CloseDrainedConnectionsOnShutdown: true,
	}

	admittedClient, admittedServer := newConnPair(t)
	served := make(chan error, 1)
	go func() { served <- s.ServeQUICConn(admittedServer) }()

	controlStr := acceptServerControlStreamAndSettings(t, admittedClient)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	shutdownErr := make(chan error, 1)
	go func() { shutdownErr <- s.Shutdown(shutdownCtx) }()

	require.Equal(t, &goAwayFrame{StreamID: 0}, readControlStreamFrame(t, controlStr))
	require.NoError(t, waitServerResult(t, shutdownErr))
	require.NoError(t, waitServerResult(t, served))
	requireRemoteH3NoError(t, admittedClient)

	// Unadmitted / rejected ServeQUICConn call must return http.ErrServerClosed
	// without closing the caller-owned connection.
	_, rejectedServer := newConnPair(t)
	require.ErrorIs(t, s.ServeQUICConn(rejectedServer), http.ErrServerClosed)
	require.NoError(t, rejectedServer.Context().Err(), "rejected ServeQUICConn connection must remain caller-owned")
}

func TestServerOptInShutdownWaitsForActiveHeaderRead(t *testing.T) {
	fullReq := encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://www.example.com", nil))
	require.Greater(t, len(fullReq), 4)

	t.Run("completes headers then drains", func(t *testing.T) {
		streamAccepted := make(chan struct{})
		goAwayAcked := make(chan struct{})
		var goAwayAckOnce sync.Once
		s := &Server{
			CloseDrainedConnectionsOnShutdown: true,
			IdleTimeout:                       0,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("headers-finished"))
			}),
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
		case err := <-shutdownErr:
			t.Fatalf("Shutdown returned while header read was active: %v", err)
		default:
		}
		require.NoError(t, serverConn.Context().Err())

		// Finish sending headers -> handler runs -> connection drains cleanly.
		_, err = reqStr.Write(fullReq[2:])
		require.NoError(t, err)
		require.NoError(t, reqStr.Close())

		hfs, body := readFullResponse(t, reqStr)
		require.Equal(t, []string{"200"}, hfs[":status"])
		require.Equal(t, []byte("headers-finished"), body)

		require.NoError(t, waitServerResult(t, shutdownErr))
		require.NoError(t, waitServerResult(t, served))
		requireRemoteH3NoError(t, clientConn)
	})

	t.Run("header read failure releases drain", func(t *testing.T) {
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

		var hijacked *Stream
		select {
		case hijacked = <-hijackedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("handler did not hijack stream")
		}
		// Wait until ServeHTTP has returned while the hijacked stream remains open.
		<-handlerReturned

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
		case err := <-shutdownErr:
			t.Fatalf("Shutdown returned while hijacked stream was active: %v", err)
		default:
		}
		require.NoError(t, serverConn.Context().Err())

		// Complete both directions of the hijacked stream.
		require.NoError(t, reqStr.Close())
		_, err = io.ReadAll(hijacked)
		require.NoError(t, err)
		_, err = hijacked.Write([]byte("hijacked-reply"))
		require.NoError(t, err)
		require.NoError(t, hijacked.Close())

		hfs, body := readFullResponse(t, reqStr)
		require.Equal(t, []string{"200"}, hfs[":status"])
		require.Equal(t, []byte("hijacked-reply"), body)

		require.NoError(t, waitServerResult(t, shutdownErr))
		require.NoError(t, waitServerResult(t, served))
		requireRemoteH3NoError(t, clientConn)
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
	handlerStarted := make(chan struct{})
	releaseHandler := make(chan struct{})
	var releaseOnce sync.Once
	unblockHandler := func() { releaseOnce.Do(func() { close(releaseHandler) }) }
	t.Cleanup(unblockHandler)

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

	require.NoError(t, waitServerResult(t, shutdownErr))
	require.NoError(t, waitServerResult(t, served))
	requireRemoteH3NoError(t, clientConn)
}
