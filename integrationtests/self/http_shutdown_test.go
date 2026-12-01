package self_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/http3"
	quicproxy "github.com/GridCastIO/quicquic-go/integrationtests/tools/proxy"
	"github.com/GridCastIO/quicquic-go/quicvarint"
	"github.com/quic-go/qpack"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPShutdown(t *testing.T) {
	requestCtx, cancelRequest := context.WithCancel(context.Background())
	defer cancelRequest()
	fixtureCtx, cancelFixture := context.WithCancel(context.Background())
	defer cancelFixture()
	mux := http.NewServeMux()
	var server *http3.Server
	port := startHTTPServer(t, mux, func(s *http3.Server) { server = s })
	client := newHTTP3Client(t)
	handlerDone := make(chan struct{})
	closeDone := make(chan struct{})
	var closeErr error
	var resp *http.Response
	t.Cleanup(func() {
		cancelRequest()
		cancelFixture()
		if resp != nil {
			assert.NoError(t, resp.Body.Close(), "close shutdown response body")
		}
		assert.NoError(t, client.Transport.(*http3.Transport).Close(), "close shutdown client")
		closeHTTPFixtureServer(t, server)
		select {
		case <-handlerDone:
			select {
			case <-closeDone:
				assert.NoError(t, closeErr)
			case <-time.After(time.Second):
				t.Error("shutdown close worker did not finish")
			}
		default: // no handler or close worker was started
		}
	})
	mux.HandleFunc("/shutdown", func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		go func() {
			defer close(closeDone)
			if err := server.Close(); err != nil {
				closeErr = fmt.Errorf("close active HTTP server: %w", err)
				cancelRequest()
			}
		}()
		// Close waits for this handler. Request cancellation observes actual
		// shutdown without waiting for Close to return or allowing an OK reply.
		select {
		case <-r.Context().Done():
		case <-closeDone: // an unsuccessful Close must not strand the handler
			panic(http.ErrAbortHandler)
		case <-fixtureCtx.Done():
			panic(http.ErrAbortHandler)
		}
	})

	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, fmt.Sprintf("https://localhost:%d/shutdown", port), nil)
	require.NoError(t, err)
	resp, err = client.Do(req)
	require.Error(t, err)
	var appErr *http3.Error
	require.ErrorAs(t, err, &appErr)
	require.Equal(t, http3.ErrCodeNoError, appErr.ErrorCode)
}

func TestGracefulShutdownShortRequest(t *testing.T) {
	var server *http3.Server
	mux := http.NewServeMux()
	port := startHTTPServer(t, mux, func(s *http3.Server) { server = s })
	errChan := make(chan error, 1)
	proceed := make(chan struct{})
	mux.HandleFunc("/shutdown", func(w http.ResponseWriter, r *http.Request) {
		go func() {
			defer close(errChan)
			errChan <- server.Shutdown(context.Background())
		}()
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-proceed
		w.Write([]byte("shutdown"))
	})

	connChan := make(chan *quic.Conn, 1)
	tr := &http3.Transport{
		TLSClientConfig: getTLSClientConfigWithoutServerName(),
		QUICConfig:      getQuicConfig(nil),
		Dial: func(ctx context.Context, a string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
			addr, err := net.ResolveUDPAddr("udp", a)
			if err != nil {
				return nil, err
			}
			conn, err := quic.DialEarly(ctx, newUDPConnLocalhost(t), addr, tlsConf, conf)
			connChan <- conn
			return conn, err
		},
	}
	t.Cleanup(func() { tr.Close() })

	client := &http.Client{Transport: tr}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://localhost:%d/shutdown", port), nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var conn *quic.Conn
	select {
	case conn = <-connChan:
	default:
		t.Fatal("expected a connection")
	}

	type result struct {
		body []byte
		err  error
	}
	resultChan := make(chan result, 1)
	go func() {
		body, err := io.ReadAll(resp.Body)
		resultChan <- result{body: body, err: err}
	}()
	select {
	case <-resultChan:
		t.Fatal("request body shouldn't have been read yet")
	case <-time.After(scaleDuration(10 * time.Millisecond)):
	}
	select {
	case <-conn.Context().Done():
		t.Fatal("connection shouldn't have been closed")
	default:
	}

	// allow the request to proceed
	close(proceed)
	select {
	case res := <-resultChan:
		require.NoError(t, res.err)
		require.Equal(t, []byte("shutdown"), res.body)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	// now that the stream count dropped to 0, the client should close the connection
	select {
	case <-conn.Context().Done():
		var appErr *quic.ApplicationError
		require.ErrorAs(t, context.Cause(conn.Context()), &appErr)
		assert.False(t, appErr.Remote)
		assert.Equal(t, quic.ApplicationErrorCode(http3.ErrCodeNoError), appErr.ErrorCode)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	select {
	case err := <-errChan:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("shutdown did not complete")
	}
}

func TestGracefulShutdownIdleConnection(t *testing.T) {
	var server *http3.Server
	port := startHTTPServer(t, http.NewServeMux(), func(s *http3.Server) { server = s })

	connChan := make(chan *quic.Conn, 1)
	tr := &http3.Transport{
		TLSClientConfig: getTLSClientConfigWithoutServerName(),
		QUICConfig:      getQuicConfig(nil),
		Dial: func(ctx context.Context, a string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
			addr, err := net.ResolveUDPAddr("udp", a)
			if err != nil {
				return nil, err
			}
			conn, err := quic.DialEarly(ctx, newUDPConnLocalhost(t), addr, tlsConf, conf)
			connChan <- conn
			return conn, err
		},
	}
	t.Cleanup(func() { tr.Close() })

	client := &http.Client{Transport: tr}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://localhost:%d/", port), nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	require.NoError(t, resp.Body.Close())

	var conn *quic.Conn
	select {
	case conn = <-connChan:
	default:
		t.Fatal("expected a connection")
	}
	// the connection should still be alive (and idle)
	select {
	case <-conn.Context().Done():
		t.Fatal("connection shouldn't have been closed")
	default:
	}

	shutdownChan := make(chan error, 1)
	go func() { shutdownChan <- server.Shutdown(context.Background()) }()

	// since the connection is idle, the client should close it immediately
	select {
	case <-conn.Context().Done():
		var appErr *quic.ApplicationError
		require.ErrorAs(t, context.Cause(conn.Context()), &appErr)
		assert.False(t, appErr.Remote)
		assert.Equal(t, quic.ApplicationErrorCode(http3.ErrCodeNoError), appErr.ErrorCode)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

func TestGracefulShutdownLongLivedRequest(t *testing.T) {
	for _, setupDelay := range []time.Duration{0, scaleDuration(75 * time.Millisecond)} {
		t.Run(fmt.Sprintf("setup_delay_%s", setupDelay), func(t *testing.T) {
			testGracefulShutdownLongLivedRequest(t, setupDelay)
		})
	}
}

func testGracefulShutdownLongLivedRequest(t *testing.T, setupDelay time.Duration) {
	const shutdownPeriod = 25 * time.Millisecond
	waitTimeout := scaleDuration(time.Second)
	requestCtx, cancelRequest := context.WithTimeout(context.Background(), 5*waitTimeout)
	defer cancelRequest()
	fixtureCtx, cancelFixture := context.WithCancel(context.Background())
	defer cancelFixture()

	handlerStarted := make(chan struct{})
	handlerDone := make(chan struct{})
	var handlerTerminated time.Time // published by handlerDone
	mux := http.NewServeMux()
	mux.HandleFunc("/shutdown", func(w http.ResponseWriter, r *http.Request) {
		close(handlerStarted)
		defer close(handlerDone)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		// Keep the response unfinished until the connection is closed. The fixture
		// context also releases the handler if an assertion fails.
		select {
		case <-r.Context().Done():
		case <-fixtureCtx.Done():
		}
		handlerTerminated = time.Now()
	})
	var server *http3.Server
	port := startHTTPServer(t, mux, func(s *http3.Server) { server = s })
	client := newHTTP3Client(t)
	tr := client.Transport.(*http3.Transport)
	dial := tr.Dial // preserve the macOS socket workaround
	tr.Dial = func(ctx context.Context, addr string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
		timer := time.NewTimer(setupDelay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if dial != nil {
			return dial(ctx, addr, tlsConf, conf)
		}
		return quic.DialAddrEarly(ctx, addr, tlsConf, conf)
	}

	var resp *http.Response
	var workers sync.WaitGroup
	t.Cleanup(func() {
		cancelRequest()
		cancelFixture()
		if resp != nil {
			resp.Body.Close()
		}
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			server.Close()
			workers.Wait()
			select {
			case <-handlerStarted:
				<-handlerDone
			default: // request setup failed before a handler was started
			}
		}()
		select {
		case <-closed:
		case <-time.After(waitTimeout):
			t.Error("shutdown fixture cleanup did not complete")
		}
	})

	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, fmt.Sprintf("https://localhost:%d/shutdown", port), nil)
	require.NoError(t, err)
	resp, err = client.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Only start the shutdown clock once response headers establish an active,
	// unfinished exchange. Connection / request setup is outside this interval.
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), scaleDuration(shutdownPeriod))
	defer cancelShutdown()
	deadline, ok := shutdownCtx.Deadline()
	require.True(t, ok)
	type result struct {
		at  time.Time
		err error
	}
	bodyResult := make(chan result, 1)
	workers.Go(func() {
		_, err := io.Copy(io.Discard, resp.Body)
		bodyResult <- result{at: time.Now(), err: err}
	})
	shutdownResult := make(chan result, 1)
	workers.Go(func() {
		err := server.Shutdown(shutdownCtx)
		shutdownResult <- result{at: time.Now(), err: err}
	})

	// Timestamp observations in their workers, so scheduling of this test goroutine
	// cannot hide an observed premature termination. The generous watchdog bounds
	// a stuck fixture; it is not a public shutdown-latency guarantee.
	select {
	case res := <-bodyResult:
		require.False(t, res.at.Before(deadline), "response terminated before the shutdown deadline")
		var h3Err *http3.Error
		require.ErrorAs(t, res.err, &h3Err)
		require.Equal(t, http3.ErrCodeNoError, h3Err.ErrorCode)
	case <-time.After(waitTimeout):
		t.Fatal("response did not terminate after the shutdown deadline")
	}
	select {
	case res := <-shutdownResult:
		require.False(t, res.at.Before(deadline), "shutdown returned before its deadline")
		require.ErrorIs(t, res.err, context.DeadlineExceeded)
	case <-time.After(waitTimeout):
		t.Fatal("shutdown did not return after its deadline")
	}
	select {
	case <-handlerDone:
		require.False(t, handlerTerminated.Before(deadline), "handler terminated before the shutdown deadline")
	case <-time.After(waitTimeout):
		t.Fatal("handler did not terminate after the shutdown deadline")
	}
}

func TestGracefulShutdownPendingStreams(t *testing.T) {
	rtt := scaleDuration(25 * time.Millisecond)

	handlerChan := make(chan struct{}, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/helloworld", func(w http.ResponseWriter, r *http.Request) {
		handlerChan <- struct{}{}
		time.Sleep(rtt)
		w.Write([]byte("hello world"))
	})
	var server *http3.Server
	port := startHTTPServer(t, mux, func(s *http3.Server) { server = s })
	connChan := make(chan *quic.Conn, 1)
	tr := &http3.Transport{
		TLSClientConfig: getTLSClientConfigWithoutServerName(),
		QUICConfig:      getQuicConfig(nil),
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			a, err := net.ResolveUDPAddr("udp", addr)
			if err != nil {
				return nil, err
			}
			conn, err := quic.DialEarly(ctx, newUDPConnLocalhost(t), a, tlsCfg, cfg)
			connChan <- conn
			return conn, err
		},
	}
	cl := &http.Client{Transport: tr}

	proxy := quicproxy.Proxy{
		Conn:        newUDPConnLocalhost(t),
		ServerAddr:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port},
		DelayPacket: func(_ quicproxy.Direction, _, _ net.Addr, _ []byte) time.Duration { return rtt },
	}
	require.NoError(t, proxy.Start())
	defer proxy.Close()

	errChan := make(chan error, 1)
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://%s/helloworld", proxy.LocalAddr()), nil)
	require.NoError(t, err)
	go func() {
		resp, err := cl.Do(req)
		if err != nil {
			errChan <- err
			return
		}
		if resp.StatusCode != http.StatusOK {
			errChan <- fmt.Errorf("expected status code %d, got %d", http.StatusOK, resp.StatusCode)
		}
	}()

	select {
	case <-handlerChan:
	case <-time.After(time.Second):
		t.Fatal("did not receive request")
	}

	shutdownChan := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { shutdownChan <- server.Shutdown(ctx) }()
	time.Sleep(rtt / 2) // wait for the server to start shutting down

	var conn *quic.Conn
	select {
	case conn = <-connChan:
	case <-time.After(time.Second):
		t.Fatal("connection was not opened")
	}

	// make sure that the server rejects further requests
	for range 3 {
		str, err := conn.OpenStreamSync(ctx)
		require.NoError(t, err)
		str.Write([]byte("foobar"))
		select {
		case <-str.Context().Done():
		case <-time.After(time.Second):
			t.Fatal("stream was not rejected")
		}
		_, err = str.Read(make([]byte, 10))
		var serr *quic.StreamError
		require.ErrorAs(t, err, &serr)
		require.Equal(t, quic.StreamErrorCode(http3.ErrCodeRequestRejected), serr.ErrorCode)
	}

	cancel()
	select {
	case err := <-shutdownChan:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("shutdown did not complete")
	}
}

func TestHTTP3ListenerClosing(t *testing.T) {
	t.Run("application listener with retries", func(t *testing.T) {
		testHTTP3ListenerClosing(t, false, true, true)
	})
	t.Run("application listener", func(t *testing.T) {
		testHTTP3ListenerClosing(t, false, true, false)
	})
	t.Run("listener created by the http3.Server", func(t *testing.T) {
		testHTTP3ListenerClosing(t, false, false, false)
	})
}

func TestHTTP3ListenerGracefulShutdown(t *testing.T) {
	t.Run("application listener", func(t *testing.T) {
		testHTTP3ListenerClosing(t, true, true, false)
	})
	t.Run("listener created by the http3.Server", func(t *testing.T) {
		testHTTP3ListenerClosing(t, true, false, false)
	})
}

func testHTTP3ListenerClosing(t *testing.T, graceful, useApplicationListener, forceRetry bool) {
	dial := func(t *testing.T, ctx context.Context, u *url.URL, waitForClose bool) error {
		t.Helper()
		tlsConf := getTLSClientConfig()
		tlsConf.NextProtos = []string{http3.NextProtoH3}
		tr := &http3.Transport{
			TLSClientConfig: tlsConf,
			QUICConfig:      getQuicConfig(nil),
		}
		defer tr.Close()
		addDialCallback(t, tr)
		var dialAttempts atomic.Int32
		if waitForClose {
			tr.Dial = func(ctx context.Context, addr string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
				dialAttempts.Add(1)
				conn, err := dialAddrEarlyLocalhost(ctx, addr, tlsConf, conf)
				if err != nil {
					return nil, err
				}
				// Deliver the peer's close before the transport opens its request
				// stream, exercising its normal retry of an unusable connection.
				select {
				case <-conn.Context().Done():
					return conn, nil
				case <-ctx.Done():
					conn.CloseWithError(0, "")
					return nil, ctx.Err()
				}
			}
		}
		cl := &http.Client{Transport: tr}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		require.NoError(t, err)
		resp, err := cl.Do(req)
		if waitForClose {
			require.Equal(t, int32(2), dialAttempts.Load(), "request must exercise one transport retry")
		}
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		return nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handlerChan := make(chan struct{})
	handlerStarted := make(chan struct{})
	mux.HandleFunc("/long", func(w http.ResponseWriter, r *http.Request) {
		close(handlerStarted)
		<-handlerChan
		w.WriteHeader(http.StatusOK)
	})

	tlsConf := http3.ConfigureTLSConfig(getTLSConfig())
	server := &http3.Server{
		Handler: mux,
		// the following values will be ignored when using ServeListener
		TLSConfig:  tlsConf,
		QUICConfig: getQuicConfig(nil),
		Addr:       "127.0.0.1:0",
	}

	serveChan := make(chan error, 1)
	var host string
	var ln *quic.EarlyListener // only set when using application listener
	if useApplicationListener {
		var err error
		ln, err = quic.ListenEarly(newUDPConnLocalhost(t), tlsConf, getQuicConfig(nil))
		require.NoError(t, err)
		defer ln.Close()
		host = ln.Addr().String()
		go func() { serveChan <- server.ServeListener(ln) }()
	} else {
		go func() { serveChan <- server.ListenAndServe() }()
		// The server is listening on a random port, and the only way to get the port
		// is to parse the Alt-Svc header.
		var port int
		require.Eventually(t, func() bool {
			hdr := make(http.Header)
			server.SetQUICHeaders(hdr)
			altSvc := hdr.Get("Alt-Svc")
			n, err := fmt.Sscanf(altSvc, `h3=":%d"`, &port)
			return err == nil && n == 1
		}, time.Second, 10*time.Millisecond)
		host = fmt.Sprintf("127.0.0.1:%d", port)
	}

	u := &url.URL{Scheme: "https", Host: host, Path: "/ok"}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	require.NoError(t, dial(t, ctx, u, false))

	longReqChan := make(chan error, 1)
	shutdownChan := make(chan error, 1)
	if graceful {
		go func() {
			u := &url.URL{Scheme: "https", Host: host, Path: "/long"}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			longReqChan <- dial(t, ctx, u, false)
		}()
		// Only shut down once the long request is being handled, so that Shutdown
		// has an active request to wait for.
		select {
		case <-handlerStarted:
		case err := <-longReqChan:
			t.Fatalf("long request returned before reaching the handler: %v", err)
		case <-time.After(time.Second):
			t.Fatal("long request did not reach the handler")
		}

		go func() { shutdownChan <- server.Shutdown(context.Background()) }()
	} else {
		require.NoError(t, server.Close())
	}

	select {
	case err := <-serveChan:
		require.ErrorIs(t, err, http.ErrServerClosed)
	case <-time.After(time.Second):
		t.Fatal("server did not stop")
	}

	// If the listener was created by the http3.Server, it will now be closed.
	if !useApplicationListener {
		ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(10*time.Millisecond))
		defer cancel()
		require.ErrorIs(t, dial(t, ctx, u, false), context.DeadlineExceeded)
	} else {
		// If the listener was created by the application, it will not be closed,
		// and it can be used to accept new connections.
		acceptCtx, cancelAccept := context.WithCancel(context.Background())
		errChan := make(chan error, 1)
		acceptDone := make(chan struct{})
		t.Cleanup(func() {
			cancelAccept()
			select {
			case <-acceptDone:
			case <-time.After(time.Second):
				t.Error("listener accept worker did not stop")
			}
			select {
			case err := <-errChan:
				require.NoError(t, err)
			default:
			}
		})
		go func() {
			defer close(acceptDone)
			for {
				conn, err := ln.Accept(acceptCtx)
				if err != nil {
					if acceptCtx.Err() == nil && err != quic.ErrServerClosed {
						errChan <- err
					}
					return
				}
				select {
				case <-conn.HandshakeComplete():
					conn.CloseWithError(1337, "")
				case <-acceptCtx.Done():
					return
				case <-time.After(time.Second):
					errChan <- fmt.Errorf("connection did not complete handshake")
					return
				}
			}
		}()

		// A close received before the request stream opens can make the HTTP
		// transport retry. Accept every connection without waiting for a result
		// per request: one HTTP request can use more than one QUIC connection.
		for range 2 {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			require.ErrorIs(t, dial(t, ctx, u, forceRetry), &http3.Error{ErrorCode: 1337, Remote: true})
		}
	}

	// the long request should have been terminated
	if graceful {
		select {
		case err := <-longReqChan:
			t.Fatalf("request should not have terminated: %v", err)
		case err := <-shutdownChan:
			t.Fatalf("graceful shutdown should not have returned: %v", err)
		case <-time.After(scaleDuration(10 * time.Millisecond)):
		}

		close(handlerChan)
		select {
		case err := <-longReqChan:
			require.NoError(t, err)
		case <-time.After(time.Second):
			t.Fatal("long request did not terminate")
		}

		select {
		case err := <-shutdownChan:
			require.NoError(t, err)
		case <-time.After(time.Second):
			t.Fatal("shutdown did not complete")
		}
	}
}

func encodeSimpleH3GetRequest(t *testing.T, host, path string) []byte {
	t.Helper()
	var hdr bytes.Buffer
	enc := qpack.NewEncoder(&hdr)
	for _, hf := range []qpack.HeaderField{
		{Name: ":method", Value: http.MethodGet},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: host},
		{Name: ":path", Value: path},
	} {
		require.NoError(t, enc.WriteField(hf))
	}
	var frame []byte
	frame = quicvarint.Append(frame, 0x01) // HEADERS frame type
	frame = quicvarint.Append(frame, uint64(hdr.Len()))
	frame = append(frame, hdr.Bytes()...)
	return frame
}

func readH3ControlFrame(t *testing.T, r quicvarint.Reader) (frameType uint64, payload []byte) {
	t.Helper()
	typ, err := quicvarint.Read(r)
	require.NoError(t, err)
	length, err := quicvarint.Read(r)
	require.NoError(t, err)
	payload = make([]byte, length)
	_, err = io.ReadFull(r, payload)
	require.NoError(t, err)
	return typ, payload
}

// TestGracefulShutdownNonClosingPeer reproduces a Firefox-like HTTP/3 client
// that leaves its QUIC connection open after receiving GOAWAY (RFC 9114 §5.2):
// default Shutdown blocks until the Shutdown context is canceled or expires,
// whereas CloseDrainedConnectionsOnShutdown closes the drained connection
// promptly with H3_NO_ERROR and returns nil.
func TestGracefulShutdownNonClosingPeer(t *testing.T) {
	setupNonClosingPeer := func(t *testing.T, optIn bool) (*http3.Server, *quic.Conn, quicvarint.Reader) {
		t.Helper()
		mux := http.NewServeMux()
		mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok"))
		})
		var server *http3.Server
		port := startHTTPServer(t, mux, func(s *http3.Server) {
			s.CloseDrainedConnectionsOnShutdown = optIn
			server = s
		})
		t.Cleanup(func() { closeHTTPFixtureServer(t, server) })

		dialCtx, cancelDial := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelDial()
		tlsConf := getTLSClientConfigWithoutServerName()
		tlsConf.NextProtos = []string{http3.NextProtoH3}
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
		conn, err := quic.DialEarly(dialCtx, newUDPConnLocalhost(t), addr, tlsConf, getQuicConfig(nil))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.CloseWithError(0, "") })

		// Accept the server's control stream and read its SETTINGS frame.
		ctrlStr, err := conn.AcceptUniStream(dialCtx)
		require.NoError(t, err)
		ctrlReader := quicvarint.NewReader(ctrlStr)
		strType, err := quicvarint.Read(ctrlReader)
		require.NoError(t, err)
		require.EqualValues(t, 0x00, strType) // HTTP/3 control stream
		fType, _ := readH3ControlFrame(t, ctrlReader)
		require.EqualValues(t, 0x04, fType) // SETTINGS frame

		// Complete one HTTP/3 request and drain its response to EOF,
		// then deliberately keep the QUIC connection open after GOAWAY.
		reqStr, err := conn.OpenStreamSync(dialCtx)
		require.NoError(t, err)
		_, err = reqStr.Write(encodeSimpleH3GetRequest(t, fmt.Sprintf("localhost:%d", port), "/ok"))
		require.NoError(t, err)
		require.NoError(t, reqStr.Close())
		respBytes, err := io.ReadAll(reqStr)
		require.NoError(t, err)
		require.Contains(t, string(respBytes), "ok")
		return server, conn, ctrlReader
	}

	t.Run("default_waits_after_goaway", func(t *testing.T) {
		server, conn, ctrlReader := setupNonClosingPeer(t, false)

		shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
		defer cancelShutdown()
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- server.Shutdown(shutdownCtx) }()

		// Peer receives GOAWAY(4) without racing a short shutdown deadline,
		// and deliberately leaves the connection open.
		fType, payload := readH3ControlFrame(t, ctrlReader)
		require.EqualValues(t, 0x07, fType) // GOAWAY frame
		goAwayID, _, err := quicvarint.Parse(payload)
		require.NoError(t, err)
		require.EqualValues(t, 4, goAwayID)

		select {
		case err := <-shutdownErr:
			t.Fatalf("default Shutdown returned before context cancellation: %v", err)
		default:
		}
		require.NoError(t, conn.Context().Err(), "default Shutdown closed non-closing peer before cancellation")

		cancelShutdown()
		select {
		case err := <-shutdownErr:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(scaleDuration(2 * time.Second)):
			t.Fatal("default Shutdown did not return after cancellation")
		}

		select {
		case <-conn.Context().Done():
			var appErr *quic.ApplicationError
			require.ErrorAs(t, context.Cause(conn.Context()), &appErr)
			require.True(t, appErr.Remote)
			require.Equal(t, quic.ApplicationErrorCode(http3.ErrCodeNoError), appErr.ErrorCode)
		case <-time.After(scaleDuration(2 * time.Second)):
			t.Fatal("non-closing peer did not observe remote H3_NO_ERROR close on cancellation")
		}
	})

	t.Run("default_waits_until_deadline", func(t *testing.T) {
		server, conn, _ := setupNonClosingPeer(t, false)

		shutdownPeriod := scaleDuration(50 * time.Millisecond)
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), shutdownPeriod)
		defer cancelShutdown()
		deadline, ok := shutdownCtx.Deadline()
		require.True(t, ok)

		type shutdownOutcome struct {
			at  time.Time
			err error
		}
		shutdownRes := make(chan shutdownOutcome, 1)
		go func() {
			err := server.Shutdown(shutdownCtx)
			shutdownRes <- shutdownOutcome{at: time.Now(), err: err}
		}()

		select {
		case res := <-shutdownRes:
			require.False(t, res.at.Before(deadline), "default Shutdown returned before deadline")
			require.ErrorIs(t, res.err, context.DeadlineExceeded)
		case <-time.After(scaleDuration(2 * time.Second)):
			t.Fatal("default Shutdown did not return after deadline")
		}

		select {
		case <-conn.Context().Done():
			var appErr *quic.ApplicationError
			require.ErrorAs(t, context.Cause(conn.Context()), &appErr)
			require.True(t, appErr.Remote)
			require.Equal(t, quic.ApplicationErrorCode(http3.ErrCodeNoError), appErr.ErrorCode)
		case <-time.After(scaleDuration(2 * time.Second)):
			t.Fatal("non-closing peer did not observe remote H3_NO_ERROR close after deadline")
		}
	})

	t.Run("opt_in_closes_drained_promptly", func(t *testing.T) {
		server, conn, ctrlReader := setupNonClosingPeer(t, true)

		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
		defer cancelShutdown()
		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- server.Shutdown(shutdownCtx) }()

		// The server closes with H3_NO_ERROR as soon as GOAWAY is transport-acknowledged,
		// which can race ahead of application-level reads on ctrlStr (ReceiveStream
		// retires unread buffers on CONNECTION_CLOSE). Accept either reading GOAWAY(4)
		// before close or observing remote H3_NO_ERROR directly.
		if typ, err := quicvarint.Read(ctrlReader); err == nil {
			require.EqualValues(t, 0x07, typ) // GOAWAY frame
			length, err := quicvarint.Read(ctrlReader)
			if err == nil {
				payload := make([]byte, length)
				if _, err := io.ReadFull(ctrlReader, payload); err == nil {
					goAwayID, _, err := quicvarint.Parse(payload)
					require.NoError(t, err)
					require.EqualValues(t, 4, goAwayID)
				} else {
					var appErr *quic.ApplicationError
					require.ErrorAs(t, err, &appErr)
					require.True(t, appErr.Remote)
					require.Equal(t, quic.ApplicationErrorCode(http3.ErrCodeNoError), appErr.ErrorCode)
				}
			} else {
				var appErr *quic.ApplicationError
				require.ErrorAs(t, err, &appErr)
				require.True(t, appErr.Remote)
				require.Equal(t, quic.ApplicationErrorCode(http3.ErrCodeNoError), appErr.ErrorCode)
			}
		} else {
			var appErr *quic.ApplicationError
			require.ErrorAs(t, err, &appErr)
			require.True(t, appErr.Remote)
			require.Equal(t, quic.ApplicationErrorCode(http3.ErrCodeNoError), appErr.ErrorCode)
		}

		select {
		case err := <-shutdownErr:
			require.NoError(t, err)
		case <-time.After(scaleDuration(2 * time.Second)):
			t.Fatal("opt-in Shutdown did not complete promptly for drained non-closing peer")
		}

		select {
		case <-conn.Context().Done():
			var appErr *quic.ApplicationError
			require.ErrorAs(t, context.Cause(conn.Context()), &appErr)
			require.True(t, appErr.Remote)
			require.Equal(t, quic.ApplicationErrorCode(http3.ErrCodeNoError), appErr.ErrorCode)
		case <-time.After(scaleDuration(2 * time.Second)):
			t.Fatal("non-closing peer did not observe remote H3_NO_ERROR close")
		}
	})
}

func TestGracefulShutdownDrainsCompleteBufferedResponse(t *testing.T) {
	payload := bytes.Repeat([]byte("r"), 32<<10)
	mux := http.NewServeMux()
	mux.HandleFunc("/body", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	})
	var server *http3.Server
	port := startHTTPServer(t, mux, func(s *http3.Server) {
		s.CloseDrainedConnectionsOnShutdown = true
		server = s
	})
	t.Cleanup(func() { closeHTTPFixtureServer(t, server) })

	dialed := make(chan *quic.Conn, 1)
	tr := &http3.Transport{
		TLSClientConfig: getTLSClientConfigWithoutServerName(),
		QUICConfig:      getQuicConfig(nil),
		Dial: func(ctx context.Context, addr string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
			conn, err := dialAddrEarlyLocalhost(ctx, addr, tlsConf, conf)
			if err == nil {
				dialed <- conn
			}
			return conn, err
		},
	}
	t.Cleanup(func() { _ = tr.Close() })

	reqCtx, cancelReq := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
	defer cancelReq()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fmt.Sprintf("https://localhost:%d/body", port), nil)
	require.NoError(t, err)
	resp, err := (&http.Client{Transport: tr}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Read 1 byte of the body, leaving the remaining response buffered while
	// the server shuts down with CloseDrainedConnectionsOnShutdown enabled.
	first := make([]byte, 1)
	_, err = io.ReadFull(resp.Body, first)
	require.NoError(t, err)

	clientConn := <-dialed
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
	defer cancelShutdown()
	require.NoError(t, server.Shutdown(shutdownCtx))

	// Confirm the client observed the server's H3_NO_ERROR close before reading the rest.
	select {
	case <-clientConn.Context().Done():
		var appErr *quic.ApplicationError
		require.ErrorAs(t, context.Cause(clientConn.Context()), &appErr)
		require.True(t, appErr.Remote)
		require.Equal(t, quic.ApplicationErrorCode(http3.ErrCodeNoError), appErr.ErrorCode)
	case <-time.After(scaleDuration(2 * time.Second)):
		t.Fatal("client did not observe remote H3_NO_ERROR close")
	}

	rest, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, payload, append(first, rest...))
}
