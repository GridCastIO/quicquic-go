package self_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/http3"
	"github.com/GridCastIO/quicquic-go/quicvarint"
	"github.com/GridCastIO/quicquic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

func TestHTTPServerIdleTimerWithIncompleteHeaders(t *testing.T) {
	for _, prefix := range [][]byte{
		{0x40},      // incomplete frame type
		{0x1, 0x40}, // incomplete HEADERS length
		quicvarint.Append([]byte{0x1}, http.DefaultMaxHeaderBytes),
		append(quicvarint.Append([]byte{0x1}, http.DefaultMaxHeaderBytes), 0),
		{0x21, 0x40}, // incomplete unknown frame before HEADERS
	} {
		t.Run(fmt.Sprintf("prefix_%x", prefix), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clientPC, serverPC, closeLink := newSimnetLink(t, time.Millisecond)
				defer closeLink(t)
				clientTransport := &quic.Transport{Conn: clientPC}
				defer clientTransport.Close()
				closeServer := startSimnetHTTPServer(t, serverPC, http.NotFoundHandler(), 100*time.Millisecond)
				defer closeServer()
				conn, err := clientTransport.Dial(t.Context(), serverPC.LocalAddr(), http3.ConfigureTLSConfig(getTLSClientConfig()), getQuicConfig(nil))
				require.NoError(t, err)
				defer conn.CloseWithError(0, "")
				str, err := conn.OpenStream()
				require.NoError(t, err)
				_, err = str.Write(prefix)
				require.NoError(t, err)
				requireHTTPIdleTimeoutClose(t, conn)
			})
		})
	}
}

func TestHTTPServerIncompleteHeadersMemory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientPC, serverPC, closeLink := newSimnetLink(t, time.Millisecond)
		defer closeLink(t)
		clientTransport := &quic.Transport{Conn: clientPC}
		defer clientTransport.Close()
		closeServer := startSimnetHTTPServer(t, serverPC, http.NotFoundHandler(), time.Second)
		defer closeServer()
		conn, err := clientTransport.Dial(t.Context(), serverPC.LocalAddr(), http3.ConfigureTLSConfig(getTLSClientConfig()), getQuicConfig(nil))
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")
		synctest.Wait()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range 100 {
			str, err := conn.OpenStreamSync(t.Context())
			require.NoError(t, err)
			_, err = str.Write(quicvarint.Append([]byte{0x1}, http.DefaultMaxHeaderBytes))
			require.NoError(t, err)
		}
		// Deliver the declarations and let all request readers block on payload.
		time.Sleep(10 * time.Millisecond)
		synctest.Wait()
		runtime.ReadMemStats(&after)
		t.Logf("100 incomplete requests allocated %d bytes", after.TotalAlloc-before.TotalAlloc)
		// Include transport and test allocations, with ample margin below the
		// 100 MiB previously allocated for the declared header lengths alone.
		require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(16<<20))
		requireHTTPIdleTimeoutClose(t, conn)
	})
}

func TestHTTPServerHeaderDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                string
		configured, timeout time.Duration
	}{
		{name: "default", timeout: 30 * time.Second},
		{name: "configured", configured: 100 * time.Millisecond, timeout: 100 * time.Millisecond},
		{name: "disabled", configured: -1, timeout: 30 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clientPC, serverPC, closeLink := newSimnetLink(t, time.Millisecond)
				defer closeLink(t)
				clientTransport := &quic.Transport{Conn: clientPC}
				defer clientTransport.Close()
				closeServer := startSimnetHTTPServer(t, serverPC, http.NotFoundHandler(), 0, func(s *http3.Server) {
					s.ReadHeaderTimeout = tc.configured
				})
				defer closeServer()
				conf := getQuicConfig(&quic.Config{KeepAlivePeriod: time.Second})
				conn, err := clientTransport.Dial(t.Context(), serverPC.LocalAddr(), http3.ConfigureTLSConfig(getTLSClientConfig()), conf)
				require.NoError(t, err)
				defer conn.CloseWithError(0, "")
				str, err := conn.OpenStream()
				require.NoError(t, err)
				_, err = str.Write(quicvarint.Append([]byte{0x1}, http.DefaultMaxHeaderBytes))
				require.NoError(t, err)
				// Receiving more payload must not extend the absolute deadline.
				time.Sleep(tc.timeout / 2)
				_, err = str.Write([]byte{0})
				require.NoError(t, err)
				time.Sleep(tc.timeout/2 + 10*time.Millisecond)
				require.NoError(t, conn.Context().Err())
				if tc.configured < 0 {
					require.NoError(t, str.SetReadDeadline(time.Now()))
					_, err = str.Read(make([]byte, 1))
					require.ErrorIs(t, err, os.ErrDeadlineExceeded)
					return
				}
				_, err = str.Read(make([]byte, 1))
				var streamErr *quic.StreamError
				require.ErrorAs(t, err, &streamErr)
				require.True(t, streamErr.Remote)
				require.Equal(t, quic.StreamErrorCode(http3.ErrCodeRequestIncomplete), streamErr.ErrorCode)
			})
		})
	}
}

func TestHTTPServerIdleTimerRestartsWithPendingHeaders(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientPC, serverPC, closeLink := newSimnetLink(t, time.Millisecond)
		defer closeLink(t)
		clientTransport := &quic.Transport{Conn: clientPC}
		defer clientTransport.Close()
		entered, release := make(chan struct{}), make(chan struct{})
		closeServer := startSimnetHTTPServer(t, serverPC, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			close(entered)
			<-release
		}), 100*time.Millisecond)
		defer closeServer()
		unblock := sync.OnceFunc(func() { close(release) })
		var conn *quic.Conn
		tr := newSimnetHTTPTransport(clientTransport, serverPC, getTLSClientConfig(), func(c *quic.Conn) { conn = c })
		defer tr.Close()
		req := newRequest(t, http.MethodGet, "https://localhost/")
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			defer close(done)
			resp, err := tr.RoundTrip(req.WithContext(ctx))
			if err != nil {
				done <- err
				return
			}
			_, err = io.Copy(io.Discard, resp.Body)
			done <- errors.Join(err, resp.Body.Close())
		}()
		defer func() {
			unblock()
			cancel()
			// An intermediate assertion may have failed before consuming the result.
			for err := range done {
				if err != nil && !errors.Is(err, context.Canceled) {
					t.Errorf("HTTP exchange failed: %v", err)
				}
			}
		}()
		select {
		case <-entered:
		case err := <-done:
			require.NoError(t, err)
			t.Fatal("exchange completed before handler entry")
		}
		str, err := conn.OpenStream()
		require.NoError(t, err)
		_, err = str.Write(quicvarint.Append([]byte{0x1}, http.DefaultMaxHeaderBytes))
		require.NoError(t, err)
		time.Sleep(200 * time.Millisecond)
		require.NoError(t, context.Cause(conn.Context()), "complete active headers must suspend idle enforcement")
		unblock()
		require.NoError(t, <-done)
		requireHTTPIdleTimeoutClose(t, conn)
	})
}

// The HTTP/3 server idle timer measures HTTP inactivity. It starts at handshake
// completion, so a handshake slower than the idle timeout does not consume it.
func TestHTTPServerIdleTimerStartsAtHandshakeCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rtt = 100 * time.Millisecond
		const idleTimeout = rtt / 2

		clientPacketConn, serverPacketConn, closeFn := newSimnetLink(t, rtt)
		defer closeFn(t)
		// One transport owns the client socket for every dial in this test.
		clientTransport := &quic.Transport{Conn: clientPacketConn}
		defer clientTransport.Close()

		mux := http.NewServeMux()
		mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "Hello, World!\n")
		})
		closeServer := startSimnetHTTPServer(t, serverPacketConn, mux, idleTimeout)
		defer closeServer()

		var conn *quic.Conn
		tr := newSimnetHTTPTransport(clientTransport, serverPacketConn, getTLSClientConfig(), func(c *quic.Conn) { conn = c })
		defer tr.Close()

		resp, err := tr.RoundTrip(newRequest(t, http.MethodGet, "https://localhost/hello"))
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, "Hello, World!\n", string(body))
		require.NoError(t, resp.Body.Close())

		// Once the exchange is over, the idle timer still closes the connection.
		requireHTTPIdleTimeoutClose(t, conn)
	})
}

// A 0-RTT request can be active when the handshake completes. Handshake
// completion must not start the idle timer underneath that exchange.
func TestHTTPServerIdleTimerWaitsFor0RTTExchange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rtt = 100 * time.Millisecond
		const idleTimeout = rtt / 2
		const handlerDuration = 3 * rtt // ends long after handshake completion plus idleTimeout

		clientPacketConn, serverPacketConn, closeFn := newSimnetLink(t, rtt)
		defer closeFn(t)
		// One transport owns the client socket for every dial in this test.
		clientTransport := &quic.Transport{Conn: clientPacketConn}
		defer clientTransport.Close()

		mux := http.NewServeMux()
		mux.HandleFunc("/ticket", func(w http.ResponseWriter, r *http.Request) {})
		mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
			if r.TLS.HandshakeComplete {
				w.WriteHeader(http.StatusTeapot) // not a 0-RTT request
				return
			}
			time.Sleep(handlerDuration)
			io.WriteString(w, "done")
		})
		closeServer := startSimnetHTTPServer(t, serverPacketConn, mux, idleTimeout)
		defer closeServer()

		tlsConf := resumableSimnetTLSConfig(t, clientTransport, serverPacketConn, "https://localhost/ticket")
		var conn *quic.Conn
		tr := newSimnetHTTPTransport(clientTransport, serverPacketConn, tlsConf, func(c *quic.Conn) { conn = c })
		defer tr.Close()

		resp, err := tr.RoundTrip(newRequest(t, http3.MethodGet0RTT, "https://localhost/slow"))
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, "done", string(body))
		require.NoError(t, resp.Body.Close())

		// The timer starts once the exchange completes.
		requireHTTPIdleTimeoutClose(t, conn)
	})
}

// A 0-RTT exchange can finish before the handshake completes. The connection
// is idle from then on, but the idle timer still waits for handshake completion.
func TestHTTPServerIdleTimerAfterEarly0RTTExchange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rtt = 100 * time.Millisecond
		const idleTimeout = rtt / 2
		// The server completes the handshake when the client's Finished arrives,
		// 1.5 RTT after the client starts dialing.
		const serverHandshakeComplete = 3 * rtt / 2

		clientPacketConn, serverPacketConn, closeFn := newSimnetLink(t, rtt)
		defer closeFn(t)
		// One transport owns the client socket for every dial in this test.
		clientTransport := &quic.Transport{Conn: clientPacketConn}
		defer clientTransport.Close()

		mux := http.NewServeMux()
		mux.HandleFunc("/ticket", func(w http.ResponseWriter, r *http.Request) {})
		mux.HandleFunc("/fast", func(w http.ResponseWriter, r *http.Request) {
			if r.TLS.HandshakeComplete {
				w.WriteHeader(http.StatusTeapot) // not a 0-RTT request
			}
		})
		closeServer := startSimnetHTTPServer(t, serverPacketConn, mux, idleTimeout)
		defer closeServer()

		tlsConf := resumableSimnetTLSConfig(t, clientTransport, serverPacketConn, "https://localhost/ticket")
		var conn *quic.Conn
		tr := newSimnetHTTPTransport(clientTransport, serverPacketConn, tlsConf, func(c *quic.Conn) { conn = c })
		defer tr.Close()

		start := time.Now()
		resp, err := tr.RoundTrip(newRequest(t, http3.MethodGet0RTT, "https://localhost/fast"))
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.NoError(t, resp.Body.Close())

		requireHTTPIdleTimeoutClose(t, conn)
		require.GreaterOrEqual(t, time.Since(start), serverHandshakeComplete+idleTimeout)
	})
}

func startSimnetHTTPServer(t *testing.T, pc *simnet.SimConn, handler http.Handler, idleTimeout time.Duration, opts ...func(*http3.Server)) (close func()) {
	t.Helper()
	ln, err := quic.ListenEarly(
		pc,
		http3.ConfigureTLSConfig(getTLSConfig()),
		getQuicConfig(&quic.Config{Allow0RTT: true}),
	)
	require.NoError(t, err)
	server := &http3.Server{Handler: handler, IdleTimeout: idleTimeout}
	for _, opt := range opts {
		opt(server)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.ServeListener(ln) }()
	return func() {
		require.NoError(t, server.Close())
		require.ErrorIs(t, <-serveErr, http.ErrServerClosed)
		ln.Close()
	}
}

func newSimnetHTTPTransport(client *quic.Transport, server *simnet.SimConn, tlsConf *tls.Config, onDial func(*quic.Conn)) *http3.Transport {
	return &http3.Transport{
		TLSClientConfig: tlsConf,
		QUICConfig:      getQuicConfig(nil),
		Dial: func(ctx context.Context, _ string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
			conn, err := client.DialEarly(ctx, server.LocalAddr(), tlsConf, conf)
			if err == nil && onDial != nil {
				onDial(conn)
			}
			return conn, err
		},
	}
}

// resumableSimnetTLSConfig returns a client TLS config holding a session ticket
// from the server, so that a later connection can send 0-RTT requests.
func resumableSimnetTLSConfig(t *testing.T, client *quic.Transport, server *simnet.SimConn, ticketURL string) *tls.Config {
	t.Helper()
	tlsConf := getTLSClientConfig()
	puts := make(chan string, 1)
	tlsConf.ClientSessionCache = newClientSessionCache(tls.NewLRUClientSessionCache(1), nil, puts)
	tr := newSimnetHTTPTransport(client, server, tlsConf, nil)
	defer tr.Close()

	resp, err := tr.RoundTrip(newRequest(t, http.MethodGet, ticketURL))
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	select {
	case <-puts:
	case <-time.After(time.Second):
		t.Fatal("did not receive session ticket")
	}
	return tlsConf
}

func newRequest(t *testing.T, method, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	require.NoError(t, err)
	return req
}

// requireHTTPIdleTimeoutClose waits for the server's HTTP/3 idle timer to close conn.
func requireHTTPIdleTimeoutClose(t *testing.T, conn *quic.Conn) {
	t.Helper()
	select {
	case <-conn.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("idle connection was not closed")
	}
	var appErr *quic.ApplicationError
	require.ErrorAs(t, context.Cause(conn.Context()), &appErr)
	require.True(t, appErr.Remote)
	require.Equal(t, quic.ApplicationErrorCode(http3.ErrCodeNoError), appErr.ErrorCode)
	require.Equal(t, "idle timeout", appErr.ErrorMessage)
}
