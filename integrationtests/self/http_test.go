package self_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sync/errgroup"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/http3"
	"github.com/GridCastIO/quicquic-go/http3/qlog"
	quicproxy "github.com/GridCastIO/quicquic-go/integrationtests/tools/proxy"
	"github.com/GridCastIO/quicquic-go/qlogwriter"
	"github.com/GridCastIO/quicquic-go/testutils/events"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type neverEnding byte

func (b neverEnding) Read(p []byte) (n int, err error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}

func randomString(length int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, length)
	for i := range b {
		n := mrand.IntN(len(alphabet))
		b[i] = alphabet[n]
	}
	return string(b)
}

func startHTTPServer(t *testing.T, mux *http.ServeMux, opts ...func(*http3.Server)) (port int) {
	t.Helper()
	return startHTTPServerWithCapture(t, mux, nil, opts...)
}

func startHTTPServerWithCapture(t *testing.T, mux *http.ServeMux, capture *httpCapture, opts ...func(*http3.Server)) (port int) {
	t.Helper()
	server := &http3.Server{
		Handler:    mux,
		TLSConfig:  getTLSConfig(),
		QUICConfig: getQuicConfig(&quic.Config{Allow0RTT: true, EnableDatagrams: true}),
	}
	for _, opt := range opts {
		opt(server)
	}

	if capture != nil {
		server.QUICConfig = capture.config(server.QUICConfig, "server")
		server.Logger = slog.New(&httpCaptureLog{capture: capture})
		server.ConnContext = func(ctx context.Context, conn *quic.Conn) context.Context {
			capture.observeConn("server accepted", conn)
			return ctx
		}
	}
	conn := newUDPConnLocalhost(t)
	if capture != nil {
		capture.record("server", "listener", conn.LocalAddr().String())
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if capture != nil {
			capture.record("server", "serve_enter", nil)
		}
		err := server.Serve(conn)
		if capture != nil {
			capture.record("server", "serve_return", fmt.Sprint(err))
		}
	}()

	t.Cleanup(func() {
		if capture != nil {
			capture.record("server", "socket_cleanup", nil)
		}
		conn.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("server didn't shut down")
		}
	})
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func newHTTP3Client(t *testing.T, opts ...func(*http3.Transport)) *http.Client {
	tr := &http3.Transport{
		TLSClientConfig:    getTLSClientConfigWithoutServerName(),
		QUICConfig:         getQuicConfig(&quic.Config{MaxIdleTimeout: 10 * time.Second}),
		DisableCompression: true,
	}
	for _, opt := range opts {
		opt(tr)
	}
	addDialCallback(t, tr)
	t.Cleanup(func() { tr.Close() })
	return &http.Client{Transport: tr}
}

func TestHTTPGet(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "Hello, World!\n")
	})
	mux.HandleFunc("/long", func(w http.ResponseWriter, r *http.Request) {
		w.Write(PRDataLong)
	})
	port := startHTTPServer(t, mux)

	cl := newHTTP3Client(t)

	t.Run("small", func(t *testing.T) {
		resp, err := cl.Get(fmt.Sprintf("https://localhost:%d/hello", port))
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: 2 * time.Second})
		require.NoError(t, err)
		require.Equal(t, "Hello, World!\n", string(body))
	})

	t.Run("big", func(t *testing.T) {
		resp, err := cl.Get(fmt.Sprintf("https://localhost:%d/long", port))
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: 10 * time.Second})
		require.NoError(t, err)
		require.Equal(t, PRDataLong, body)
	})
}

func TestHTTPPost(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(w, r.Body)
	})
	port := startHTTPServer(t, mux)

	cl := newHTTP3Client(t)

	t.Run("small", func(t *testing.T) {
		resp, err := cl.Post(
			fmt.Sprintf("https://localhost:%d/echo", port),
			"text/plain",
			bytes.NewReader([]byte("Hello, world!")),
		)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: 2 * time.Second})
		require.NoError(t, err)
		require.Equal(t, []byte("Hello, world!"), body)
	})

	t.Run("big", func(t *testing.T) {
		resp, err := cl.Post(
			fmt.Sprintf("https://localhost:%d/echo", port),
			"text/plain",
			bytes.NewReader(PRData),
		)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: 10 * time.Second})
		require.NoError(t, err)
		require.Equal(t, PRData, body)
	})
}

func TestHTTPMultipleRequests(t *testing.T) {
	mux := http.NewServeMux()
	port := startHTTPServer(t, mux)

	t.Run("reading the response", func(t *testing.T) {
		mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "Hello, World!\n")
		})

		cl := newHTTP3Client(t)
		var eg errgroup.Group
		for range 200 {
			eg.Go(func() error {
				resp, err := cl.Get(fmt.Sprintf("https://localhost:%d/hello", port))
				if err != nil {
					return err
				}
				if resp.StatusCode != http.StatusOK {
					return fmt.Errorf("unexpected status code: %d", resp.StatusCode)
				}
				body, err := io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: 3 * time.Second})
				if err != nil {
					return err
				}
				if string(body) != "Hello, World!\n" {
					return fmt.Errorf("unexpected body: %q", body)
				}
				return nil
			})
		}
		require.NoError(t, eg.Wait())
	})

	t.Run("not reading the response", func(t *testing.T) {
		mux.HandleFunc("/prdata", func(w http.ResponseWriter, r *http.Request) {
			w.Write(PRData)
		})

		cl := newHTTP3Client(t)
		const num = 150

		for range num {
			resp, err := cl.Get(fmt.Sprintf("https://localhost:%d/prdata", port))
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.NoError(t, resp.Body.Close())
		}
	})
}

func TestContentLengthForSmallResponse(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/small", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "foo")
		io.WriteString(w, "bar")
	})
	port := startHTTPServer(t, mux)

	resp, err := newHTTP3Client(t).Get(fmt.Sprintf("https://localhost:%d/small", port))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "6", resp.Header.Get("Content-Length"))
}

func TestHTTPHeaders(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/headers/response", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("foo", "bar")
		w.Header().Set("lorem", "ipsum")
		w.Header().Set("echo", r.Header.Get("echo"))
	})
	port := startHTTPServer(t, mux)

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://localhost:%d/headers/response", port), nil)
	require.NoError(t, err)
	echoHdr := randomString(128)
	req.Header.Set("echo", echoHdr)

	resp, err := newHTTP3Client(t).Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "bar", resp.Header.Get("foo"))
	require.Equal(t, "ipsum", resp.Header.Get("lorem"))
	require.Equal(t, echoHdr, resp.Header.Get("echo"))
}

func TestHTTPHeaderSizeLimitServer(t *testing.T) {
	t.Run("large HEADERS frame", func(t *testing.T) {
		const limit = 1024
		hdr := make(http.Header)
		for range 20 {
			hdr.Add(randomString(50), randomString(50))
		}
		headersFrameSize := testHTTPHeaderSizeLimitServer(t, hdr, limit)
		require.Greater(t, headersFrameSize, limit)
	})

	t.Run("large decompressed HEADERS frame", func(t *testing.T) {
		const limit = 1024
		hdr := make(http.Header)
		for range 200 {
			// This is a QPACK static table entry, so it will be compressed.
			hdr.Add("content-type", "text/plain;charset=utf-8")
		}
		headersFrameSize := testHTTPHeaderSizeLimitServer(t, hdr, limit)
		require.Less(t, headersFrameSize, limit)
	})
}

func testHTTPHeaderSizeLimitServer(t *testing.T, hdr http.Header, limit int) (headersFrameSize int) {
	mux := http.NewServeMux()
	var handlerCalled bool
	mux.HandleFunc("/headers", func(w http.ResponseWriter, r *http.Request) {
		handlerCalled = true
	})
	port := startHTTPServer(t, mux, func(s *http3.Server) { s.MaxHeaderBytes = limit })

	var eventRecorder events.Recorder
	cl := newHTTP3Client(t, func(tr *http3.Transport) {
		tr.QUICConfig = getQuicConfig(&quic.Config{
			MaxIdleTimeout: 10 * time.Second,
			Tracer:         newTracer(&eventRecorder),
		})
	})

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://localhost:%d/headers", port), nil)
	require.NoError(t, err)
	req.Header = hdr

	resp, err := cl.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusRequestHeaderFieldsTooLarge, resp.StatusCode)
	require.False(t, handlerCalled)

	for _, ev := range eventRecorder.Events(qlog.FrameCreated{}) {
		fc := ev.(qlog.FrameCreated)
		if _, ok := fc.Frame.Frame.(qlog.HeadersFrame); ok {
			headersFrameSize = fc.Raw.Length
			break
		}
	}
	return headersFrameSize
}

func TestHTTPHeaderSizeLimitClient(t *testing.T) {
	t.Run("large HEADERS frame", func(t *testing.T) {
		const limit = 1024
		hdr := make(http.Header)
		for range 20 {
			hdr.Add(randomString(50), randomString(50))
		}
		headersFrameSize, requestErr := testHTTPHeaderSizeLimitClient(t, hdr, limit)
		require.ErrorContains(t, requestErr, "http3: HEADERS frame too large")
		require.Greater(t, headersFrameSize, limit)
	})

	t.Run("large decompressed HEADERS frame", func(t *testing.T) {
		const limit = 1024
		hdr := make(http.Header)
		for range 200 {
			// This is a QPACK static table entry, so it will be compressed.
			hdr.Add("content-type", "text/plain;charset=utf-8")
		}
		headersFrameSize, requestErr := testHTTPHeaderSizeLimitClient(t, hdr, limit)
		require.ErrorContains(t, requestErr, "http3: headers too large")
		require.Less(t, headersFrameSize, limit)
	})
}

func testHTTPHeaderSizeLimitClient(t *testing.T, hdr http.Header, limit int) (headersFrameSize int, requestErr error) {
	mux := http.NewServeMux()
	var handlerCalled atomic.Bool
	mux.HandleFunc("/headers", func(w http.ResponseWriter, r *http.Request) {
		handlerCalled.Store(true)
		for k, v := range hdr {
			for _, val := range v {
				w.Header().Add(k, val)
			}
		}
	})
	port := startHTTPServer(t, mux)

	var eventRecorder events.Recorder
	cl := newHTTP3Client(t,
		func(tr *http3.Transport) {
			tr.MaxResponseHeaderBytes = limit
			tr.QUICConfig = getQuicConfig(&quic.Config{
				MaxIdleTimeout: 10 * time.Second,
				Tracer:         newTracer(&eventRecorder),
			})
		},
	)

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://localhost:%d/headers", port), nil)
	require.NoError(t, err)

	_, requestErr = cl.Do(req)
	require.Error(t, requestErr)
	require.True(t, handlerCalled.Load())

	var found bool
	for _, ev := range eventRecorder.Events(qlog.FrameParsed{}) {
		fp := ev.(qlog.FrameParsed)
		if _, ok := fp.Frame.Frame.(qlog.HeadersFrame); ok {
			headersFrameSize = fp.Raw.PayloadLength
			found = true
			break
		}
	}
	require.True(t, found)
	return headersFrameSize, requestErr
}

func TestHTTPResponseTrailers(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/trailers", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "AtEnd1, AtEnd2")
		w.Header().Add("Trailer", "Never")
		w.Header().Add("Trailer", "LAST")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8") // normal header
		w.WriteHeader(http.StatusOK)
		w.Header().Set("AtEnd1", "value 1")
		io.WriteString(w, "This HTTP response has both headers before this text and trailers at the end.\n")
		w.(http.Flusher).Flush()
		w.Header().Set("AtEnd2", "value 2")
		io.WriteString(w, "More text\n")
		w.(http.Flusher).Flush()
		w.Header().Set("LAST", "value 3")
		w.Header().Set(http.TrailerPrefix+"Unannounced", "Surprise!")
		w.Header().Set("Late-Header", "No surprise!")
	})

	port := startHTTPServer(t, mux)

	resp, err := newHTTP3Client(t).Get(fmt.Sprintf("https://localhost:%d/trailers", port))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Empty(t, resp.Header.Get("Trailer"))
	require.NotContains(t, resp.Header, "Atend1")
	require.NotContains(t, resp.Header, "Atend2")
	require.NotContains(t, resp.Header, "Never")
	require.NotContains(t, resp.Header, "Last")
	require.NotContains(t, resp.Header, "Late-Header")
	require.Equal(t, http.Header(map[string][]string{
		"Atend1": nil,
		"Atend2": nil,
		"Never":  nil,
		"Last":   nil,
	}), resp.Trailer)

	body, err := io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: 3 * time.Second})
	require.NoError(t, err)
	require.Equal(t, "This HTTP response has both headers before this text and trailers at the end.\nMore text\n", string(body))
	for k := range resp.Header {
		require.NotContains(t, k, http.TrailerPrefix)
	}
	require.Equal(t, http.Header(map[string][]string{
		"Atend1":      {"value 1"},
		"Atend2":      {"value 2"},
		"Last":        {"value 3"},
		"Unannounced": {"Surprise!"},
	}), resp.Trailer)
}

func TestHTTPRequestTrailers(t *testing.T) {
	trailerChan := make(chan http.Header, 2)
	bodyChan := make(chan string, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/client-trailers", func(w http.ResponseWriter, r *http.Request) {
		trailerBeforeBody := make(http.Header)
		maps.Copy(trailerBeforeBody, r.Trailer)
		trailerChan <- trailerBeforeBody

		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		bodyChan <- string(body)

		trailer := make(http.Header)
		maps.Copy(trailer, r.Trailer)
		trailerChan <- trailer

		w.WriteHeader(http.StatusOK)
	})

	port := startHTTPServer(t, mux)

	pr, pw := io.Pipe()
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("https://localhost:%d/client-trailers", port), pr)
	require.NoError(t, err)
	req.Trailer = http.Header{
		"Trailer1": nil,
		"Trailer2": {"to-be-updated"},
	}

	go func() {
		// send the first half of the body
		pw.Write(PRData[:len(PRData)/2])
		// then update the trailer values
		req.Trailer.Set("Trailer1", "foo")
		req.Trailer.Set("Trailer2", "bar")
		req.Trailer.Set("Trailer3", "baz")
		// send the rest of the body
		pw.Write(PRData[len(PRData)/2:])
		pw.Close()
	}()

	resp, err := newHTTP3Client(t).Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	select {
	case trailersBefore := <-trailerChan:
		// trailers before body should have announced keys with nil values
		require.Equal(t, http.Header(map[string][]string{"Trailer1": nil, "Trailer2": nil}), trailersBefore)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for trailer announcement")
	}

	select {
	case body := <-bodyChan:
		require.Equal(t, string(PRData), body)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for body")
	}

	select {
	case trailers := <-trailerChan:
		require.Equal(t, http.Header(map[string][]string{
			"Trailer1": {"foo"},
			"Trailer2": {"bar"},
			"Trailer3": {"baz"},
		}), trailers)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for trailers")
	}
}

func TestHTTPErrAbortHandler(t *testing.T) {
	respChan := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/abort", func(w http.ResponseWriter, r *http.Request) {
		// no recover here as it will interfere with the handler
		io.WriteString(w, "foobar")
		w.(http.Flusher).Flush()
		// wait for the client to receive the response
		<-respChan
		panic(http.ErrAbortHandler)
	})
	port := startHTTPServer(t, mux)

	resp, err := newHTTP3Client(t).Get(fmt.Sprintf("https://localhost:%d/abort", port))
	close(respChan)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.Error(t, err)
	h3Err, ok := errors.AsType[*http3.Error](err)
	require.True(t, ok)
	require.Equal(t, http3.ErrCodeInternalError, h3Err.ErrorCode)
	// the body will be a prefix of what's written
	require.True(t, bytes.HasPrefix([]byte("foobar"), body))
}

// closeHTTPFixtureServer seals handler admission and joins managed handlers before
// the fixture inspects their completion signals. The caller first cancels its
// request and closes its client so cleanup also releases blocked I/O.
func closeHTTPFixtureServer(t *testing.T, server *http3.Server) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- server.Close() }()
	select {
	case err := <-done:
		assert.NoError(t, err, "close HTTP fixture server")
	case <-time.After(time.Second):
		t.Error("HTTP fixture server did not finish closing")
	}
}

func TestHTTPGzip(t *testing.T) {
	requestCtx, cancelRequest := context.WithCancel(context.Background())
	defer cancelRequest()
	var result struct {
		acceptEncoding string
		err            error
	}
	handlerDone := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/hellogz", func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if result.err != nil {
				cancelRequest()
			}
			close(handlerDone)
		}()
		result.acceptEncoding = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("foo", "bar")

		gw := gzip.NewWriter(w)
		if _, err := gw.Write([]byte("Hello, World!\n")); err != nil {
			result.err = fmt.Errorf("write gzip response: %w", err)
		}
		if err := gw.Close(); err != nil {
			result.err = errors.Join(result.err, fmt.Errorf("finalize gzip response: %w", err))
		}
	})
	var server *http3.Server
	port := startHTTPServer(t, mux, func(s *http3.Server) { server = s })
	cl := newHTTP3Client(t)
	cl.Transport.(*http3.Transport).DisableCompression = false
	var resp *http.Response
	t.Cleanup(func() {
		cancelRequest()
		if resp != nil {
			assert.NoError(t, resp.Body.Close(), "close gzip response body")
		}
		assert.NoError(t, cl.Transport.(*http3.Transport).Close(), "close gzip client")
		closeHTTPFixtureServer(t, server)
		select {
		case <-handlerDone:
			assert.NoError(t, result.err)
		default: // request setup can fail before the handler starts
		}
	})

	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, fmt.Sprintf("https://localhost:%d/hellogz", port), nil)
	require.NoError(t, err)
	resp, err = cl.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.True(t, resp.Uncompressed)
	require.Equal(t, "bar", resp.Header.Get("foo"))

	body, err := io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: 3 * time.Second})
	require.NoError(t, err)
	require.Equal(t, "Hello, World!\n", string(body))

	select {
	case <-handlerDone:
		// Finalization and the header observation are published together.
		require.NoError(t, result.err)
		require.Equal(t, "gzip", result.acceptEncoding)
	case <-time.After(time.Second):
		t.Fatal("gzip handler did not finish")
	}
}

func TestHTTPDifferentOrigins(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/remote-addr", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RemoteAddr", r.RemoteAddr)
		w.WriteHeader(http.StatusOK)
	})
	port := startHTTPServer(t, mux)

	tr := &http3.Transport{
		TLSClientConfig: getTLSClientConfigWithoutServerName(),
		QUICConfig:      getQuicConfig(nil),
	}
	t.Cleanup(func() { tr.Close() })
	cl := &http.Client{Transport: tr}

	resp, err := cl.Get(fmt.Sprintf("https://localhost:%d/remote-addr", port))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	addr1 := resp.Header.Get("X-RemoteAddr")
	require.NotEmpty(t, addr1)
	resp, err = cl.Get(fmt.Sprintf("https://127.0.0.1:%d/remote-addr", port))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	addr2 := resp.Header.Get("X-RemoteAddr")
	require.NotEmpty(t, addr2)
	require.Equal(t, addr1, addr2)
}

func TestHTTPServerIdleTimeout(t *testing.T) {
	testHTTPServerIdleTimeout(t, nil)
}

func TestHTTPServerIdleTimeoutAfterRetry(t *testing.T) {
	var attempts atomic.Int64
	var first, second atomic.Pointer[quic.Conn]
	ok := t.Run("unusable first connection", func(t *testing.T) {
		observed := testHTTPServerIdleTimeout(t, func(ctx context.Context, conn *quic.Conn) error {
			if attempts.Add(1) != 1 {
				second.Store(conn)
				return nil
			}
			first.Store(conn)
			// A completed handshake lets the real HTTP transport reach stream
			// opening on this closed connection and take its normal retry path.
			select {
			case <-conn.HandshakeComplete():
			case <-ctx.Done():
				return context.Cause(ctx)
			}
			if err := conn.CloseWithError(0, "controlled unusable first connection"); err != nil {
				return err
			}
			select {
			case <-conn.Context().Done():
				return nil
			case <-ctx.Done():
				return context.Cause(ctx)
			}
		})
		require.Equal(t, int64(2), attempts.Load())
		require.NotSame(t, first.Load(), observed)
		require.Same(t, second.Load(), observed)
	})
	// Run returns only after the fixture's transport, server and recorder cleanups.
	require.True(t, ok, "retry GET and fixture cleanup must complete")
}

func testHTTPServerIdleTimeout(t *testing.T, beforeReturn func(context.Context, *quic.Conn) error) *quic.Conn {
	t.Helper()
	capture := newHTTPCapture(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		capture.record("server", "handler_enter", r.URL.Path)
		n, err := io.WriteString(w, "Hello, World!\n")
		capture.record("server", "handler_write", fmt.Sprintf("bytes=%d error=%v", n, err))
	})
	idleTimeout := scaleDuration(10 * time.Millisecond)
	port := startHTTPServerWithCapture(t, mux, capture, func(s *http3.Server) { s.IdleTimeout = idleTimeout })

	var latestConn atomic.Pointer[quic.Conn]
	var dialCounter atomic.Int64
	tr := &http3.Transport{
		TLSClientConfig: getTLSClientConfigWithoutServerName(),
		QUICConfig:      getQuicConfig(nil),
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			attempt := fmt.Sprintf("client dial=%d", dialCounter.Add(1))
			capture.record(attempt, "dial_enter", addr)
			cfg = capture.config(cfg, attempt)
			conn, err := dialAddrEarlyLocalhost(ctx, addr, tlsCfg, cfg)
			capture.record(attempt, "dial_return", fmt.Sprintf("conn=%p error=%v", conn, err))
			capture.observeConn(attempt, conn)
			if err == nil {
				if err := loopbackClientError(conn.LocalAddr()); err != nil {
					conn.CloseWithError(0, "fixture socket rejected")
					return nil, err
				}
			}
			if err == nil && beforeReturn != nil {
				if err := beforeReturn(ctx, conn); err != nil {
					conn.CloseWithError(0, "fixture preparation failed")
					return nil, err
				}
			}
			if err == nil {
				// This fixture has one GET with sequential retries. Publish the
				// latest connection without waiting for the GET's consumer.
				latestConn.Store(conn)
				capture.record(attempt, "connection_published", fmt.Sprintf("conn=%p", conn))
			}
			return conn, err
		},
	}
	t.Cleanup(func() {
		capture.record("client", "transport_cleanup", nil)
		tr.Close()
	})
	t.Cleanup(capture.beginCleanup)
	cl := &http.Client{Transport: tr}

	capture.record("client", "get_enter", nil)
	resp, err := cl.Get(fmt.Sprintf("https://localhost:%d/hello", port))
	capture.record("client", "get_return", fmt.Sprint(err))
	if resp != nil {
		capture.record("client", "response_headers", resp.StatusCode)
	}
	maybeFailHTTPCaptureFixture(t)
	require.NoError(t, err)
	// Wait for the server to close the request stream and start the idle timer.
	_, err = io.Copy(io.Discard, resp.Body)
	capture.record("client", "body_consumed", fmt.Sprint(err))
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	capture.record("client", "body_closed", nil)

	conn := latestConn.Load()
	require.NotNil(t, conn, "connection was not opened")

	// A hosted runner can fire the idle timer and deliver its close late. Without
	// that close, this connection has no other way to end within the budget.
	select {
	case <-time.After(scaleDuration(time.Second)):
		t.Fatal("connection was not closed")
	case <-conn.Context().Done():
	}
	return conn
}

func TestHTTPReestablishConnectionAfterDialError(t *testing.T) {
	capture := newHTTPCapture(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		capture.record("server", "handler_enter", r.URL.Path)
		n, err := io.WriteString(w, "Hello, World!\n")
		capture.record("server", "handler_write", fmt.Sprintf("bytes=%d error=%v", n, err))
	})
	port := startHTTPServerWithCapture(t, mux, capture)

	var dialCounter int
	cl := http.Client{
		Transport: &http3.Transport{
			TLSClientConfig: getTLSClientConfig(),
			QUICConfig:      getQuicConfig(nil),
			Dial: func(ctx context.Context, addr string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
				dialCounter++
				attempt := fmt.Sprintf("client dial=%d", dialCounter)
				capture.record(attempt, "dial_enter", addr)
				if dialCounter == 1 { // make the first dial fail
					capture.record(attempt, "deliberate_dial_error", assert.AnError.Error())
					return nil, assert.AnError
				}
				conf = capture.config(conf, attempt)
				conn, err := dialAddrEarlyLocalhost(ctx, addr, tlsConf, conf)
				capture.record(attempt, "dial_return", fmt.Sprintf("conn=%p error=%v", conn, err))
				capture.observeConn(attempt, conn)
				if err == nil {
					if err := loopbackClientError(conn.LocalAddr()); err != nil {
						conn.CloseWithError(0, "fixture socket rejected")
						return nil, err
					}
				}
				return conn, err
			},
		},
	}
	defer func() {
		capture.beginCleanup()
		capture.record("client", "transport_cleanup", nil)
		cl.Transport.(io.Closer).Close()
	}()

	capture.record("client", "first_get_enter", nil)
	_, err := cl.Get(fmt.Sprintf("https://localhost:%d/hello", port))
	capture.record("client", "first_get_return", fmt.Sprint(err))
	require.ErrorIs(t, err, assert.AnError)
	capture.record("client", "get_enter", nil)
	resp, err := cl.Get(fmt.Sprintf("https://localhost:%d/hello", port))
	capture.record("client", "get_return", fmt.Sprint(err))
	if resp != nil {
		capture.record("client", "response_headers", resp.StatusCode)
	}
	maybeFailHTTPCaptureFixture(t)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	capture.record("client", "body_not_consumed", "fixture checks headers only")
}

func TestHTTPClientRequestContextCancellation(t *testing.T) {
	mux := http.NewServeMux()
	port := startHTTPServer(t, mux)
	cl := newHTTP3Client(t)

	t.Run("before response", func(t *testing.T) {
		mux.HandleFunc("/cancel-before", func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		})

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://localhost:%d/cancel-before", port), nil)
		require.NoError(t, err)
		_, err = cl.Do(req)
		require.Error(t, err)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})

	t.Run("after response", func(t *testing.T) {
		errChan := make(chan error, 1)
		mux.HandleFunc("/cancel-after", func(w http.ResponseWriter, r *http.Request) {
			// TODO(#4508): check for request context cancellations
			for {
				if _, err := io.WriteString(w, "foobar"); err != nil {
					errChan <- err
					return
				}
			}
		})

		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://localhost:%d/cancel-after", port), nil)
		require.NoError(t, err)
		resp, err := cl.Do(req)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		cancel()

		select {
		case err := <-errChan:
			require.Error(t, err)
			http3Err, ok := errors.AsType[*http3.Error](err)
			require.True(t, ok)
			require.Equal(t, http3.ErrCodeRequestCanceled, http3Err.ErrorCode)
			require.True(t, http3Err.Remote)
		case <-time.After(time.Second):
			t.Fatal("handler was not called")
		}

		_, err = resp.Body.Read([]byte{0})
		http3Err, ok := errors.AsType[*http3.Error](err)
		require.True(t, ok)
		require.Equal(t, http3.ErrCodeRequestCanceled, http3Err.ErrorCode)
		require.False(t, http3Err.Remote)
	})
}

// reportHTTPDeadlineOutcome preserves errors even if an earlier parent assertion
// skipped the success-path checks. Cancellation is expected only if the operation
// observed a canceled fixture request, and only for the codes cleanup can cause.
func reportHTTPDeadlineOutcome(t *testing.T, operation string, err error, canceled bool) {
	t.Helper()
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		return
	}
	h3Err, isH3Err := errors.AsType[*http3.Error](err)
	if canceled && (errors.Is(err, context.Canceled) || (isH3Err && (h3Err.ErrorCode == http3.ErrCodeRequestCanceled || h3Err.ErrorCode == http3.ErrCodeNoError || (h3Err.Remote && h3Err.ErrorCode == 0)))) {
		t.Logf("%s ended during fixture cancellation: %v", operation, err)
		return
	}
	t.Errorf("%s: %v", operation, err)
}

func TestHTTPDeadlines(t *testing.T) {
	const deadlineDelay = 50 * time.Millisecond

	t.Run("read deadline", func(t *testing.T) {
		requestCtx, cancelRequest := context.WithCancel(context.Background())
		defer cancelRequest()
		var result struct {
			body     []byte
			readErr  error
			canceled bool
			err      error
		}
		handlerDone := make(chan struct{})
		mux := http.NewServeMux()
		mux.HandleFunc("/read-deadline", func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if result.err != nil {
					cancelRequest()
				}
				close(handlerDone)
			}()
			rc := http.NewResponseController(w)
			if err := rc.SetReadDeadline(time.Now().Add(deadlineDelay)); err != nil {
				result.err = fmt.Errorf("set read deadline: %w", err)
				return
			}
			result.body, result.readErr = io.ReadAll(r.Body)
			result.canceled = requestCtx.Err() != nil
			if _, err := io.WriteString(w, "ok"); err != nil {
				result.err = fmt.Errorf("write read-deadline response: %w", err)
			}
		})
		var server *http3.Server
		port := startHTTPServer(t, mux, func(s *http3.Server) { server = s })
		cl := newHTTP3Client(t)
		var resp *http.Response
		t.Cleanup(func() {
			cancelRequest()
			if resp != nil {
				assert.NoError(t, resp.Body.Close(), "close read-deadline response body")
			}
			assert.NoError(t, cl.Transport.(*http3.Transport).Close(), "close read-deadline client")
			closeHTTPFixtureServer(t, server)
			select {
			case <-handlerDone:
				assert.NoError(t, result.err)
				reportHTTPDeadlineOutcome(t, "read deadline request body", result.readErr, result.canceled)
			default: // handler admission is sealed, including setup failure
			}
		})

		req, err := http.NewRequestWithContext(requestCtx, http.MethodPost, fmt.Sprintf("https://localhost:%d/read-deadline", port), neverEnding('a'))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "text/plain")
		expectedEnd := time.Now().Add(deadlineDelay)
		resp, err = cl.Do(req)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)

		body, err := io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: 2 * deadlineDelay})
		require.NoError(t, err)
		require.True(t, time.Now().After(expectedEnd))
		require.Equal(t, "ok", string(body))

		select {
		case <-handlerDone:
			require.NoError(t, result.err)
			require.ErrorIs(t, result.readErr, os.ErrDeadlineExceeded)
			require.Contains(t, string(result.body), "aa")
		case <-time.After(2 * deadlineDelay):
			t.Fatal("read-deadline handler did not finish")
		}
	})

	t.Run("write deadline", func(t *testing.T) {
		t.Run("frame boundary", func(t *testing.T) {
			requestCtx, cancelRequest := context.WithCancel(context.Background())
			defer cancelRequest()
			var result struct {
				timeoutN   int
				timeoutErr error
				retryErr   error
				err        error
			}
			handlerDone := make(chan struct{})
			mux := http.NewServeMux()
			mux.HandleFunc("/write-deadline-boundary", func(w http.ResponseWriter, r *http.Request) {
				defer func() {
					if result.err != nil {
						cancelRequest()
					}
					close(handlerDone)
				}()
				rc := http.NewResponseController(w)
				if _, err := io.WriteString(w, "prefix"); err != nil {
					result.err = fmt.Errorf("write prefix: %w", err)
					return
				}
				if err := rc.Flush(); err != nil {
					result.err = fmt.Errorf("flush prefix: %w", err)
					return
				}
				// Expire the deadline before the next DATA frame begins so no frame byte is accepted.
				if err := rc.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
					result.err = fmt.Errorf("set past write deadline: %w", err)
					return
				}
				result.timeoutN, result.timeoutErr = io.WriteString(w, "blocked")
				if err := rc.SetWriteDeadline(time.Time{}); err != nil {
					result.err = fmt.Errorf("clear write deadline: %w", err)
					return
				}
				_, result.retryErr = io.WriteString(w, "after")
			})
			var server *http3.Server
			port := startHTTPServer(t, mux, func(s *http3.Server) { server = s })
			cl := newHTTP3Client(t)
			var resp *http.Response
			t.Cleanup(func() {
				cancelRequest()
				if resp != nil {
					assert.NoError(t, resp.Body.Close(), "close frame-boundary response body")
				}
				assert.NoError(t, cl.Transport.(*http3.Transport).Close(), "close frame-boundary client")
				closeHTTPFixtureServer(t, server)
			})

			req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, fmt.Sprintf("https://localhost:%d/write-deadline-boundary", port), nil)
			require.NoError(t, err)
			resp, err = cl.Do(req)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)

			body, err := io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: scaleDuration(time.Second)})
			require.NoError(t, err)
			require.Equal(t, "prefixafter", string(body))

			select {
			case <-handlerDone:
				require.NoError(t, result.err)
				require.Zero(t, result.timeoutN)
				require.ErrorIs(t, result.timeoutErr, os.ErrDeadlineExceeded)
				require.NoError(t, result.retryErr)
			case <-time.After(scaleDuration(time.Second)):
				t.Fatal("frame-boundary handler did not finish")
			}
		})

		t.Run("mid-frame", func(t *testing.T) {
			const payloadSize = 64 << 10
			requestCtx, cancelRequest := context.WithCancel(context.Background())
			defer cancelRequest()
			headersReceived := make(chan struct{})
			var result struct {
				written  int
				writeErr error
				canceled bool
				err      error
			}
			handlerDone := make(chan struct{})
			mux := http.NewServeMux()
			mux.HandleFunc("/write-deadline-mid-frame", func(w http.ResponseWriter, r *http.Request) {
				defer func() {
					if result.err != nil {
						cancelRequest()
					}
					close(handlerDone)
				}()
				rc := http.NewResponseController(w)
				w.WriteHeader(http.StatusOK)
				if err := rc.Flush(); err != nil {
					result.err = fmt.Errorf("flush headers: %w", err)
					return
				}
				select {
				case <-headersReceived:
				case <-r.Context().Done():
					result.err = r.Context().Err()
					return
				}
				// Client keeps its 16 KiB stream receive window unread until handlerDone,
				// so writing a 64 KiB DATA frame accepts the header and prefix then blocks
				// deterministically mid-frame until the deadline expires.
				if err := rc.SetWriteDeadline(time.Now().Add(deadlineDelay)); err != nil {
					result.err = fmt.Errorf("set write deadline: %w", err)
					return
				}
				result.written, result.writeErr = w.Write(bytes.Repeat([]byte("a"), payloadSize))
				result.canceled = requestCtx.Err() != nil
			})
			mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, "ok")
			})
			var server *http3.Server
			port := startHTTPServer(t, mux, func(s *http3.Server) { server = s })
			cl := newHTTP3Client(t, func(tr *http3.Transport) {
				tr.QUICConfig = getQuicConfig(&quic.Config{
					MaxIdleTimeout:             10 * time.Second,
					InitialStreamReceiveWindow: 16 << 10,
					MaxStreamReceiveWindow:     16 << 10,
				})
			})
			var resp *http.Response
			t.Cleanup(func() {
				cancelRequest()
				if resp != nil {
					assert.NoError(t, resp.Body.Close(), "close mid-frame response body")
				}
				assert.NoError(t, cl.Transport.(*http3.Transport).Close(), "close mid-frame client")
				closeHTTPFixtureServer(t, server)
				select {
				case <-handlerDone:
					assert.NoError(t, result.err)
					reportHTTPDeadlineOutcome(t, "write deadline mid-frame response", result.writeErr, result.canceled)
				default: // handler admission is sealed, including setup failure
				}
			})

			req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, fmt.Sprintf("https://localhost:%d/write-deadline-mid-frame", port), nil)
			require.NoError(t, err)
			resp, err = cl.Do(req)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)

			expectedEnd := time.Now().Add(deadlineDelay)
			close(headersReceived)

			select {
			case <-handlerDone:
				require.NoError(t, result.err)
				require.ErrorIs(t, result.writeErr, os.ErrDeadlineExceeded)
				require.Less(t, result.written, payloadSize)
				require.True(t, time.Now().After(expectedEnd))
			case <-time.After(scaleDuration(2 * time.Second)):
				t.Fatal("mid-frame handler did not finish")
			}

			_, err = io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: scaleDuration(time.Second)})
			require.ErrorIs(t, err, &http3.Error{
				Remote:    true,
				ErrorCode: http3.ErrCodeRequestCanceled,
			})

			// The stream reset must leave the HTTP/3 connection usable for subsequent requests.
			followResp, err := cl.Get(fmt.Sprintf("https://localhost:%d/ok", port))
			require.NoError(t, err)
			defer followResp.Body.Close()
			followBody, err := io.ReadAll(&readerWithTimeout{Reader: followResp.Body, Timeout: scaleDuration(time.Second)})
			require.NoError(t, err)
			require.Equal(t, "ok", string(followBody))
		})

		t.Run("truncated frame FIN", func(t *testing.T) {
			ln, err := quic.Listen(newUDPConnLocalhost(t), http3.ConfigureTLSConfig(getTLSConfig()), getQuicConfig(nil))
			require.NoError(t, err)

			serverCtx, cancelServer := context.WithTimeout(t.Context(), scaleDuration(5*time.Second))
			serverDone := make(chan struct{})
			serverErr := make(chan error, 1)
			serverCloseCause := make(chan error, 1)
			go func() {
				defer close(serverDone)
				conn, err := ln.Accept(serverCtx)
				if err != nil {
					serverErr <- err
					return
				}
				// Open HTTP/3 control stream with empty SETTINGS frame: type 0x00, SETTINGS type 0x04, len 0x00.
				ctrl, err := conn.OpenUniStream()
				if err != nil {
					serverErr <- err
					return
				}
				if _, err := ctrl.Write([]byte{0x00, 0x04, 0x00}); err != nil {
					serverErr <- err
					return
				}
				str, err := conn.AcceptStream(serverCtx)
				if err != nil {
					serverErr <- err
					return
				}
				if _, err := io.ReadAll(str); err != nil {
					serverErr <- err
					return
				}
				// Send valid :status 200 HEADERS (RFC 9204 static index 25: 0x00, 0x00, 0xd9)
				// followed by a truncated DATA frame declaring 8 bytes with only "abc" before FIN.
				wire := []byte{
					0x01, 0x03, 0x00, 0x00, 0xd9,
					0x00, 0x08, 'a', 'b', 'c',
				}
				if _, err := str.Write(wire); err != nil {
					serverErr <- err
					return
				}
				if err := str.Close(); err != nil {
					serverErr <- err
					return
				}
				serverErr <- nil
				select {
				case <-conn.Context().Done():
					serverCloseCause <- context.Cause(conn.Context())
				case <-serverCtx.Done():
					serverCloseCause <- serverCtx.Err()
				}
			}()
			t.Cleanup(func() {
				cancelServer()
				assert.NoError(t, ln.Close(), "close raw QUIC listener")
				<-serverDone
			})

			cl := newHTTP3Client(t)
			port := ln.Addr().(*net.UDPAddr).Port
			resp, err := cl.Get(fmt.Sprintf("https://localhost:%d/truncated", port))
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode)

			got, err := io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: scaleDuration(time.Second)})
			require.Equal(t, "abc", string(got))
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)

			require.NoError(t, <-serverErr)
			require.ErrorIs(t, <-serverCloseCause, &quic.ApplicationError{
				Remote:    true,
				ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeFrameError),
			})
		})

		for _, recoverInHandler := range []bool{false, true} {
			name := "unrecovered small buffer"
			if recoverInHandler {
				name = "recovered small buffer"
			}
			t.Run(name, func(t *testing.T) {
				var onDataFrame atomic.Pointer[func()]
				recorder := &dataFrameHookRecorder{onDataFrame: &onDataFrame}
				requestCtx, cancelRequest := context.WithCancel(context.Background())
				defer cancelRequest()
				headersReceived := make(chan struct{})
				handlerDone := make(chan struct{})
				var result struct {
					writeN   int
					writeErr error
					flushErr error
					retryErr error
					err      error
				}
				mux := http.NewServeMux()
				mux.HandleFunc("/small-buf", func(w http.ResponseWriter, r *http.Request) {
					defer func() {
						if result.err != nil {
							cancelRequest()
						}
						close(handlerDone)
					}()
					rc := http.NewResponseController(w)
					result.writeN, result.writeErr = io.WriteString(w, "foobar")
					if result.writeErr != nil {
						return
					}
					// Expire the real stream write deadline right after final HEADERS are written
					// (with no Content-Length) and immediately before byte 0 of the DATA header.
					hook := func() {
						if err := rc.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
							result.err = fmt.Errorf("set write deadline before DATA frame: %w", err)
						}
					}
					onDataFrame.Store(&hook)
					result.flushErr = rc.Flush()
					onDataFrame.Store(nil)

					select {
					case <-headersReceived:
					case <-r.Context().Done():
						result.err = r.Context().Err()
						return
					}
					if recoverInHandler {
						if err := rc.SetWriteDeadline(time.Time{}); err != nil {
							result.err = fmt.Errorf("clear write deadline: %w", err)
							return
						}
						result.retryErr = rc.Flush()
					}
				})
				mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, "ok")
				})

				var server *http3.Server
				port := startHTTPServer(t, mux, func(s *http3.Server) {
					server = s
					prevTracer := s.QUICConfig.Tracer
					s.QUICConfig.Tracer = func(ctx context.Context, isClient bool, connID quic.ConnectionID) qlogwriter.Trace {
						hookTrace := &dataFrameHookTrace{recorder: recorder}
						if prevTracer != nil {
							if prev := prevTracer(ctx, isClient, connID); prev != nil {
								return &multiplexedTrace{Traces: []qlogwriter.Trace{prev, hookTrace}}
							}
						}
						return hookTrace
					}
				})
				cl := newHTTP3Client(t)
				var resp *http.Response
				t.Cleanup(func() {
					cancelRequest()
					if resp != nil {
						assert.NoError(t, resp.Body.Close(), "close small-buffer response body")
					}
					assert.NoError(t, cl.Transport.(*http3.Transport).Close(), "close small-buffer client")
					closeHTTPFixtureServer(t, server)
				})

				req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, fmt.Sprintf("https://localhost:%d/small-buf", port), nil)
				require.NoError(t, err)
				resp, err = cl.Do(req)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, resp.StatusCode)
				require.Equal(t, int64(-1), resp.ContentLength)
				require.Empty(t, resp.Header.Get("Content-Length"))
				close(headersReceived)

				body, readErr := io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: scaleDuration(time.Second)})
				select {
				case <-handlerDone:
					require.NoError(t, result.err)
					require.NoError(t, result.writeErr)
					require.Equal(t, 6, result.writeN)
					require.ErrorIs(t, result.flushErr, os.ErrDeadlineExceeded)
					require.NoError(t, result.retryErr)
				case <-time.After(scaleDuration(2 * time.Second)):
					t.Fatal("small-buffer handler did not finish")
				}

				if recoverInHandler {
					require.NoError(t, readErr)
					require.Equal(t, "foobar", string(body))
					n, eofErr := resp.Body.Read(make([]byte, 1))
					require.Zero(t, n)
					require.ErrorIs(t, eofErr, io.EOF)
				} else {
					require.ErrorIs(t, readErr, &http3.Error{
						Remote:    true,
						ErrorCode: http3.ErrCodeRequestCanceled,
					})
				}

				// The connection must remain usable for subsequent requests.
				followResp, err := cl.Get(fmt.Sprintf("https://localhost:%d/ok", port))
				require.NoError(t, err)
				defer followResp.Body.Close()
				followBody, err := io.ReadAll(&readerWithTimeout{Reader: followResp.Body, Timeout: scaleDuration(time.Second)})
				require.NoError(t, err)
				require.Equal(t, "ok", string(followBody))
			})
		}

		t.Run("unrecovered pending trailers", func(t *testing.T) {
			requestCtx, cancelRequest := context.WithCancel(context.Background())
			defer cancelRequest()
			bodyRead := make(chan struct{})
			handlerDone := make(chan struct{})
			var handlerErr error
			mux := http.NewServeMux()
			mux.HandleFunc("/trailers", func(w http.ResponseWriter, r *http.Request) {
				defer func() {
					if handlerErr != nil {
						cancelRequest()
					}
					close(handlerDone)
				}()
				rc := http.NewResponseController(w)
				w.Header().Set("Trailer", "X-Result")
				if _, err := io.WriteString(w, "foobar"); err != nil {
					handlerErr = fmt.Errorf("write body: %w", err)
					return
				}
				if err := rc.Flush(); err != nil {
					handlerErr = fmt.Errorf("flush body: %w", err)
					return
				}
				select {
				case <-bodyRead:
				case <-r.Context().Done():
					handlerErr = r.Context().Err()
					return
				}
				w.Header().Set("X-Result", "done")
				if err := rc.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
					handlerErr = fmt.Errorf("set trailer deadline: %w", err)
				}
			})
			mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, "ok")
			})

			var server *http3.Server
			port := startHTTPServer(t, mux, func(s *http3.Server) { server = s })
			cl := newHTTP3Client(t)
			var resp *http.Response
			t.Cleanup(func() {
				cancelRequest()
				if resp != nil {
					assert.NoError(t, resp.Body.Close(), "close trailer-deadline response body")
				}
				assert.NoError(t, cl.Transport.(*http3.Transport).Close(), "close trailer-deadline client")
				closeHTTPFixtureServer(t, server)
			})

			req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, fmt.Sprintf("https://localhost:%d/trailers", port), nil)
			require.NoError(t, err)
			resp, err = cl.Do(req)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)

			prefix := make([]byte, 6)
			_, err = io.ReadFull(&readerWithTimeout{Reader: resp.Body, Timeout: scaleDuration(time.Second)}, prefix)
			require.NoError(t, err)
			require.Equal(t, "foobar", string(prefix))
			close(bodyRead)

			_, err = io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: scaleDuration(time.Second)})
			require.ErrorIs(t, err, &http3.Error{
				Remote:    true,
				ErrorCode: http3.ErrCodeRequestCanceled,
			})

			select {
			case <-handlerDone:
				require.NoError(t, handlerErr)
			case <-time.After(scaleDuration(2 * time.Second)):
				t.Fatal("trailer-deadline handler did not finish")
			}

			followResp, err := cl.Get(fmt.Sprintf("https://localhost:%d/ok", port))
			require.NoError(t, err)
			defer followResp.Body.Close()
			followBody, err := io.ReadAll(&readerWithTimeout{Reader: followResp.Body, Timeout: scaleDuration(time.Second)})
			require.NoError(t, err)
			require.Equal(t, "ok", string(followBody))
		})

		for _, recoverInHandler := range []bool{false, true} {
			name := "unrecovered pending trailers with nil announced and prefixed value"
			if recoverInHandler {
				name = "recovered merged announced and prefixed trailers"
			}
			t.Run(name, func(t *testing.T) {
				requestCtx, cancelRequest := context.WithCancel(context.Background())
				defer cancelRequest()
				bodyRead := make(chan struct{})
				handlerDone := make(chan struct{})
				var handlerErr error
				mux := http.NewServeMux()
				mux.HandleFunc("/merged-trailers", func(w http.ResponseWriter, r *http.Request) {
					defer func() {
						if handlerErr != nil {
							cancelRequest()
						}
						close(handlerDone)
					}()
					rc := http.NewResponseController(w)
					w.Header().Set("Trailer", "X-Result")
					w.Header()["X-Result"] = nil
					if _, err := io.WriteString(w, "foobar"); err != nil {
						handlerErr = fmt.Errorf("write body: %w", err)
						return
					}
					if err := rc.Flush(); err != nil {
						handlerErr = fmt.Errorf("flush body: %w", err)
						return
					}
					select {
					case <-bodyRead:
					case <-r.Context().Done():
						handlerErr = r.Context().Err()
						return
					}
					if err := rc.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
						handlerErr = fmt.Errorf("set trailer deadline: %w", err)
						return
					}
					if recoverInHandler {
						if err := rc.SetWriteDeadline(time.Time{}); err != nil {
							handlerErr = fmt.Errorf("clear trailer deadline: %w", err)
							return
						}
						w.Header().Add("X-Result", "announced")
						w.Header().Add(http.TrailerPrefix+"X-Result", "prefixed")
					} else {
						w.Header().Set(http.TrailerPrefix+"X-Result", "done")
					}
				})
				mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, "ok")
				})

				var server *http3.Server
				port := startHTTPServer(t, mux, func(s *http3.Server) { server = s })
				cl := newHTTP3Client(t)
				var resp *http.Response
				t.Cleanup(func() {
					cancelRequest()
					if resp != nil {
						assert.NoError(t, resp.Body.Close(), "close merged-trailer response body")
					}
					assert.NoError(t, cl.Transport.(*http3.Transport).Close(), "close merged-trailer client")
					closeHTTPFixtureServer(t, server)
				})

				req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, fmt.Sprintf("https://localhost:%d/merged-trailers", port), nil)
				require.NoError(t, err)
				resp, err = cl.Do(req)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, resp.StatusCode)

				prefix := make([]byte, 6)
				_, err = io.ReadFull(&readerWithTimeout{Reader: resp.Body, Timeout: scaleDuration(time.Second)}, prefix)
				require.NoError(t, err)
				require.Equal(t, "foobar", string(prefix))
				close(bodyRead)

				rest, readErr := io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: scaleDuration(time.Second)})
				select {
				case <-handlerDone:
					require.NoError(t, handlerErr)
				case <-time.After(scaleDuration(2 * time.Second)):
					t.Fatal("merged-trailer handler did not finish")
				}

				if recoverInHandler {
					require.NoError(t, readErr)
					require.Empty(t, rest)
					n, eofErr := resp.Body.Read(make([]byte, 1))
					require.Zero(t, n)
					require.ErrorIs(t, eofErr, io.EOF)
					require.Equal(t, []string{"announced", "prefixed"}, resp.Trailer.Values("X-Result"))
				} else {
					require.ErrorIs(t, readErr, &http3.Error{
						Remote:    true,
						ErrorCode: http3.ErrCodeRequestCanceled,
					})
				}

				followResp, err := cl.Get(fmt.Sprintf("https://localhost:%d/ok", port))
				require.NoError(t, err)
				defer followResp.Body.Close()
				followBody, err := io.ReadAll(&readerWithTimeout{Reader: followResp.Body, Timeout: scaleDuration(time.Second)})
				require.NoError(t, err)
				require.Equal(t, "ok", string(followBody))
			})
		}
	})
}

type dataFrameHookTrace struct {
	recorder qlogwriter.Recorder
}

func (t *dataFrameHookTrace) SupportsSchemas(string) bool      { return true }
func (t *dataFrameHookTrace) AddProducer() qlogwriter.Recorder { return t.recorder }

type dataFrameHookRecorder struct {
	onDataFrame *atomic.Pointer[func()]
}

func (r *dataFrameHookRecorder) RecordEvent(ev qlogwriter.Event) {
	fc, ok := ev.(qlog.FrameCreated)
	if !ok {
		return
	}
	if _, ok := fc.Frame.Frame.(qlog.DataFrame); !ok {
		return
	}
	if fn := r.onDataFrame.Swap(nil); fn != nil {
		(*fn)()
	}
}

func (r *dataFrameHookRecorder) Close() error { return nil }

func TestHTTPServeQUICConn(t *testing.T) {
	tlsConf := getTLSConfig()
	tlsConf.NextProtos = []string{http3.NextProtoH3}
	ln, err := quic.Listen(newUDPConnLocalhost(t), tlsConf, getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "Hello, World!\n")
	})
	server := &http3.Server{
		TLSConfig:  tlsConf,
		QUICConfig: getQuicConfig(nil),
		Handler:    mux,
	}
	errChan := make(chan error, 1)
	go func() {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			errChan <- fmt.Errorf("failed to accept QUIC connection: %w", err)
			return
		}
		errChan <- server.ServeQUICConn(conn) // returns once the client closes
	}()

	cl := newHTTP3Client(t)
	resp, err := cl.Get(fmt.Sprintf("https://localhost:%d/hello", ln.Addr().(*net.UDPAddr).Port))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	require.NoError(t, cl.Transport.(io.Closer).Close())
	select {
	case err := <-errChan:
		require.ErrorIs(t, err, &http3.Error{ErrorCode: 0, Remote: true})
		require.ErrorContains(t, err, "accepting stream failed")
	case <-time.After(time.Second):
		t.Fatal("server didn't shut down")
	}
}

func TestHTTPContextFromQUIC(t *testing.T) {
	requestCtx, cancelRequest := context.WithCancel(context.Background())
	defer cancelRequest()
	acceptCtx, cancelAccept := context.WithCancel(context.Background())
	defer cancelAccept()
	conn := newUDPConnLocalhost(t)
	tr := &quic.Transport{
		Conn: conn,
		ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
			return context.WithValue(ctx, "foo", "bar"), nil
		},
	}
	t.Cleanup(func() { assert.NoError(t, tr.Close(), "close context transport") })
	tlsConf := getTLSConfig()
	tlsConf.NextProtos = []string{http3.NextProtoH3}
	ln, err := tr.Listen(tlsConf, getQuicConfig(nil))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, ln.Close(), "close context listener") })

	mux := http.NewServeMux()
	var requestContext context.Context
	handlerDone := make(chan struct{})
	mux.HandleFunc("/quic-conn-context", func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		requestContext = r.Context()
	})

	server := &http3.Server{Handler: mux}
	cl := newHTTP3Client(t)
	var resp *http.Response
	accepted := make(chan *quic.Conn, 1)
	workerDone := make(chan struct{})
	var workerErr error
	var stopping atomic.Bool
	var closingAccepted atomic.Bool
	t.Cleanup(func() {
		stopping.Store(true)
		cancelRequest()
		cancelAccept()
		if resp != nil {
			assert.NoError(t, resp.Body.Close(), "close context response body")
		}
		assert.NoError(t, cl.Transport.(*http3.Transport).Close(), "close context client")
		assert.NoError(t, ln.Close(), "close context listener")
		select {
		case c := <-accepted:
			if c != nil {
				// ServeQUICConn leaves ownership of this connection with us.
				closingAccepted.Store(true)
				assert.NoError(t, c.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), ""), "close accepted context connection")
			}
		case <-time.After(time.Second):
			t.Error("context accept did not finish")
		}
		assert.NoError(t, tr.Close(), "close context transport")
		closeHTTPFixtureServer(t, server)
		select {
		case <-workerDone:
			assert.NoError(t, workerErr)
		case <-time.After(time.Second):
			t.Error("context accept/serve worker did not finish")
		}
	})
	go func() {
		defer close(workerDone)
		c, err := ln.Accept(acceptCtx)
		accepted <- c
		if err != nil {
			if !stopping.Load() || (!errors.Is(err, context.Canceled) && !errors.Is(err, quic.ErrServerClosed)) {
				workerErr = fmt.Errorf("accept context connection: %w", err)
				cancelRequest()
			}
			return
		}
		err = server.ServeQUICConn(c)
		// Immediate server closure and the client's ordinary transport-close
		// code are expected only after this fixture has initiated teardown. The
		// explicit local close can also race control-stream setup after acceptance,
		// which still returns a raw QUIC error. Stream acceptance returns HTTP/3 errors.
		appErr, isAppErr := errors.AsType[*quic.ApplicationError](err)
		expectedConnectionClose := isAppErr && ((appErr.Remote && appErr.ErrorCode == 0) ||
			(closingAccepted.Load() && !appErr.Remote && appErr.ErrorCode == quic.ApplicationErrorCode(http3.ErrCodeNoError)))
		expectedConnectionClose = expectedConnectionClose || errors.Is(err, &http3.Error{Remote: true, ErrorCode: 0}) ||
			(closingAccepted.Load() && errors.Is(err, &http3.Error{ErrorCode: http3.ErrCodeNoError}))
		expected := stopping.Load() && (errors.Is(err, http.ErrServerClosed) || expectedConnectionClose)
		if err != nil && !expected {
			workerErr = fmt.Errorf("serve context connection: %w", err)
			cancelRequest()
		}
	}()

	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, fmt.Sprintf("https://localhost:%d/quic-conn-context", conn.LocalAddr().(*net.UDPAddr).Port), nil)
	require.NoError(t, err)
	resp, err = cl.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	select {
	case <-handlerDone:
		v, ok := requestContext.Value("foo").(string)
		require.True(t, ok)
		require.Equal(t, "bar", v)
	case <-time.After(time.Second):
		t.Fatal("context handler did not finish")
	}
}

func TestHTTPConnContext(t *testing.T) {
	mux := http.NewServeMux()
	requestCtxChan := make(chan context.Context, 1)
	mux.HandleFunc("/context", func(w http.ResponseWriter, r *http.Request) {
		requestCtxChan <- r.Context()
	})

	var server *http3.Server
	connCtxChan := make(chan context.Context, 1)
	port := startHTTPServer(t,
		mux,
		func(s *http3.Server) { server = s },
		func(s *http3.Server) {
			s.ConnContext = func(ctx context.Context, c *quic.Conn) context.Context {
				connCtxChan <- ctx
				ctx = context.WithValue(ctx, "foo", "bar")
				return ctx
			}
		},
	)

	resp, err := newHTTP3Client(t).Get(fmt.Sprintf("https://localhost:%d/context", port))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	select {
	case ctx := <-connCtxChan:
		serv, ok := ctx.Value(http3.ServerContextKey).(*http3.Server)
		require.True(t, ok)
		require.Equal(t, server, serv)
	default:
		t.Fatal("handler was not called")
	}

	select {
	case ctx := <-requestCtxChan:
		v, ok := ctx.Value("foo").(string)
		require.True(t, ok)
		require.Equal(t, "bar", v)

		serv, ok := ctx.Value(http3.ServerContextKey).(*http3.Server)
		require.True(t, ok)
		require.Equal(t, server, serv)
	default:
		t.Fatal("handler was not called")
	}
}

func TestHTTPRemoteAddrContextKey(t *testing.T) {
	ctxChan := make(chan context.Context, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/remote-addr", func(w http.ResponseWriter, r *http.Request) {
		ctxChan <- r.Context()
	})

	port := startHTTPServer(t, mux)

	resp, err := newHTTP3Client(t).Get(fmt.Sprintf("https://localhost:%d/remote-addr", port))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	select {
	case ctx := <-ctxChan:
		_, ok := ctx.Value(http3.RemoteAddrContextKey).(net.Addr)
		require.True(t, ok)
		require.Equal(t, "127.0.0.1", ctx.Value(http3.RemoteAddrContextKey).(*net.UDPAddr).IP.String())
	default:
		t.Fatal("handler was not called")
	}
}

func TestHTTPStreamedRequests(t *testing.T) {
	errChan := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/echoline", func(w http.ResponseWriter, r *http.Request) {
		defer close(errChan)
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		reader := bufio.NewReader(r.Body)
		for {
			msg, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if _, err := io.WriteString(w, msg); err != nil {
				errChan <- err
				return
			}
			w.(http.Flusher).Flush()
		}
	})

	port := startHTTPServer(t, mux)

	r, w := io.Pipe()
	req, err := http.NewRequest(http.MethodPut, fmt.Sprintf("https://localhost:%d/echoline", port), r)
	require.NoError(t, err)
	client := newHTTP3Client(t)
	rsp, err := client.Do(req)
	require.NoError(t, err)
	require.Equal(t, 200, rsp.StatusCode)

	reader := bufio.NewReader(rsp.Body)
	for i := range 5 {
		msg := fmt.Sprintf("Hello world, %d!\n", i)
		fmt.Fprint(w, msg)
		msgRcvd, err := reader.ReadString('\n')
		require.NoError(t, err)
		require.Equal(t, msg, msgRcvd)
	}
	require.NoError(t, req.Body.Close())

	select {
	case err := <-errChan:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("handler did not complete")
	}
}

func TestHTTP1xxResponse(t *testing.T) {
	header1 := "</style.css>; rel=preload; as=style"
	header2 := "</script.js>; rel=preload; as=script"
	data := "1xx-test-data"
	mux := http.NewServeMux()
	mux.HandleFunc("/103-early-data", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Link", header1)
		w.Header().Add("Link", header2)
		w.WriteHeader(http.StatusEarlyHints)
		io.WriteString(w, data)
		w.WriteHeader(http.StatusOK)
	})

	port := startHTTPServer(t, mux)

	var (
		cnt    int
		status int
		hdr    textproto.MIMEHeader
	)
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
			hdr = header
			status = code
			cnt++
			return nil
		},
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://localhost:%d/103-early-data", port), nil)
	require.NoError(t, err)
	resp, err := newHTTP3Client(t).Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, data, string(body))
	require.Equal(t, http.StatusEarlyHints, status)
	require.Equal(t, []string{header1, header2}, hdr.Values("Link"))
	require.Equal(t, 1, cnt)
	require.Equal(t, []string{header1, header2}, resp.Header.Values("Link"))
	require.NoError(t, resp.Body.Close())
}

func TestHTTP101FollowedByFinalResponse(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/101-switch-protocols", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("foo", "bar")
		w.WriteHeader(http.StatusSwitchingProtocols)
		w.WriteHeader(http.StatusOK)
	})

	port := startHTTPServer(t, mux)

	var (
		cnt    int
		status int
	)
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
			status = code
			cnt++
			return nil
		},
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://localhost:%d/101-switch-protocols", port), nil)
	require.NoError(t, err)
	resp, err := newHTTP3Client(t).Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "bar", resp.Header.Get("Foo"))
	require.Equal(t, http.StatusSwitchingProtocols, status)
	require.Equal(t, 1, cnt)
	require.NoError(t, resp.Body.Close())
}

func TestHTTPStreamer(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/httpstreamer", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)

		str := w.(http3.HTTPStreamer).HTTPStream()
		str.Write([]byte("foobar"))

		// Do this in a Go routine, so that the handler returns early.
		// This way, we can also check that the HTTP/3 doesn't close the stream.
		go func() {
			defer str.Close()
			_, _ = io.Copy(str, str)
		}()
	})

	port := startHTTPServer(t, mux)

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://localhost:%d/httpstreamer", port), nil)
	require.NoError(t, err)
	tlsConf := getTLSClientConfigWithoutServerName()
	tlsConf.NextProtos = []string{http3.NextProtoH3}
	ctx := t.Context()
	conn, err := quic.Dial(ctx, newUDPConnLocalhost(t), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, tlsConf, getQuicConfig(nil))
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	tr := http3.Transport{}
	addDialCallback(t, &tr)
	cc := tr.NewClientConn(conn)
	str, err := cc.OpenRequestStream(ctx)
	require.NoError(t, err)
	require.NoError(t, str.SendRequestHeader(req))

	rsp, err := str.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, 200, rsp.StatusCode)

	b := make([]byte, 6)
	_, err = io.ReadFull(str, b)
	require.NoError(t, err)
	require.Equal(t, []byte("foobar"), b)

	_, err = str.Write(PRData)
	require.NoError(t, err)
	require.NoError(t, str.Close())
	repl, err := io.ReadAll(str)
	require.NoError(t, err)
	require.Equal(t, PRData, repl)
}

type blackHoleConn struct {
	net.PacketConn
	block atomic.Bool
	close chan struct{}
}

func (c *blackHoleConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	return c.PacketConn.WriteTo(b, addr)
}

func (c *blackHoleConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if c.block.Load() {
		<-c.close
		return 0, nil, errors.New("blocked")
	}
	n, _, err := c.PacketConn.ReadFrom(b)
	if c.block.Load() {
		<-c.close
		return 0, nil, errors.New("blocked")
	}
	return n, nil, err
}

func (c *blackHoleConn) Close() error {
	close(c.close)
	return c.PacketConn.Close()
}

func (c *blackHoleConn) StartBlocking() { c.block.Store(true) }

func TestHTTPRequestRetryAfterIdleTimeout(t *testing.T) {
	t.Run("only cached conn", func(t *testing.T) {
		testHTTPRequestRetryAfterIdleTimeout(t, true)
	})
	t.Run("allow re-dialing", func(t *testing.T) {
		testHTTPRequestRetryAfterIdleTimeout(t, false)
	})
}

func testHTTPRequestRetryAfterIdleTimeout(t *testing.T, onlyCachedConn bool) {
	t.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")

	mux := http.NewServeMux()
	mux.HandleFunc("/remote-addr", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.RemoteAddr)
	})
	port := startHTTPServer(t, mux, func(s *http3.Server) {})

	firstConn := &blackHoleConn{PacketConn: newUDPConnLocalhost(t), close: make(chan struct{})}
	secondConn := newUDPConnLocalhost(t)
	conns := []net.PacketConn{firstConn, secondConn}
	require.NotEqual(t, firstConn.LocalAddr().String(), secondConn.LocalAddr().String())

	idleTimeout := scaleDuration(10 * time.Millisecond)
	connChan := make(chan *quic.Conn, 2)
	tr := &http3.Transport{
		TLSClientConfig: getTLSClientConfigWithoutServerName(),
		QUICConfig:      getQuicConfig(&quic.Config{MaxIdleTimeout: idleTimeout}),
		Dial: func(ctx context.Context, a string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			conn := conns[0]
			conns = conns[1:]
			addr, err := net.ResolveUDPAddr("udp", a)
			if err != nil {
				return nil, err
			}
			c, err := quic.DialEarly(ctx, conn, addr, tlsCfg, cfg)
			if err != nil {
				return nil, err
			}
			connChan <- c
			return c, nil
		},
		DisableCompression: true,
	}
	t.Cleanup(func() { tr.Close() })

	var headersCount int
	req, err := http.NewRequestWithContext(
		httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			WroteHeaders: func() { headersCount++ },
		}),
		http.MethodGet,
		fmt.Sprintf("https://127.0.0.1:%d/remote-addr", port),
		// Add a body (wrappped so that http.NewRequest doesn't set the GetBody callback),
		// to make it impossible to retry this request.
		// This tests that the detection logic works properly:
		// If the request fails before the stream can be opened, it is always safe to retry.
		io.LimitReader(strings.NewReader("foobar"), 1000),
	)
	require.NoError(t, err)

	resp, err := tr.RoundTripOpt(req, http3.RoundTripOpt{})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, firstConn.LocalAddr().String(), string(body))

	firstConn.StartBlocking()
	// wait for the connection to time out
	select {
	case c := <-connChan:
		select {
		case <-c.Context().Done():
		case <-time.After(time.Second):
			t.Fatal("connection did not time out")
		}
	case <-time.After(time.Second):
		t.Fatal("no connection was created")
	}

	// second request should succeed after re-dialing
	resp, err = tr.RoundTripOpt(req, http3.RoundTripOpt{OnlyCachedConn: onlyCachedConn})
	if onlyCachedConn {
		require.EqualError(t, err, "http3: no cached connection was available")
		require.Len(t, conns, 1) // no second dial attempt
		require.Equal(t, 1, headersCount)
		return
	}
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err = io.ReadAll(&readerWithTimeout{Reader: resp.Body, Timeout: 2 * time.Second})
	require.NoError(t, err)
	require.Equal(t, secondConn.LocalAddr().String(), string(body))

	require.Equal(t, 2, headersCount)
	require.Empty(t, conns) // make sure we dialed 2 connections
}

func TestHTTPRequestAfterGracefulShutdown(t *testing.T) {
	t.Run("Request.GetBody set", func(t *testing.T) {
		testHTTPRequestAfterGracefulShutdown(t, true)
	})
	t.Run("Request.GetBody not set", func(t *testing.T) {
		testHTTPRequestAfterGracefulShutdown(t, false)
	})
}

func testHTTPRequestAfterGracefulShutdown(t *testing.T, setGetBody bool) {
	t.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")

	ln, err := quic.ListenEarly(
		newUDPConnLocalhost(t),
		http3.ConfigureTLSConfig(getTLSConfig()),
		getQuicConfig(nil),
	)
	require.NoError(t, err)

	var inShutdown atomic.Bool
	proxy := quicproxy.Proxy{
		Conn:       newUDPConnLocalhost(t),
		ServerAddr: ln.Addr().(*net.UDPAddr),
		DelayPacket: func(_ quicproxy.Direction, _, _ net.Addr, data []byte) time.Duration {
			if inShutdown.Load() {
				return scaleDuration(10 * time.Millisecond)
			}
			return scaleDuration(2 * time.Millisecond)
		},
	}
	require.NoError(t, proxy.Start())
	defer proxy.Close()

	mux2 := http.NewServeMux()
	mux2.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		w.Write(data)
	})
	server2 := &http3.Server{Handler: mux2}

	done := make(chan struct{})
	defer close(done)
	server1 := &http3.Server{Handler: http.NewServeMux()}

	go server1.ServeListener(ln)

	tlsConf := getTLSClientConfigWithoutServerName()
	tlsConf.NextProtos = []string{http3.NextProtoH3}
	var dialCount int
	tr := &http3.Transport{
		TLSClientConfig: tlsConf,
		QUICConfig:      getQuicConfig(nil),
		Dial: func(ctx context.Context, a string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
			addr, err := net.ResolveUDPAddr("udp", a)
			if err != nil {
				return nil, err
			}
			dialCount++
			return quic.DialEarly(ctx, newUDPConnLocalhost(t), addr, tlsConf, conf)
		},
	}
	t.Cleanup(func() { tr.Close() })
	cl := &http.Client{Transport: tr}

	// first request to establish the connection
	resp, err := cl.Get(fmt.Sprintf("https://%s/", proxy.LocalAddr()))
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// If the body is a strings.Reader, http.NewRequest automatically sets the GetBody callback.
	// This can be prevented by using a different kind of reader, e.g. the io.LimitReader.
	var headersCount int
	req, err := http.NewRequestWithContext(
		httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			WroteHeaders: func() { headersCount++ },
		}),
		http.MethodGet,
		fmt.Sprintf("https://%s/echo", proxy.LocalAddr()),
		io.LimitReader(strings.NewReader("foobar"), 1000),
	)
	require.NoError(t, err)
	if setGetBody {
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("foobaz")), nil
		}
	} else {
		require.Nil(t, req.GetBody)
	}

	// By increasing the RTT, we make sure that the request is sent before the client receives the GOAWAY frame.
	inShutdown.Store(true)
	go server1.Shutdown(context.Background())
	go server2.ServeListener(ln)
	defer server2.Close()

	resp, err = cl.Do(req)
	if !setGetBody {
		require.ErrorContains(t, err, "after Request.Body was written; define Request.GetBody to avoid this error")
		require.Equal(t, 1, dialCount)
		require.Equal(t, 1, headersCount)
		return
	}
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "foobaz", string(body))
	require.Equal(t, 2, dialCount)
	require.Equal(t, 2, headersCount)
}
