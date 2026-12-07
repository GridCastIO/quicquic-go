package http3

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/quicvarint"
	"github.com/stretchr/testify/require"
)

func newLoopbackQUICListener(t *testing.T, enablePartialReset ...bool) (*quic.EarlyListener, *Transport, *atomic.Int32) {
	t.Helper()
	partialReset := len(enablePartialReset) > 0 && enablePartialReset[0]
	ln, err := quic.ListenEarly(newUDPConnLocalhost(t), getTLSConfig(), &quic.Config{
		InitialStreamReceiveWindow:       maxByteCount,
		InitialConnectionReceiveWindow:   maxByteCount,
		EnableStreamResetPartialDelivery: partialReset,
	})
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })

	var clientQUICCfg *quic.Config
	if partialReset {
		clientQUICCfg = &quic.Config{EnableStreamResetPartialDelivery: true}
	}
	var dials atomic.Int32
	tr := &Transport{
		TLSClientConfig: getTLSClientConfig(),
		QUICConfig:      clientQUICCfg,
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			dials.Add(1)
			return quic.DialEarly(ctx, newUDPConnLocalhost(t), ln.Addr(), tlsCfg, cfg)
		},
	}
	t.Cleanup(func() { tr.Close() })
	return ln, tr, &dials
}

func openServerControlStream(t *testing.T, conn *quic.Conn) *quic.SendStream {
	t.Helper()
	str, err := conn.OpenUniStream()
	require.NoError(t, err)
	b := quicvarint.Append(nil, streamTypeControlStream)
	b = (&settingsFrame{}).Append(b)
	_, err = str.Write(b)
	require.NoError(t, err)
	return str
}

func writeLoopbackResponse(t *testing.T, str *quic.Stream, status int, payload string) {
	t.Helper()
	wire := encodeResponse(t, status)
	if len(payload) > 0 {
		wire = append(wire, (&dataFrame{Length: uint64(len(payload))}).Append(nil)...)
		wire = append(wire, payload...)
	}
	_, err := str.Write(wire)
	require.NoError(t, err)
	require.NoError(t, str.Close())
}

func TestTransportRemoteStreamResetReusesConnection(t *testing.T) {
	for _, midHeaders := range []bool{false, true} {
		name := "before-headers"
		if midHeaders {
			name = "mid-headers"
		}
		t.Run(name, func(t *testing.T) {
			ln, tr, dials := newLoopbackQUICListener(t, midHeaders)
			url := "https://" + ln.Addr().String()

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			var attempts atomic.Int32
			req1Err := make(chan error, 1)
			go func() {
				_, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/reset", nil).WithContext(ctx))
				req1Err <- err
			}()

			serverConn, err := ln.Accept(ctx)
			require.NoError(t, err)
			t.Cleanup(func() { serverConn.CloseWithError(0, "") })
			openServerControlStream(t, serverConn)

			str1, err := serverConn.AcceptStream(ctx)
			require.NoError(t, err)
			require.NoError(t, str1.SetReadDeadline(time.Now().Add(time.Second)))
			decodeHeader(t, str1)
			attempts.Add(1)
			if midHeaders {
				// Deliver the 2-byte HEADERS frame prefix plus 1 payload byte reliably
				// before RESET_STREAM so ParseNext finishes both varints with nil error
				// and io.CopyN deterministically observes the stream reset.
				partial := append((&headersFrame{Length: 32}).Append(nil), 0x00)
				_, err = str1.Write(partial)
				require.NoError(t, err)
				str1.SetReliableBoundary()
			}
			str1.CancelWrite(quic.StreamErrorCode(ErrCodeInternalError))
			str1.CancelRead(quic.StreamErrorCode(ErrCodeInternalError))

			err = receiveExchange(t, req1Err)
			wantErr := &Error{ErrorCode: ErrCodeInternalError, Remote: true}
			require.ErrorIs(t, err, wantErr)
			if midHeaders {
				require.ErrorContains(t, err, "http3: failed to read response headers")
			} else {
				require.ErrorContains(t, err, "http3: parsing frame failed")
			}
			var gotErr *Error
			require.ErrorAs(t, err, &gotErr)
			require.Equal(t, wantErr, gotErr)
			_, private := errors.AsType[*errConnUnusable](err)
			require.False(t, private)
			require.EqualValues(t, 1, attempts.Load())
			require.EqualValues(t, 1, dials.Load())

			// Cached-only lookup must reuse the original connection.
			type response struct {
				rsp *http.Response
				err error
			}
			cachedRes := make(chan response, 1)
			go func() {
				rsp, err := tr.RoundTripOpt(
					httptest.NewRequest(http.MethodGet, url+"/cached", nil).WithContext(ctx),
					RoundTripOpt{OnlyCachedConn: true},
				)
				cachedRes <- response{rsp, err}
			}()

			str2, err := serverConn.AcceptStream(ctx)
			require.NoError(t, err)
			require.NoError(t, str2.SetReadDeadline(time.Now().Add(time.Second)))
			decodeHeader(t, str2)
			writeLoopbackResponse(t, str2, http.StatusOK, "cached-ok")

			res := receiveExchange(t, cachedRes)
			require.NoError(t, res.err)
			body, err := io.ReadAll(res.rsp.Body)
			require.NoError(t, err)
			require.NoError(t, res.rsp.Body.Close())
			require.Equal(t, http.StatusOK, res.rsp.StatusCode)
			require.Equal(t, "cached-ok", string(body))
			require.EqualValues(t, 1, dials.Load())

			// Ordinary request also reuses the original connection.
			ordinaryRes := make(chan response, 1)
			go func() {
				rsp, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/ordinary", nil).WithContext(ctx))
				ordinaryRes <- response{rsp, err}
			}()

			str3, err := serverConn.AcceptStream(ctx)
			require.NoError(t, err)
			require.NoError(t, str3.SetReadDeadline(time.Now().Add(time.Second)))
			decodeHeader(t, str3)
			writeLoopbackResponse(t, str3, http.StatusOK, "ordinary-ok")

			res = receiveExchange(t, ordinaryRes)
			require.NoError(t, res.err)
			body, err = io.ReadAll(res.rsp.Body)
			require.NoError(t, err)
			require.NoError(t, res.rsp.Body.Close())
			require.Equal(t, http.StatusOK, res.rsp.StatusCode)
			require.Equal(t, "ordinary-ok", string(body))
			require.EqualValues(t, 1, dials.Load())
		})
	}
}

func TestTransportRemoteStreamResetAfterGoAwayEvictsConnection(t *testing.T) {
	ln, tr, dials := newLoopbackQUICListener(t)
	url := "https://" + ln.Addr().String()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	type response struct {
		rsp *http.Response
		err error
	}
	// Start an active exchange to keep conn1 open after GOAWAY arrives.
	activeRes := make(chan response, 1)
	go func() {
		rsp, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/active", nil).WithContext(ctx))
		activeRes <- response{rsp, err}
	}()

	serverConn1, err := ln.Accept(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { serverConn1.CloseWithError(0, "") })
	ctrlStr := openServerControlStream(t, serverConn1)

	activeStr, err := serverConn1.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, activeStr.SetReadDeadline(time.Now().Add(time.Second)))
	decodeHeader(t, activeStr)
	_, err = activeStr.Write(encodeResponse(t, http.StatusOK))
	require.NoError(t, err)
	active := receiveExchange(t, activeRes)
	require.NoError(t, active.err)
	t.Cleanup(func() { active.rsp.Body.Close() })

	// Open a second request stream on conn1 before sending GOAWAY.
	resetErr := make(chan error, 1)
	go func() {
		_, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/reset", nil).WithContext(ctx))
		resetErr <- err
	}()
	resetStr, err := serverConn1.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, resetStr.SetReadDeadline(time.Now().Add(time.Second)))
	decodeHeader(t, resetStr)

	// Send GOAWAY and wait until the client's ClientConn records it.
	_, err = ctrlStr.Write((&goAwayFrame{StreamID: resetStr.StreamID() + 4}).Append(nil))
	require.NoError(t, err)
	entry := func() *roundTripperWithCount {
		tr.mutex.Lock()
		defer tr.mutex.Unlock()
		return tr.clients[ln.Addr().String()]
	}()
	require.NotNil(t, entry)
	cc := entry.clientConn.(*ClientConn)
	receiveExchange(t, cc.goAwayCtx.Done())
	// The QUIC connection itself is still open because activeStr is active.
	require.NoError(t, entry.conn.Context().Err())

	// Reset the second stream with H3_INTERNAL_ERROR while conn1 is draining.
	resetStr.CancelWrite(quic.StreamErrorCode(ErrCodeInternalError))
	resetStr.CancelRead(quic.StreamErrorCode(ErrCodeInternalError))
	require.ErrorIs(t, receiveExchange(t, resetErr), &Error{ErrorCode: ErrCodeInternalError, Remote: true})

	// Because conn1 received GOAWAY, it must have been evicted immediately rather
	// than lazily on a subsequent openRequestStream attempt.
	var gotCachedConn atomic.Bool
	cachedCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { gotCachedConn.Store(true) },
	})
	_, err = tr.RoundTripOpt(
		httptest.NewRequest(http.MethodGet, url+"/cached", nil).WithContext(cachedCtx),
		RoundTripOpt{OnlyCachedConn: true},
	)
	require.ErrorIs(t, err, ErrNoCachedConn)
	require.False(t, gotCachedConn.Load(), "draining connection should already be evicted from pool")

	// Next ordinary request dials a replacement connection and succeeds.
	nextRes := make(chan response, 1)
	go func() {
		rsp, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/next", nil).WithContext(ctx))
		nextRes <- response{rsp, err}
	}()
	serverConn2, err := ln.Accept(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { serverConn2.CloseWithError(0, "") })
	openServerControlStream(t, serverConn2)
	nextStr, err := serverConn2.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, nextStr.SetReadDeadline(time.Now().Add(time.Second)))
	decodeHeader(t, nextStr)
	writeLoopbackResponse(t, nextStr, http.StatusOK, "replacement-ok")

	next := receiveExchange(t, nextRes)
	require.NoError(t, next.err)
	body, err := io.ReadAll(next.rsp.Body)
	require.NoError(t, err)
	require.NoError(t, next.rsp.Body.Close())
	require.Equal(t, "replacement-ok", string(body))
	require.EqualValues(t, 2, dials.Load())
}

func TestTransportConnectionCloseInternalErrorEvictsAndReplaces(t *testing.T) {
	t.Run("mid-request", func(t *testing.T) {
		ln, tr, dials := newLoopbackQUICListener(t)
		url := "https://" + ln.Addr().String()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		req1Err := make(chan error, 1)
		go func() {
			_, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/conn-close", nil).WithContext(ctx))
			req1Err <- err
		}()

		serverConn1, err := ln.Accept(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { serverConn1.CloseWithError(0, "") })
		openServerControlStream(t, serverConn1)

		str1, err := serverConn1.AcceptStream(ctx)
		require.NoError(t, err)
		require.NoError(t, str1.SetReadDeadline(time.Now().Add(time.Second)))
		decodeHeader(t, str1)
		// Empty error message makes the public *http3.Error indistinguishable from a stream reset.
		require.NoError(t, serverConn1.CloseWithError(quic.ApplicationErrorCode(ErrCodeInternalError), ""))

		err = receiveExchange(t, req1Err)
		wantErr := &Error{ErrorCode: ErrCodeInternalError, Remote: true}
		require.ErrorIs(t, err, wantErr)
		var gotErr *Error
		require.ErrorAs(t, err, &gotErr)
		require.Equal(t, wantErr, gotErr)
		require.EqualValues(t, 1, dials.Load())

		// The closed connection must have been evicted immediately from the pool.
		var gotCachedConn atomic.Bool
		cachedCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(httptrace.GotConnInfo) { gotCachedConn.Store(true) },
		})
		_, err = tr.RoundTripOpt(
			httptest.NewRequest(http.MethodGet, url+"/cached", nil).WithContext(cachedCtx),
			RoundTripOpt{OnlyCachedConn: true},
		)
		require.ErrorIs(t, err, ErrNoCachedConn)
		require.False(t, gotCachedConn.Load(), "closed connection should already be evicted from pool")
		require.EqualValues(t, 1, dials.Load())

		// The next eligible request dials a replacement connection and succeeds.
		type response struct {
			rsp *http.Response
			err error
		}
		nextRes := make(chan response, 1)
		go func() {
			rsp, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/next", nil).WithContext(ctx))
			nextRes <- response{rsp, err}
		}()

		serverConn2, err := ln.Accept(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { serverConn2.CloseWithError(0, "") })
		openServerControlStream(t, serverConn2)

		str2, err := serverConn2.AcceptStream(ctx)
		require.NoError(t, err)
		require.NoError(t, str2.SetReadDeadline(time.Now().Add(time.Second)))
		decodeHeader(t, str2)
		writeLoopbackResponse(t, str2, http.StatusOK, "replaced")

		res := receiveExchange(t, nextRes)
		require.NoError(t, res.err)
		body, err := io.ReadAll(res.rsp.Body)
		require.NoError(t, err)
		require.NoError(t, res.rsp.Body.Close())
		require.Equal(t, "replaced", string(body))
		require.EqualValues(t, 2, dials.Load())
	})

	t.Run("before-stream-open", func(t *testing.T) {
		ln, tr, dials := newLoopbackQUICListener(t)
		url := "https://" + ln.Addr().String()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		type response struct {
			rsp *http.Response
			err error
		}
		// Establish and warm conn1.
		warmRes := make(chan response, 1)
		go func() {
			rsp, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/warm", nil).WithContext(ctx))
			warmRes <- response{rsp, err}
		}()
		serverConn1, err := ln.Accept(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { serverConn1.CloseWithError(0, "") })
		openServerControlStream(t, serverConn1)
		str1, err := serverConn1.AcceptStream(ctx)
		require.NoError(t, err)
		require.NoError(t, str1.SetReadDeadline(time.Now().Add(time.Second)))
		decodeHeader(t, str1)
		writeLoopbackResponse(t, str1, http.StatusOK, "warm")
		warm := receiveExchange(t, warmRes)
		require.NoError(t, warm.err)
		_, err = io.Copy(io.Discard, warm.rsp.Body)
		require.NoError(t, err)
		require.NoError(t, warm.rsp.Body.Close())

		entry := func() *roundTripperWithCount {
			tr.mutex.Lock()
			defer tr.mutex.Unlock()
			return tr.clients[ln.Addr().String()]
		}()
		require.NotNil(t, entry)

		// Server closes idle conn1 with H3_INTERNAL_ERROR before the next request opens a stream.
		require.NoError(t, serverConn1.CloseWithError(quic.ApplicationErrorCode(ErrCodeInternalError), ""))
		receiveExchange(t, entry.conn.Context().Done())

		nextRes := make(chan response, 1)
		go func() {
			rsp, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/retry", nil).WithContext(ctx))
			nextRes <- response{rsp, err}
		}()

		serverConn2, err := ln.Accept(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { serverConn2.CloseWithError(0, "") })
		openServerControlStream(t, serverConn2)
		str2, err := serverConn2.AcceptStream(ctx)
		require.NoError(t, err)
		require.NoError(t, str2.SetReadDeadline(time.Now().Add(time.Second)))
		decodeHeader(t, str2)
		writeLoopbackResponse(t, str2, http.StatusOK, "retried")

		res := receiveExchange(t, nextRes)
		require.NoError(t, res.err)
		body, err := io.ReadAll(res.rsp.Body)
		require.NoError(t, err)
		require.NoError(t, res.rsp.Body.Close())
		require.Equal(t, "retried", string(body))
		require.EqualValues(t, 2, dials.Load())
	})
}

func TestTransportConcurrentRequestRejectedReusesSingleReplacement(t *testing.T) {
	ln, tr, dials := newLoopbackQUICListener(t)
	url := "https://" + ln.Addr().String()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	type response struct {
		rsp *http.Response
		err error
	}
	res1Ch := make(chan response, 1)
	res2Ch := make(chan response, 1)

	go func() {
		rsp, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/req1", nil).WithContext(ctx))
		res1Ch <- response{rsp, err}
	}()

	serverConn1, err := ln.Accept(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { serverConn1.CloseWithError(0, "") })
	openServerControlStream(t, serverConn1)

	oldStr1, err := serverConn1.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, oldStr1.SetReadDeadline(time.Now().Add(time.Second)))
	decodeHeader(t, oldStr1)

	// Start req2 on the same pooled old connection.
	go func() {
		rsp, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/req2", nil).WithContext(ctx))
		res2Ch <- response{rsp, err}
	}()
	oldStr2, err := serverConn1.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, oldStr2.SetReadDeadline(time.Now().Add(time.Second)))
	decodeHeader(t, oldStr2)

	oldEntry := func() *roundTripperWithCount {
		tr.mutex.Lock()
		defer tr.mutex.Unlock()
		return tr.clients[ln.Addr().String()]
	}()
	require.NotNil(t, oldEntry)
	require.EqualValues(t, 1, dials.Load())

	// Reject req1 first while req2 remains active on the old connection.
	oldStr1.CancelWrite(quic.StreamErrorCode(ErrCodeRequestRejected))
	oldStr1.CancelRead(quic.StreamErrorCode(ErrCodeRequestRejected))

	// req1 dials the replacement connection and completes on it.
	serverConn2, err := ln.Accept(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { serverConn2.CloseWithError(0, "") })
	openServerControlStream(t, serverConn2)

	newStr1, err := serverConn2.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, newStr1.SetReadDeadline(time.Now().Add(time.Second)))
	decodeHeader(t, newStr1)
	writeLoopbackResponse(t, newStr1, http.StatusOK, "retry1")

	res1 := receiveExchange(t, res1Ch)
	require.NoError(t, res1.err)
	body1, err := io.ReadAll(res1.rsp.Body)
	require.NoError(t, err)
	require.NoError(t, res1.rsp.Body.Close())
	require.Equal(t, "retry1", string(body1))
	require.EqualValues(t, 2, dials.Load())

	// Old connection is retired but stays open while req2 still uses it.
	require.NoError(t, oldEntry.conn.Context().Err())

	// Reject req2 AFTER the replacement has already served req1's retry.
	oldStr2.CancelWrite(quic.StreamErrorCode(ErrCodeRequestRejected))
	oldStr2.CancelRead(quic.StreamErrorCode(ErrCodeRequestRejected))

	// req2 must reuse the existing replacement connection without a third dial.
	newStr2, err := serverConn2.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, newStr2.SetReadDeadline(time.Now().Add(time.Second)))
	decodeHeader(t, newStr2)
	writeLoopbackResponse(t, newStr2, http.StatusOK, "retry2")

	res2 := receiveExchange(t, res2Ch)
	require.NoError(t, res2.err)
	body2, err := io.ReadAll(res2.rsp.Body)
	require.NoError(t, err)
	require.NoError(t, res2.rsp.Body.Close())
	require.Equal(t, "retry2", string(body2))
	require.EqualValues(t, 2, dials.Load())

	// Once req2 releases the retired connection, it closes automatically.
	receiveExchange(t, oldEntry.conn.Context().Done())
	require.Zero(t, oldEntry.useCount.Load())
}

func TestTransportCloseWithCustomDialClosesRetiredAndReplacement(t *testing.T) {
	oldClient, oldServer := newConnPair(t)
	newClient, newServer := newConnPair(t)
	conns := make(chan *quic.Conn, 2)
	conns <- oldClient
	conns <- newClient
	var dials atomic.Int32
	tr := &Transport{
		Dial: func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
			dials.Add(1)
			return <-conns, nil
		},
	}
	t.Cleanup(func() { tr.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Keep an active exchange open on oldClient.
	activeReq := httptest.NewRequest(http.MethodGet, "https://example.com/active", nil).WithContext(ctx)
	activeRsp, _ := exchangeResponse(t, tr, oldServer, activeReq, encodeResponse(t, http.StatusOK))
	t.Cleanup(func() { activeRsp.Body.Close() })

	// Trigger retirement of oldClient and creation of pooled newClient via H3_REQUEST_REJECTED.
	type response struct {
		rsp *http.Response
		err error
	}
	retryRes := make(chan response, 1)
	go func() {
		rsp, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, "https://example.com/retry", nil).WithContext(ctx))
		retryRes <- response{rsp, err}
	}()

	oldRejectStr, err := oldServer.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, oldRejectStr.SetReadDeadline(time.Now().Add(time.Second)))
	decodeHeader(t, oldRejectStr)
	oldRejectStr.CancelWrite(quic.StreamErrorCode(ErrCodeRequestRejected))
	oldRejectStr.CancelRead(quic.StreamErrorCode(ErrCodeRequestRejected))

	newStr, err := newServer.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, newStr.SetReadDeadline(time.Now().Add(time.Second)))
	decodeHeader(t, newStr)
	writeLoopbackResponse(t, newStr, http.StatusOK, "replacement")

	res := receiveExchange(t, retryRes)
	require.NoError(t, res.err)
	body, err := io.ReadAll(res.rsp.Body)
	require.NoError(t, err)
	require.NoError(t, res.rsp.Body.Close())
	require.Equal(t, "replacement", string(body))
	require.EqualValues(t, 2, dials.Load())

	// Both the retired active connection and the pooled replacement are still open before Close.
	require.NoError(t, oldClient.Context().Err())
	require.NoError(t, newClient.Context().Err())

	// Transport.Close must close both the retired connection and the pooled replacement.
	require.NoError(t, tr.Close())
	receiveExchange(t, oldClient.Context().Done())
	receiveExchange(t, newClient.Context().Done())
}

func TestTransportSecondRequestRejectedPreservesLiveReplacement(t *testing.T) {
	t.Run("second-rejection-keeps-live-replacement", func(t *testing.T) {
		ln, tr, dials := newLoopbackQUICListener(t)
		url := "https://" + ln.Addr().String()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		var attempts atomic.Int32
		reqErr := make(chan error, 1)
		go func() {
			_, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/reject-twice", nil).WithContext(ctx))
			reqErr <- err
		}()

		// Attempt 1 on conn1 is rejected with H3_REQUEST_REJECTED.
		serverConn1, err := ln.Accept(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { serverConn1.CloseWithError(0, "") })
		openServerControlStream(t, serverConn1)

		str1, err := serverConn1.AcceptStream(ctx)
		require.NoError(t, err)
		require.NoError(t, str1.SetReadDeadline(time.Now().Add(time.Second)))
		decodeHeader(t, str1)
		attempts.Add(1)
		str1.CancelWrite(quic.StreamErrorCode(ErrCodeRequestRejected))
		str1.CancelRead(quic.StreamErrorCode(ErrCodeRequestRejected))

		// Attempt 2 on live replacement conn2 is also rejected with H3_REQUEST_REJECTED.
		serverConn2, err := ln.Accept(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { serverConn2.CloseWithError(0, "") })
		openServerControlStream(t, serverConn2)

		str2, err := serverConn2.AcceptStream(ctx)
		require.NoError(t, err)
		require.NoError(t, str2.SetReadDeadline(time.Now().Add(time.Second)))
		decodeHeader(t, str2)
		attempts.Add(1)
		str2.CancelWrite(quic.StreamErrorCode(ErrCodeRequestRejected))
		str2.CancelRead(quic.StreamErrorCode(ErrCodeRequestRejected))

		err = receiveExchange(t, reqErr)
		require.ErrorIs(t, err, &Error{ErrorCode: ErrCodeRequestRejected, Remote: true})
		require.EqualValues(t, 2, attempts.Load())
		require.EqualValues(t, 2, dials.Load())

		// The live replacement remains cached for a subsequent OnlyCachedConn request.
		type response struct {
			rsp *http.Response
			err error
		}
		cachedRes := make(chan response, 1)
		go func() {
			rsp, err := tr.RoundTripOpt(
				httptest.NewRequest(http.MethodGet, url+"/cached", nil).WithContext(ctx),
				RoundTripOpt{OnlyCachedConn: true},
			)
			cachedRes <- response{rsp, err}
		}()

		str3, err := serverConn2.AcceptStream(ctx)
		require.NoError(t, err)
		require.NoError(t, str3.SetReadDeadline(time.Now().Add(time.Second)))
		decodeHeader(t, str3)
		writeLoopbackResponse(t, str3, http.StatusOK, "replacement-cached")

		res := receiveExchange(t, cachedRes)
		require.NoError(t, res.err)
		body, err := io.ReadAll(res.rsp.Body)
		require.NoError(t, err)
		require.NoError(t, res.rsp.Body.Close())
		require.Equal(t, "replacement-cached", string(body))
		require.EqualValues(t, 2, dials.Load())
	})

	t.Run("retry-reset-on-draining-replacement-evicts", func(t *testing.T) {
		ln, tr, dials := newLoopbackQUICListener(t)
		url := "https://" + ln.Addr().String()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		reqErr := make(chan error, 1)
		go func() {
			_, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/retry-drain", nil).WithContext(ctx))
			reqErr <- err
		}()

		// Attempt 1 on conn1 is rejected with H3_REQUEST_REJECTED.
		serverConn1, err := ln.Accept(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { serverConn1.CloseWithError(0, "") })
		openServerControlStream(t, serverConn1)

		str1, err := serverConn1.AcceptStream(ctx)
		require.NoError(t, err)
		require.NoError(t, str1.SetReadDeadline(time.Now().Add(time.Second)))
		decodeHeader(t, str1)
		str1.CancelWrite(quic.StreamErrorCode(ErrCodeRequestRejected))
		str1.CancelRead(quic.StreamErrorCode(ErrCodeRequestRejected))

		// Attempt 2 lands on replacement conn2; start a sibling active exchange so conn2
		// stays open after GOAWAY, then deliver GOAWAY and reset the retry stream.
		serverConn2, err := ln.Accept(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { serverConn2.CloseWithError(0, "") })
		ctrl2 := openServerControlStream(t, serverConn2)

		retryStr, err := serverConn2.AcceptStream(ctx)
		require.NoError(t, err)
		require.NoError(t, retryStr.SetReadDeadline(time.Now().Add(time.Second)))
		decodeHeader(t, retryStr)

		type response struct {
			rsp *http.Response
			err error
		}
		activeRes := make(chan response, 1)
		go func() {
			rsp, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/active", nil).WithContext(ctx))
			activeRes <- response{rsp, err}
		}()
		activeStr, err := serverConn2.AcceptStream(ctx)
		require.NoError(t, err)
		require.NoError(t, activeStr.SetReadDeadline(time.Now().Add(time.Second)))
		decodeHeader(t, activeStr)
		_, err = activeStr.Write(encodeResponse(t, http.StatusOK))
		require.NoError(t, err)
		active := receiveExchange(t, activeRes)
		require.NoError(t, active.err)
		t.Cleanup(func() { active.rsp.Body.Close() })

		entry := func() *roundTripperWithCount {
			tr.mutex.Lock()
			defer tr.mutex.Unlock()
			return tr.clients[ln.Addr().String()]
		}()
		require.NotNil(t, entry)
		cc2 := entry.clientConn.(*ClientConn)

		_, err = ctrl2.Write((&goAwayFrame{StreamID: activeStr.StreamID() + 4}).Append(nil))
		require.NoError(t, err)
		receiveExchange(t, cc2.goAwayCtx.Done())

		retryStr.CancelWrite(quic.StreamErrorCode(ErrCodeInternalError))
		retryStr.CancelRead(quic.StreamErrorCode(ErrCodeInternalError))
		require.ErrorIs(t, receiveExchange(t, reqErr), &Error{ErrorCode: ErrCodeInternalError, Remote: true})
		require.EqualValues(t, 2, dials.Load())

		var gotCachedConn atomic.Bool
		cachedCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(httptrace.GotConnInfo) { gotCachedConn.Store(true) },
		})
		_, err = tr.RoundTripOpt(
			httptest.NewRequest(http.MethodGet, url+"/cached", nil).WithContext(cachedCtx),
			RoundTripOpt{OnlyCachedConn: true},
		)
		require.ErrorIs(t, err, ErrNoCachedConn)
		require.False(t, gotCachedConn.Load(), "draining replacement should already be evicted from pool")
	})
}

type blockingCloseBody struct {
	readEntered  chan struct{}
	closeEntered chan struct{}
	releaseClose chan struct{}
	readOnce     sync.Once
	closeOnce    sync.Once
}

func newBlockingCloseBody() *blockingCloseBody {
	return &blockingCloseBody{
		readEntered:  make(chan struct{}),
		closeEntered: make(chan struct{}),
		releaseClose: make(chan struct{}),
	}
}

func (b *blockingCloseBody) Read([]byte) (int, error) {
	b.readOnce.Do(func() { close(b.readEntered) })
	<-b.releaseClose
	return 0, io.EOF
}

func (b *blockingCloseBody) Close() error {
	b.closeOnce.Do(func() { close(b.closeEntered) })
	<-b.releaseClose
	return nil
}

func TestTransportRemoteStreamResetGoAwayDuringBodyCloseEvictsConnection(t *testing.T) {
	ln, tr, dials := newLoopbackQUICListener(t)
	url := "https://" + ln.Addr().String()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	type response struct {
		rsp *http.Response
		err error
	}
	// Keep another exchange active so conn1 stays open after GOAWAY.
	activeRes := make(chan response, 1)
	go func() {
		rsp, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url+"/active", nil).WithContext(ctx))
		activeRes <- response{rsp, err}
	}()

	serverConn, err := ln.Accept(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { serverConn.CloseWithError(0, "") })
	ctrlStr := openServerControlStream(t, serverConn)

	activeStr, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, activeStr.SetReadDeadline(time.Now().Add(time.Second)))
	decodeHeader(t, activeStr)
	_, err = activeStr.Write(encodeResponse(t, http.StatusOK))
	require.NoError(t, err)
	active := receiveExchange(t, activeRes)
	require.NoError(t, active.err)
	t.Cleanup(func() { active.rsp.Body.Close() })

	body := newBlockingCloseBody()
	var releaseOnce sync.Once
	releaseBody := func() { releaseOnce.Do(func() { close(body.releaseClose) }) }
	t.Cleanup(releaseBody)

	resetErr := make(chan error, 1)
	go func() {
		_, err := tr.RoundTrip(httptest.NewRequest(http.MethodPost, url+"/upload", body).WithContext(ctx))
		resetErr <- err
	}()

	resetStr, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, resetStr.SetReadDeadline(time.Now().Add(time.Second)))
	decodeHeader(t, resetStr)
	receiveExchange(t, body.readEntered)

	entry := func() *roundTripperWithCount {
		tr.mutex.Lock()
		defer tr.mutex.Unlock()
		return tr.clients[ln.Addr().String()]
	}()
	require.NotNil(t, entry)
	cc := entry.clientConn.(*ClientConn)

	// Reset the upload request stream with H3_INTERNAL_ERROR; roundTrip's defer blocks in Body.Close.
	resetStr.CancelWrite(quic.StreamErrorCode(ErrCodeInternalError))
	resetStr.CancelRead(quic.StreamErrorCode(ErrCodeInternalError))
	receiveExchange(t, body.closeEntered)

	// Deliver GOAWAY while Body.Close is still running, before releasing cleanup.
	_, err = ctrlStr.Write((&goAwayFrame{StreamID: resetStr.StreamID() + 4}).Append(nil))
	require.NoError(t, err)
	receiveExchange(t, cc.goAwayCtx.Done())
	require.NoError(t, entry.conn.Context().Err())

	releaseBody()

	require.ErrorIs(t, receiveExchange(t, resetErr), &Error{ErrorCode: ErrCodeInternalError, Remote: true})
	require.EqualValues(t, 1, dials.Load())

	// Usability must be evaluated after deferred cleanup, evicting the draining connection.
	var gotCachedConn atomic.Bool
	cachedCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { gotCachedConn.Store(true) },
	})
	_, err = tr.RoundTripOpt(
		httptest.NewRequest(http.MethodGet, url+"/cached", nil).WithContext(cachedCtx),
		RoundTripOpt{OnlyCachedConn: true},
	)
	require.ErrorIs(t, err, ErrNoCachedConn)
	require.False(t, gotCachedConn.Load(), "draining connection should already be evicted from pool")
}
