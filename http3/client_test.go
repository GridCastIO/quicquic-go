package http3

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/http3/qlog"
	"github.com/GridCastIO/quicquic-go/qlogwriter"
	"github.com/GridCastIO/quicquic-go/quicvarint"
	"github.com/GridCastIO/quicquic-go/testutils/events"
	"github.com/GridCastIO/quicquic-go/testutils/simnet"
	"github.com/quic-go/qpack"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestClientSettings(t *testing.T) {
	t.Run("enable datagrams", func(t *testing.T) {
		testClientSettings(t, true, nil)
	})
	t.Run("additional settings", func(t *testing.T) {
		testClientSettings(t, false, map[uint64]uint64{13: 37})
	})
}

func testClientSettings(t *testing.T, enableDatagrams bool, other map[uint64]uint64) {
	tr := &Transport{
		EnableDatagrams:    enableDatagrams,
		AdditionalSettings: other,
	}

	var eventRecorder events.Recorder
	clientConn, serverConn := newConnPair(t, withClientRecorder(&eventRecorder))
	tr.NewClientConn(clientConn)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptUniStream(ctx)
	require.NoError(t, err)

	str.SetReadDeadline(time.Now().Add(time.Second))
	typ, err := quicvarint.Read(quicvarint.NewReader(str))
	require.NoError(t, err)
	require.EqualValues(t, streamTypeControlStream, typ)
	fp := (&frameParser{r: str})
	f, err := fp.ParseNext(nil)
	require.NoError(t, err)
	require.IsType(t, &settingsFrame{}, f)
	settingsFrame := f.(*settingsFrame)
	require.Equal(t, settingsFrame.Datagram, enableDatagrams)
	require.Equal(t, settingsFrame.Other, other)

	var datagramValue *bool
	if enableDatagrams {
		datagramValue = new(true)
	}
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.FrameCreated{
				StreamID: str.StreamID(),
				Raw:      qlog.RawInfo{Length: 10},
				Frame: qlog.Frame{
					Frame: qlog.SettingsFrame{
						MaxFieldSectionSize: defaultMaxResponseHeaderBytes,
						Datagram:            datagramValue,
						Other:               other,
					},
				},
			},
		},
		filterQlogEventsForFrame(eventRecorder.Events(qlog.FrameCreated{}), qlog.SettingsFrame{}),
	)
}

// The enabled case observes a single datagram. Keep real QUIC and TLS but
// eliminate packet loss, since QUIC won't retransmit a lost datagram.
func newDatagramTestPair(t *testing.T, recorder qlogwriter.Recorder) (*quic.Conn, *quic.Conn) {
	t.Helper()
	router := &simnet.PerfectRouter{}
	newTransport := func(port int) *quic.Transport {
		socket := simnet.NewBlockingSimConn(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, router)
		tr := &quic.Transport{Conn: socket}
		t.Cleanup(func() {
			tr.Close()
			socket.Close()
		})
		return tr
	}
	ln, err := newTransport(9001).Listen(getTLSConfig(), &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(time.Second))
	defer cancel()
	client, err := newTransport(9002).Dial(ctx, ln.Addr(), getTLSClientConfig(), &quic.Config{
		EnableDatagrams: true,
		Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
			return &qlogTrace{recorder: recorder}
		},
	})
	require.NoError(t, err)
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	return client, server
}

func TestRequestStreamSendDatagramAfterSettings(t *testing.T) {
	for _, tc := range []struct {
		name   string
		local  bool
		peer   settingsFrame
		wantOK bool
	}{
		{name: "peer omitted", local: true},
		// Datagram: false omits the setting, so use Other to encode an explicit zero.
		{name: "peer disabled", local: true, peer: settingsFrame{Other: map[uint64]uint64{settingDatagram: 0}}},
		{name: "local disabled", peer: settingsFrame{Datagram: true}},
		{name: "both disabled"},
		{name: "both enabled", local: true, peer: settingsFrame{Datagram: true}, wantOK: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var recorder events.Recorder
			client, server := newDatagramTestPair(t, &recorder)
			require.True(t, client.ConnectionState().SupportsDatagrams.Remote)
			cc := (&Transport{EnableDatagrams: tc.local}).NewClientConn(client)
			ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(time.Second))
			defer cancel()
			str, err := cc.OpenRequestStream(ctx)
			require.NoError(t, err)

			ctrl, err := server.OpenUniStream()
			require.NoError(t, err)
			_, err = ctrl.Write(tc.peer.Append(quicvarint.Append(nil, streamTypeControlStream)))
			require.NoError(t, err)
			select {
			case <-cc.ReceivedSettings():
			case <-ctx.Done():
				t.Fatal("timeout waiting for SETTINGS")
			}
			require.Equal(t, tc.peer.Datagram, cc.Settings().EnableDatagrams)

			err = str.SendDatagram(nil)
			if !tc.wantOK {
				require.ErrorIs(t, err, errDatagramsNotNegotiated)
				require.Empty(t, recorder.Events(qlog.DatagramCreated{}))
				return
			}
			require.NoError(t, err)
			require.Len(t, recorder.Events(qlog.DatagramCreated{}), 1)
			data, err := server.ReceiveDatagram(ctx)
			require.NoError(t, err)
			require.Equal(t, []byte{0}, data) // Quarter Stream ID 0, empty payload
		})
	}
}

func encodeResponse(t *testing.T, status int) []byte {
	t.Helper()

	mockCtrl := gomock.NewController(t)
	buf := &bytes.Buffer{}
	rstr := NewMockDatagramStream(mockCtrl)
	rstr.EXPECT().StreamID().Return(quic.StreamID(42)).AnyTimes()
	rstr.EXPECT().Write(gomock.Any()).Do(buf.Write).AnyTimes()
	rw := newResponseWriter(newStream(rstr, nil, nil, func(io.Reader, *headersFrame, qlogwriter.Recorder) error { return nil }, nil), nil, false, nil)
	rw.WriteHeader(status)
	rw.Flush()
	return buf.Bytes()
}

func TestClientRequest(t *testing.T) {
	t.Run("GET", func(t *testing.T) {
		rsp := testClientRequest(t, false, http.MethodGet, encodeResponse(t, http.StatusTeapot))
		require.Equal(t, http.StatusTeapot, rsp.StatusCode)
		require.Equal(t, "HTTP/3.0", rsp.Proto)
		require.Equal(t, 3, rsp.ProtoMajor)
		require.NotNil(t, rsp.Request)
	})

	t.Run("GET 0-RTT", func(t *testing.T) {
		rsp := testClientRequest(t, true, http.MethodGet, encodeResponse(t, http.StatusOK))
		require.Equal(t, http.StatusOK, rsp.StatusCode)
	})

	t.Run("HEAD", func(t *testing.T) {
		rsp := testClientRequest(t, false, http.MethodHead, encodeResponse(t, http.StatusTeapot))
		require.Equal(t, http.StatusTeapot, rsp.StatusCode)
	})

	t.Run("HEAD 0-RTT", func(t *testing.T) {
		rsp := testClientRequest(t, true, http.MethodHead, encodeResponse(t, http.StatusOK))
		require.Equal(t, http.StatusOK, rsp.StatusCode)
	})
}

func testClientRequest(t *testing.T, use0RTT bool, method string, rspBytes []byte) *http.Response {
	clientConn, serverConn := newConnPair(t)

	reqMethod := method
	if use0RTT {
		switch method {
		case http.MethodGet:
			reqMethod = MethodGet0RTT
		case http.MethodHead:
			reqMethod = MethodHead0RTT
		}
	}
	req, err := http.NewRequest(reqMethod, "http://quic-go.net", nil)
	require.NoError(t, err)

	type result struct {
		rsp *http.Response
		err error
	}
	resultChan := make(chan result, 1)
	go func() {
		cc := (&Transport{}).NewClientConn(clientConn)
		rsp, err := cc.RoundTrip(req)
		resultChan <- result{rsp: rsp, err: err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	str.SetReadDeadline(time.Now().Add(time.Second))

	hfs := decodeHeader(t, str)
	require.Equal(t, []string{method}, hfs[":method"])

	_, err = str.Write(rspBytes)
	require.NoError(t, err)

	var res result
	select {
	case res = <-resultChan:
		require.NoError(t, res.err)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	// make sure the http.Request.Method value was not modified
	if use0RTT {
		switch reqMethod {
		case MethodGet0RTT:
			require.Equal(t, req.Method, MethodGet0RTT)
		case MethodHead0RTT:
			require.Equal(t, req.Method, MethodHead0RTT)
		}
	}
	return res.rsp
}

func TestClientInvalidHost(t *testing.T) {
	client, _ := newConnPair(t)
	cc := (&Transport{}).NewClientConn(client)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var writeErr error
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteHeaders: func() { t.Error("reported sending invalid headers") },
		WroteRequest: func(info httptrace.WroteRequestInfo) { writeErr = info.Err },
	})
	req := httptest.NewRequest(http.MethodGet, "https://example.com", nil).WithContext(ctx)
	req.Host = "foo@bar"
	resp, err := cc.RoundTrip(req)
	require.Nil(t, resp)
	require.EqualError(t, err, "http3: invalid Host header")
	require.ErrorIs(t, err, writeErr)
	require.False(t, cc.rawConn.hasActiveStreams())
}

func TestClientRequestError(t *testing.T) {
	// Leave HEADERS larger than the unread stream's credit and send buffer.
	// Otherwise the write can succeed before the peer stops reading.
	clientConn, serverConn := newConnPair(t, func(o *connPairOpts) { o.serverStreamReceiveWindow = 1024 })
	var writeErr error
	traceCtx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		WroteHeaders: func() { t.Error("reported completing interrupted headers") },
		WroteRequest: func(info httptrace.WroteRequestInfo) { writeErr = info.Err },
	})
	req, err := http.NewRequestWithContext(traceCtx, http.MethodGet, "http://quic-go.net", nil)
	require.NoError(t, err)
	req.Header.Set("X-Large", strings.Repeat("a", 16*1024))

	type result struct {
		rsp *http.Response
		err error
	}
	resultChan := make(chan result, 1)
	go func() {
		cc := (&Transport{}).NewClientConn(clientConn)
		rsp, err := cc.RoundTrip(req)
		resultChan <- result{rsp: rsp, err: err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	str.CancelRead(quic.StreamErrorCode(ErrCodeExcessiveLoad))

	_, err = str.Write(encodeResponse(t, http.StatusTeapot))
	require.NoError(t, err)

	var res result
	select {
	case res = <-resultChan:
		require.NoError(t, res.err)
		defer res.rsp.Body.Close()
		require.ErrorIs(t, writeErr, &Error{Remote: true, ErrorCode: ErrCodeExcessiveLoad})
		require.Equal(t, http.StatusTeapot, res.rsp.StatusCode)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

func TestClientResponseValidation(t *testing.T) {
	t.Run("HEADERS frame too large", func(t *testing.T) {
		require.ErrorContains(t,
			testClientResponseValidation(t,
				&Transport{MaxResponseHeaderBytes: 1337},
				(&headersFrame{Length: 1338}).Append(nil),
				quic.StreamErrorCode(ErrCodeFrameError),
			),
			"http3: HEADERS frame too large",
		)
	})

	t.Run("invalid headers", func(t *testing.T) {
		headerBuf := &bytes.Buffer{}
		enc := qpack.NewEncoder(headerBuf)
		// not a valid response pseudo header
		require.NoError(t, enc.WriteField(qpack.HeaderField{Name: ":method", Value: "GET"}))
		require.NoError(t, enc.Close())
		b := (&headersFrame{Length: uint64(headerBuf.Len())}).Append(nil)
		b = append(b, headerBuf.Bytes()...)

		require.ErrorContains(t,
			testClientResponseValidation(t, &Transport{}, b, quic.StreamErrorCode(ErrCodeMessageError)),
			"invalid response pseudo header",
		)
	})
}

func TestClientInvalidStatusConnectionSurvives(t *testing.T) {
	var recorder events.Recorder
	client, server := newConnPair(t, withClientRecorder(&recorder))
	cc := (&Transport{}).NewClientConn(client)
	input := newExchangeInput()
	t.Cleanup(func() { input.Close() })
	type result struct {
		rsp *http.Response
		err error
	}
	resultChan := make(chan result, 1)
	go func() {
		rsp, err := cc.RoundTrip(httptest.NewRequest(http.MethodPost, "https://example.com", input))
		resultChan <- result{rsp, err}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	str, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, str.SetDeadline(time.Now().Add(time.Second)))
	decodeHeader(t, str)
	receiveExchange(t, input.entered)
	_, err = str.Write(encodeHeaderFields(t, []qpack.HeaderField{{Name: ":status", Value: "+200"}}))
	require.NoError(t, err)
	res := receiveExchange(t, resultChan)
	require.Nil(t, res.rsp)
	require.ErrorContains(t, res.err, "http3: invalid response: invalid status code")
	expectStreamReadReset(t, str, quic.StreamErrorCode(ErrCodeMessageError))
	expectStreamWriteReset(t, str, quic.StreamErrorCode(ErrCodeMessageError))
	parsed := filterQlogEventsForFrame(recorder.Events(qlog.FrameParsed{}), qlog.HeadersFrame{})
	require.Len(t, parsed, 1)
	require.Equal(t, []qlog.HeaderField{{Name: ":status", Value: "+200"}}, parsed[0].(qlog.FrameParsed).Frame.Frame.(qlog.HeadersFrame).HeaderFields)
	require.NoError(t, client.Context().Err())
	rsp, next := exchangeResponse(t, cc, server, httptest.NewRequest(http.MethodGet, "https://example.com", nil), encodeResponse(t, http.StatusOK))
	require.NoError(t, next.Close())
	_, err = io.ReadAll(rsp.Body)
	require.NoError(t, err)
	require.NoError(t, rsp.Body.Close())
}

func testClientResponseValidation(t *testing.T, tr *Transport, rsp []byte, expectedReset quic.StreamErrorCode) error {
	clientConn, serverConn := newConnPair(t)

	cc := tr.NewClientConn(clientConn)
	errChan := make(chan error)
	go func() {
		_, err := cc.RoundTrip(httptest.NewRequest(http.MethodGet, "http://quic-go.net", nil))
		errChan <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	_, err = str.Write(rsp)
	require.NoError(t, err)

	select {
	case err := <-errChan:
		expectStreamWriteReset(t, str, expectedReset)
		// The client closes the stream after sending the request,
		// so we need to wait for the RESET_STREAM frame to be received.
		time.Sleep(scaleDuration(10 * time.Millisecond))
		expectStreamReadReset(t, str, expectedReset)
		return err
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
	panic("unreachable")
}

func TestClientRequestLengthLimit(t *testing.T) {
	t.Run("too long", func(t *testing.T) { testClientRequestLengthLimit(t, 8) })
	t.Run("too short", func(t *testing.T) { testClientRequestLengthLimit(t, 16) })
}

func testClientRequestLengthLimit(t *testing.T, contentLength int64) {
	t.Helper()
	clientConn, serverConn := newConnPair(t)

	cc := (&Transport{}).NewClientConn(clientConn)
	errChan := make(chan error)
	body := bytes.NewBufferString("request body")
	go func() {
		req := httptest.NewRequest(http.MethodPost, "http://quic-go.net", body)
		req.ContentLength = contentLength
		_, err := cc.RoundTrip(req)
		errChan <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)

	_, err = io.ReadAll(str)
	var strErr *quic.StreamError
	require.ErrorAs(t, err, &strErr)
	require.Equal(t, quic.StreamErrorCode(ErrCodeRequestCanceled), strErr.ErrorCode)

	_, err = str.Write(encodeResponse(t, http.StatusTeapot))
	require.NoError(t, err)

	select {
	case err := <-errChan:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

func TestClientResponseContentLength(t *testing.T) {
	for _, tc := range []struct {
		name          string
		method        string
		status        int
		contentLength int64
		data          string
		wantErr       error
	}{
		{name: "short", method: http.MethodGet, status: http.StatusOK, contentLength: 6, data: "foo", wantErr: io.ErrUnexpectedEOF},
		{name: "exact", method: http.MethodGet, status: http.StatusOK, contentLength: 3, data: "foo"},
		{name: "unknown", method: http.MethodGet, status: http.StatusOK, contentLength: -1, data: "foo"},
		{name: "HEAD", method: http.MethodHead, status: http.StatusOK, contentLength: 6},
		{name: "304", method: http.MethodGet, status: http.StatusNotModified, contentLength: 6},
		{name: "204", method: http.MethodGet, status: http.StatusNoContent, contentLength: 6},
		{name: "empty CONNECT", method: http.MethodConnect, status: http.StatusOK, contentLength: 6},
		{name: "short CONNECT", method: http.MethodConnect, status: http.StatusOK, contentLength: 6, data: "foo"},
		{name: "long CONNECT", method: http.MethodConnect, status: http.StatusOK, contentLength: 6, data: "foobarfoo"},
		{name: "CONNECT 204", method: http.MethodConnect, status: http.StatusNoContent, contentLength: 6, data: "foo"},
		{name: "unsuccessful CONNECT", method: http.MethodConnect, status: http.StatusForbidden, contentLength: 6, data: "foo", wantErr: io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newConnPair(t)
			cc := (&Transport{}).NewClientConn(client)
			done := make(chan struct{})
			go func() {
				defer close(done)
				rsp, err := cc.RoundTrip(httptest.NewRequest(tc.method, "https://www.example.com", nil))
				if !assert.NoError(t, err) {
					return
				}
				defer rsp.Body.Close()
				assert.Equal(t, tc.contentLength, rsp.ContentLength)
				data, err := io.ReadAll(rsp.Body)
				assert.Equal(t, tc.data, string(data))
				if tc.wantErr != nil {
					assert.ErrorIs(t, err, tc.wantErr)
				} else {
					assert.NoError(t, err)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			str, err := server.AcceptStream(ctx)
			require.NoError(t, err)
			require.NoError(t, str.SetDeadline(time.Now().Add(time.Second)))
			var headers bytes.Buffer
			enc := qpack.NewEncoder(&headers)
			require.NoError(t, enc.WriteField(qpack.HeaderField{Name: ":status", Value: strconv.Itoa(tc.status)}))
			if tc.contentLength >= 0 {
				require.NoError(t, enc.WriteField(qpack.HeaderField{Name: "content-length", Value: strconv.FormatInt(tc.contentLength, 10)}))
			}
			rsp := (&headersFrame{Length: uint64(headers.Len())}).Append(nil)
			rsp = append(rsp, headers.Bytes()...)
			if tc.data != "" {
				rsp = append(rsp, getDataFrame([]byte(tc.data))...)
			}
			_, err = str.Write(rsp)
			require.NoError(t, err)
			require.NoError(t, str.Close())
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("response body read did not finish")
			}
		})
	}
}

func TestRequestStreamInformationalContentLength(t *testing.T) {
	client, server := newConnPair(t)
	cc := (&Transport{}).NewClientConn(client)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	str, err := cc.OpenRequestStream(ctx)
	require.NoError(t, err)
	require.NoError(t, str.SendRequestHeader(httptest.NewRequest(http.MethodGet, "https://example.com", nil)))
	require.NoError(t, str.Close())
	peer, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, peer.SetDeadline(time.Now().Add(time.Second)))
	decodeHeader(t, peer)
	_, err = peer.Write(encodeHeaderFields(t, []qpack.HeaderField{
		{Name: ":status", Value: "101"},
		{Name: "content-length", Value: "6"},
	}))
	require.NoError(t, err)
	require.NoError(t, peer.Close())
	rsp, err := str.ReadResponse()
	require.NoError(t, err)
	defer rsp.Body.Close()
	require.Equal(t, http.StatusSwitchingProtocols, rsp.StatusCode)
	require.EqualValues(t, 6, rsp.ContentLength)
	body, err := io.ReadAll(rsp.Body)
	require.NoError(t, err)
	require.Empty(t, body)
}

func TestClientExtendedConnect(t *testing.T) {
	t.Run("enabled", func(t *testing.T) {
		testClientExtendedConnect(t, true)
	})

	t.Run("disabled", func(t *testing.T) {
		testClientExtendedConnect(t, false)
	})
}

func TestClientExtendedConnectCancellationBeforeSettings(t *testing.T) {
	clientConn, serverConn := newConnPair(t)
	select {
	case <-clientConn.HandshakeComplete():
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for handshake")
	}
	cc := (&Transport{}).NewClientConn(clientConn)
	requestCtx, requestCancel := context.WithCancel(context.Background())
	defer requestCancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodConnect, "http://quic-go.net", nil)
	require.NoError(t, err)
	req.Proto = "connect"

	type result struct {
		rsp *http.Response
		err error
	}
	resultChan := make(chan result, 1)
	go func() {
		rsp, err := cc.RoundTrip(req)
		resultChan <- result{rsp: rsp, err: err}
	}()

	select {
	case <-resultChan:
		t.Fatal("RoundTrip should have blocked until SETTINGS were received")
	case <-time.After(scaleDuration(10 * time.Millisecond)):
	}
	requestCancel()
	select {
	case res := <-resultChan:
		require.Nil(t, res.rsp)
		require.ErrorIs(t, res.err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("request cancellation did not interrupt the SETTINGS wait")
	}
	require.NoError(t, clientConn.Context().Err())
	require.NoError(t, serverConn.Context().Err())
	select {
	case <-cc.ReceivedSettings():
		t.Fatal("peer SETTINGS should still be withheld")
	default:
	}

	// Cancellation must leave the connection usable for subsequent requests.
	settingsStr, err := serverConn.OpenUniStream()
	require.NoError(t, err)
	require.NoError(t, settingsStr.SetWriteDeadline(time.Now().Add(time.Second)))
	_, err = settingsStr.Write((&settingsFrame{ExtendedConnect: true}).Append(quicvarint.Append(nil, streamTypeControlStream)))
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() {
		rsp, err := cc.RoundTrip(req.Clone(ctx))
		resultChan <- result{rsp: rsp, err: err}
	}()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	hfs := decodeHeader(t, str)
	require.Equal(t, []string{http.MethodConnect}, hfs[":method"])
	require.Equal(t, []string{"connect"}, hfs[":protocol"])
	require.NoError(t, str.SetWriteDeadline(time.Now().Add(time.Second)))
	_, err = str.Write(encodeResponse(t, http.StatusOK))
	require.NoError(t, err)
	require.NoError(t, str.Close())
	select {
	case res := <-resultChan:
		require.NoError(t, res.err)
		require.Equal(t, http.StatusOK, res.rsp.StatusCode)
		require.NoError(t, res.rsp.Body.Close())
	case <-ctx.Done():
		t.Fatal("timeout waiting for the subsequent Extended CONNECT response")
	}
}

func testClientExtendedConnect(t *testing.T, enabled bool) {
	clientConn, serverConn := newConnPair(t)

	cc := (&Transport{}).NewClientConn(clientConn)
	req, err := http.NewRequest(http.MethodConnect, "http://quic-go.net", nil)
	require.NoError(t, err)
	req.Proto = "connect"

	errChan := make(chan error)
	go func() {
		_, err := cc.RoundTrip(req)
		errChan <- err
	}()

	select {
	case <-errChan:
		t.Fatal("RoundTrip should have blocked until SETTINGS were received")
	case <-time.After(scaleDuration(10 * time.Millisecond)):
	}

	// now send the SETTINGS
	settingsStr, err := serverConn.OpenUniStream()
	require.NoError(t, err)
	settingsStr.SetWriteDeadline(time.Now().Add(time.Second))
	settingsFrame := &settingsFrame{ExtendedConnect: enabled}
	_, err = settingsStr.Write(settingsFrame.Append(quicvarint.Append(nil, streamTypeControlStream)))
	require.NoError(t, err)

	select {
	case <-cc.ReceivedSettings():
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for settings")
	}
	settings := cc.Settings()
	require.Equal(t, enabled, settings.EnableExtendedConnect)

	if enabled {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		str, err := serverConn.AcceptStream(ctx)
		require.NoError(t, err)
		str.CancelRead(1337)
		str.CancelWrite(1337)
	}

	select {
	case err := <-errChan:
		if enabled {
			require.ErrorIs(t, err, &Error{Remote: true, ErrorCode: 1337})
		} else {
			require.EqualError(t, err, "http3: server didn't enable Extended CONNECT")
		}
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

func TestClient1xxHandling(t *testing.T) {
	for _, tc := range []struct {
		name     string
		statuses []int
		end      string
	}{
		{name: "101 then final", statuses: []int{101}},
		{name: "mixed informational", statuses: []int{103, 101, 100}},
		{name: "limit", statuses: slices.Repeat([]int{101}, max1xxResponses)},
		{name: "excessive", statuses: slices.Repeat([]int{101}, max1xxResponses+1), end: "excessive"},
		{name: "early hints limit", statuses: slices.Repeat([]int{103}, max1xxResponses)},
		{name: "early hints excessive", statuses: slices.Repeat([]int{103}, max1xxResponses+1), end: "excessive"},
		{name: "EOF after 101", statuses: []int{101}, end: "EOF"},
		{name: "cancel after 101", statuses: []int{101}, end: "cancel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newConnPair(t)
			cc := (&Transport{}).NewClientConn(client)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			var traced []int
			var continued int
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
					traced = append(traced, code)
					assert.Equal(t, []string{"foo", "bar"}, header.Values("Link"))
					if tc.end == "cancel" {
						cancel()
					}
					return nil
				},
				Got100Continue: func() { continued++ },
			})
			type result struct {
				rsp *http.Response
				err error
			}
			resultChan := make(chan result, 1)
			input := newExchangeInput()
			t.Cleanup(func() { input.Close() })
			go func() {
				rsp, err := cc.RoundTrip(httptest.NewRequest(http.MethodPost, "https://example.com", input).WithContext(ctx))
				resultChan <- result{rsp, err}
			}()
			str, err := server.AcceptStream(ctx)
			require.NoError(t, err)
			require.NoError(t, str.SetDeadline(time.Now().Add(time.Second)))
			decodeHeader(t, str)
			receiveExchange(t, input.entered)
			var wire []byte
			for _, status := range tc.statuses {
				wire = append(wire, encodeHeaderFields(t, []qpack.HeaderField{
					{Name: ":status", Value: strconv.Itoa(status)},
					{Name: "link", Value: "foo"},
					{Name: "link", Value: "bar"},
					{Name: "content-length", Value: "6"},
				})...)
			}
			if tc.end == "" {
				wire = append(wire, encodeHeaderFields(t, []qpack.HeaderField{
					{Name: ":status", Value: "200"}, {Name: "content-length", Value: "3"},
				})...)
				wire = append(wire, getDataFrame([]byte("foo"))...)
			}
			_, err = str.Write(wire)
			require.NoError(t, err)
			if tc.end == "" || tc.end == "EOF" {
				require.NoError(t, str.Close())
			}
			res := receiveExchange(t, resultChan)
			switch tc.end {
			case "excessive":
				require.Nil(t, res.rsp)
				require.EqualError(t, res.err, "http3: too many 1xx informational responses")
				expectStreamReadReset(t, str, quic.StreamErrorCode(ErrCodeExcessiveLoad))
				expectStreamWriteReset(t, str, quic.StreamErrorCode(ErrCodeExcessiveLoad))
			case "EOF":
				require.Nil(t, res.rsp)
				require.ErrorIs(t, res.err, io.EOF)
			case "cancel":
				require.Nil(t, res.rsp)
				require.ErrorIs(t, res.err, context.Canceled)
			default:
				require.NoError(t, res.err)
				defer res.rsp.Body.Close()
				require.Equal(t, http.StatusOK, res.rsp.StatusCode)
				require.EqualValues(t, 3, res.rsp.ContentLength)
				body, err := io.ReadAll(res.rsp.Body)
				require.NoError(t, err)
				require.Equal(t, "foo", string(body))
			}
			require.Equal(t, tc.statuses[:min(len(tc.statuses), max1xxResponses)], traced)
			wantContinue := 0
			if tc.name == "mixed informational" {
				wantContinue = 1
			}
			require.Equal(t, wantContinue, continued)
			cancel()
			require.Eventually(t, func() bool { return input.closes.Load() == 1 }, time.Second, time.Millisecond)
		})
	}
}

func encodeHeaderFields(t *testing.T, fields []qpack.HeaderField) []byte {
	t.Helper()
	var block bytes.Buffer
	encoder := qpack.NewEncoder(&block)
	for _, field := range fields {
		require.NoError(t, encoder.WriteField(field))
	}
	require.NoError(t, encoder.Close())
	return append((&headersFrame{Length: uint64(block.Len())}).Append(nil), block.Bytes()...)
}

func TestClientGzip(t *testing.T) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write([]byte("foobar"))
	w.Close()
	gzippedFoobar := buf.Bytes()

	t.Run("gzipped", func(t *testing.T) {
		testClientGzip(t, gzippedFoobar, []byte("foobar"), false, true, http.MethodGet, http.StatusOK)
	})
	t.Run("not gzipped", func(t *testing.T) {
		testClientGzip(t, []byte("foobar"), []byte("foobar"), false, false, http.MethodGet, http.StatusOK)
	})
	t.Run("disable compression", func(t *testing.T) {
		testClientGzip(t, gzippedFoobar, gzippedFoobar, true, true, http.MethodGet, http.StatusOK)
	})
	t.Run("successful CONNECT", func(t *testing.T) {
		rsp := testClientGzip(t, gzippedFoobar, gzippedFoobar, false, true, http.MethodConnect, http.StatusOK)
		require.Equal(t, "gzip", rsp.Header.Get("Content-Encoding"))
	})
	t.Run("failed CONNECT", func(t *testing.T) {
		testClientGzip(t, gzippedFoobar, []byte("foobar"), false, true, http.MethodConnect, http.StatusBadRequest)
	})
}

func testClientGzip(t *testing.T,
	data []byte,
	expectedRsp []byte,
	transportDisableCompression bool,
	responseAddContentEncoding bool,
	method string,
	status int,
) *http.Response {
	var rspBuf bytes.Buffer
	rstr := NewMockDatagramStream(gomock.NewController(t))
	rstr.EXPECT().StreamID().Return(quic.StreamID(42)).AnyTimes()
	rstr.EXPECT().Write(gomock.Any()).Do(rspBuf.Write).AnyTimes()
	rw := newResponseWriter(newStream(rstr, nil, nil, func(io.Reader, *headersFrame, qlogwriter.Recorder) error { return nil }, nil), nil, false, nil)
	rw.WriteHeader(status)
	if responseAddContentEncoding {
		rw.header.Add("Content-Encoding", "gzip")
	}
	rw.Write(data)
	rw.Flush()

	clientConn, serverConn := newConnPair(t)

	type result struct {
		rsp *http.Response
		err error
	}
	resultChan := make(chan result)
	go func() {
		cc := (&Transport{DisableCompression: transportDisableCompression}).NewClientConn(clientConn)
		rsp, err := cc.RoundTrip(httptest.NewRequest(method, "http://quic-go.net", nil))
		resultChan <- result{rsp: rsp, err: err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)

	// request headers
	str.SetReadDeadline(time.Now().Add(time.Second))
	hfs := decodeHeader(t, str)
	if transportDisableCompression {
		require.NotContains(t, hfs, "accept-encoding")
	} else {
		require.Equal(t, hfs["accept-encoding"], []string{"gzip"})
	}

	_, err = str.Write(rspBuf.Bytes())
	require.NoError(t, err)
	require.NoError(t, str.Close())

	var rsp *http.Response
	select {
	case res := <-resultChan:
		require.NoError(t, res.err)
		rsp = res.rsp
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	require.Equal(t, status, rsp.StatusCode)
	body, err := io.ReadAll(rsp.Body)
	require.NoError(t, err)
	require.Equal(t, expectedRsp, body)
	return rsp
}

func TestClientRequestCancellation(t *testing.T) {
	clientConn, serverConn := newConnPair(t)

	requestCtx, requestCancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, "http://quic-go.net", nil)
	require.NoError(t, err)

	type result struct {
		rsp *http.Response
		err error
	}
	resultChan := make(chan result)
	go func() {
		cc := (&Transport{}).NewClientConn(clientConn)
		rsp, err := cc.RoundTrip(req)
		resultChan <- result{rsp: rsp, err: err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)

	_, err = str.Write(encodeResponse(t, http.StatusTeapot))
	require.NoError(t, err)

	select {
	case res := <-resultChan:
		require.NoError(t, res.err)
		require.Equal(t, http.StatusTeapot, res.rsp.StatusCode)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
	requestCancel()

	expectStreamWriteReset(t, str, quic.StreamErrorCode(ErrCodeRequestCanceled))
}

func TestClientConnGoAway(t *testing.T) {
	t.Run("no active streams", func(t *testing.T) {
		testClientConnGoAway(t, false)
	})

	t.Run("active stream", func(t *testing.T) {
		testClientConnGoAway(t, true)
	})
}

func testClientConnGoAway(t *testing.T, withStream bool) {
	var clientEventRecorder events.Recorder
	clientConn, serverConn := newConnPair(t, withClientRecorder(&clientEventRecorder))

	cc := (&Transport{}).NewClientConn(clientConn)

	var str *RequestStream
	if withStream {
		s, err := cc.OpenRequestStream(context.Background())
		require.NoError(t, err)
		str = s
	}

	// server sends control stream with SETTINGS and GOAWAY
	b := quicvarint.Append(nil, streamTypeControlStream)
	b = (&settingsFrame{}).Append(b)
	b = (&goAwayFrame{StreamID: 8}).Append(b)
	controlStr, err := serverConn.OpenUniStream()
	require.NoError(t, err)
	_, err = controlStr.Write(b)
	require.NoError(t, err)

	// the connection should be closed after the stream is closed
	if withStream {
		select {
		case <-serverConn.Context().Done():
			t.Fatal("connection closed")
		case <-time.After(scaleDuration(10 * time.Millisecond)):
		}

		// GOAWAY allows the request that was already open to finish.
		str.Close()
		str.CancelRead(1337)
	}

	select {
	case <-serverConn.Context().Done():
		require.ErrorIs(t,
			context.Cause(serverConn.Context()),
			&quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(ErrCodeNoError)},
		)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for close")
	}

	expectedLen, expectedPayloadLen := expectedFrameLength(t, &goAwayFrame{StreamID: 8})
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.FrameParsed{
				StreamID: controlStr.StreamID(),
				Raw:      qlog.RawInfo{PayloadLength: expectedPayloadLen, Length: expectedLen},
				Frame:    qlog.Frame{Frame: qlog.GoAwayFrame{StreamID: 8}},
			},
		},
		filterQlogEventsForFrame(clientEventRecorder.Events(qlog.FrameParsed{}), qlog.GoAwayFrame{StreamID: 8}),
	)
}

func TestClientConnGoAwayConcurrent(t *testing.T) {
	clientConn, serverConn := newConnPair(t, withServerBidiStreamLimit(2)) // allows streams 0 and 4

	cc := (&Transport{}).NewClientConn(clientConn)

	// peer sends control stream with SETTINGS, but not GOAWAY yet
	b := quicvarint.Append(nil, streamTypeControlStream)
	b = (&settingsFrame{}).Append(b)
	controlStr, err := serverConn.OpenUniStream()
	require.NoError(t, err)
	_, err = controlStr.Write(b)
	require.NoError(t, err)

	select {
	case <-serverConn.Context().Done():
		t.Fatal("connection closed")
	case <-time.After(scaleDuration(10 * time.Millisecond)):
	}

	// Consume both streams the server allows, but keep their receive sides open.
	for range 2 {
		str, err := cc.OpenRequestStream(context.Background())
		require.NoError(t, err)
		require.NoError(t, str.Close())
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	sstr0, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	require.Equal(t, quic.StreamID(0), sstr0.StreamID())
	sstr4, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	require.Equal(t, quic.StreamID(4), sstr4.StreamID())

	// Both of these calls will block in OpenStreamSync.
	errChan := make(chan error, 2)
	for range 2 {
		go func() {
			str, err := cc.OpenRequestStream(context.Background())
			if err == nil {
				str.Close()
			}
			errChan <- err
		}()
	}

	select {
	case <-errChan:
		t.Fatal("OpenStreamSync calls should have blocked")
	case <-time.After(scaleDuration(10 * time.Millisecond)):
	}

	// Send a GOAWAY with a stream ID higher than the next stream ID.
	b = (&goAwayFrame{StreamID: 12}).Append(nil)
	_, err = controlStr.Write(b)
	require.NoError(t, err)

	// The GOAWAY stream ID only applies to requests already in flight. Even though
	// stream 8 would be below the limit, no new request stream may be opened.
	for range 2 {
		select {
		case err := <-errChan:
			require.ErrorIs(t, err, errGoAway)
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}
	}

	// The streams opened before GOAWAY are not canceled.
	buf := make([]byte, 1)
	_, err = sstr0.Read(buf)
	require.ErrorIs(t, err, io.EOF)
	_, err = sstr4.Read(buf)
	require.ErrorIs(t, err, io.EOF)

	// Complete stream 0 to free stream credit, while stream 4 keeps the connection alive.
	require.NoError(t, sstr0.Close())

	// Calls made after receiving GOAWAY fail even when stream credit is available.
	openCtx, openCancel := context.WithTimeout(context.Background(), time.Second)
	defer openCancel()
	_, err = cc.OpenRequestStream(openCtx)
	require.ErrorIs(t, err, errGoAway)

	// In particular, the client didn't open and cancel stream 8 behind the caller's back.
	noStreamCtx, noStreamCancel := context.WithTimeout(context.Background(), scaleDuration(10*time.Millisecond))
	defer noStreamCancel()
	_, err = serverConn.AcceptStream(noStreamCtx)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	require.NoError(t, sstr4.Close())
}

func TestClientConnGoAwayFailures(t *testing.T) {
	t.Run("invalid frame", func(t *testing.T) {
		b := (&settingsFrame{}).Append(nil)
		// 1337 is invalid value for the Extended CONNECT setting
		b = (&settingsFrame{Other: map[uint64]uint64{settingExtendedConnect: 1337}}).Append(b)
		testClientConnGoAwayFailures(t, b, nil, ErrCodeFrameError)
	})

	t.Run("not a GOAWAY", func(t *testing.T) {
		b := (&settingsFrame{}).Append(nil)
		// GOAWAY is the only allowed frame type after SETTINGS
		b = (&headersFrame{}).Append(b)
		testClientConnGoAwayFailures(t, b, nil, ErrCodeFrameUnexpected)
	})

	t.Run("stream closed before GOAWAY", func(t *testing.T) {
		testClientConnGoAwayFailures(t, (&settingsFrame{}).Append(nil), io.EOF, ErrCodeClosedCriticalStream)
	})

	t.Run("stream reset before GOAWAY", func(t *testing.T) {
		testClientConnGoAwayFailures(t,
			(&settingsFrame{}).Append(nil),
			&quic.StreamError{Remote: true, ErrorCode: 42},
			ErrCodeClosedCriticalStream,
		)
	})

	t.Run("invalid stream ID", func(t *testing.T) {
		data := (&settingsFrame{}).Append(nil)
		data = (&goAwayFrame{StreamID: 1}).Append(data)
		testClientConnGoAwayFailures(t, data, nil, ErrCodeIDError)
	})

	t.Run("increased stream ID", func(t *testing.T) {
		localConn, peerConn := newConnPair(t)

		cc := (&Transport{}).NewClientConn(localConn)

		// need an active stream so the connection doesn't close after the first GOAWAY
		_, err := cc.OpenRequestStream(context.Background())
		require.NoError(t, err)

		controlStr, err := peerConn.OpenUniStream()
		require.NoError(t, err)
		b := quicvarint.Append(nil, streamTypeControlStream)
		b = (&settingsFrame{}).Append(b)
		b = (&goAwayFrame{StreamID: 4}).Append(b)
		b = (&goAwayFrame{StreamID: 8}).Append(b)
		_, err = controlStr.Write(b)
		require.NoError(t, err)

		select {
		case <-peerConn.Context().Done():
			require.ErrorIs(t,
				context.Cause(peerConn.Context()),
				&quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(ErrCodeIDError)},
			)
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for close")
		}
	})
}

func testClientConnGoAwayFailures(t *testing.T, data []byte, readErr error, expectedErr ErrCode) {
	localConn, peerConn := newConnPair(t)

	cc := (&Transport{}).NewClientConn(localConn)

	controlStr, err := peerConn.OpenUniStream()
	require.NoError(t, err)
	_, err = controlStr.Write(quicvarint.Append(nil, streamTypeControlStream))
	require.NoError(t, err)

	switch readErr {
	case nil:
		_, err = controlStr.Write(data)
		require.NoError(t, err)
	case io.EOF:
		_, err = controlStr.Write(data)
		require.NoError(t, err)
		require.NoError(t, controlStr.Close())
	default:
		_, err = controlStr.Write(data)
		require.NoError(t, err)
		select {
		case <-cc.ReceivedSettings():
		case <-peerConn.Context().Done():
			t.Fatalf("peer connection closed while waiting for SETTINGS: %v", context.Cause(peerConn.Context()))
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for SETTINGS before control stream reset")
		}
		controlStr.CancelWrite(1337)
	}

	select {
	case <-peerConn.Context().Done():
		require.ErrorIs(t,
			context.Cause(peerConn.Context()),
			&quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(expectedErr)},
		)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for close")
	}
}

func TestClientConnHandleBidirectionalStream(t *testing.T) {
	clientConn, serverConn := newConnPair(t)

	cc := (&Transport{}).NewClientConn(clientConn)

	str, err := clientConn.OpenStream()
	require.NoError(t, err)
	cc.HandleBidirectionalStream(str)

	select {
	case <-serverConn.Context().Done():
		require.ErrorIs(t,
			context.Cause(serverConn.Context()),
			&quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(ErrCodeStreamCreationError)},
		)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for connection close")
	}
}

func TestRawClientConnHandleUnidirectionalStream(t *testing.T) {
	clientConn, serverConn := newConnPair(t)

	cc := (&Transport{}).NewRawClientConn(clientConn)

	b := quicvarint.Append(nil, streamTypeControlStream)
	b = (&settingsFrame{}).Append(b)
	str, err := serverConn.OpenUniStream()
	require.NoError(t, err)
	_, err = str.Write(b)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	uniStr, err := clientConn.AcceptUniStream(ctx)
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		defer close(done)
		cc.HandleUnidirectionalStream(uniStr)
	}()

	select {
	case <-cc.ReceivedSettings():
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for settings")
	}
	require.NotNil(t, cc.Settings())
}

func TestClientRoundTripReturnsCloseCauseOnHandshakeFailure(t *testing.T) {
	// Establish a 0-RTT session ticket first so DialEarly returns before handshake completion.
	serverUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer serverUDP.Close()

	var serverHandshakes atomic.Int32
	serverTLS := getTLSConfig()
	serverTLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if serverHandshakes.Add(1) > 1 {
			return nil, errors.New("abort resumed handshake")
		}
		return nil, nil
	}
	ln, err := quic.ListenEarly(serverUDP, serverTLS, &quic.Config{Allow0RTT: true})
	require.NoError(t, err)
	defer ln.Close()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		c1, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		<-c1.HandshakeComplete()
	}()

	cache := tls.NewLRUClientSessionCache(4)
	clientTLS := getTLSClientConfig()
	clientTLS.ClientSessionCache = cache

	dialerUDP1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer dialerUDP1.Close()
	c1, err := quic.Dial(context.Background(), dialerUDP1, serverUDP.LocalAddr(), clientTLS, &quic.Config{})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		_, ok := cache.Get(clientTLS.ServerName)
		return ok
	}, 2*time.Second, 5*time.Millisecond)
	_ = c1.CloseWithError(0, "")

	dialerUDP2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer dialerUDP2.Close()
	earlyConn, err := quic.DialEarly(context.Background(), dialerUDP2, serverUDP.LocalAddr(), clientTLS, &quic.Config{})
	require.NoError(t, err)

	cc := (&Transport{}).NewClientConn(earlyConn)
	reqCtx := t.Context()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://quic-go.net/", nil)
	require.NoError(t, err)

	errChan := make(chan error, 1)
	go func() {
		_, err := cc.RoundTrip(req)
		errChan <- err
	}()

	select {
	case err := <-errChan:
		require.Error(t, err)
		require.NoError(t, reqCtx.Err(), "request context must still be live")
		var transportErr *quic.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.True(t, transportErr.ErrorCode.IsCryptoError())
	case <-time.After(3 * time.Second):
		t.Fatal("http3 RoundTrip hung waiting on HandshakeComplete after connection closed")
	}

	select {
	case <-earlyConn.HandshakeComplete():
		t.Fatal("HandshakeComplete must stay open when handshake failed")
	default:
	}
	<-serverDone
}
