package http3

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestResponseWriterWriteDeadlineResetsIncompleteDataFrame(t *testing.T) {
	smallBody := []byte("body")
	buffered := []byte("pre")
	largeBody := bytes.Repeat([]byte("b"), maxSmallResponseSize)
	// For 3 + 4096 = 4099 bytes, DATA frame header is 3 bytes (1-byte type 0x0 + 2-byte length 4099).
	const largeHeaderLen = 3

	for _, tc := range []struct {
		name                  string
		buffered              []byte
		payload               []byte
		useFlush              bool
		acceptedBytes         int
		wantPayloadCount      int
		writeCalls            int
		deadlineWithFullWrite bool
	}{
		{
			name:             "partial header without buffered data",
			payload:          smallBody,
			acceptedBytes:    1,
			wantPayloadCount: 0,
			writeCalls:       1,
		},
		{
			name:             "complete header before payload deadline",
			payload:          smallBody,
			acceptedBytes:    2,
			wantPayloadCount: 0,
			writeCalls:       2,
		},
		{
			name:                  "complete header with deadline",
			payload:               smallBody,
			acceptedBytes:         2,
			wantPayloadCount:      0,
			writeCalls:            1,
			deadlineWithFullWrite: true,
		},
		{
			name:             "partial payload without buffered data",
			payload:          smallBody,
			acceptedBytes:    3,
			wantPayloadCount: 1,
			writeCalls:       2,
		},
		{
			name:             "partial header with buffered data",
			buffered:         buffered,
			payload:          largeBody,
			acceptedBytes:    1,
			wantPayloadCount: 0,
			writeCalls:       1,
		},
		{
			name:             "partial buffered data",
			buffered:         buffered,
			payload:          largeBody,
			acceptedBytes:    largeHeaderLen + 1,
			wantPayloadCount: 0,
			writeCalls:       2,
		},
		{
			name:                  "complete buffered data with deadline while payload pending",
			buffered:              buffered,
			payload:               largeBody,
			acceptedBytes:         largeHeaderLen + len(buffered),
			wantPayloadCount:      0,
			writeCalls:            2,
			deadlineWithFullWrite: true,
		},
		{
			name:             "partial payload after buffered data",
			buffered:         buffered,
			payload:          largeBody,
			acceptedBytes:    largeHeaderLen + len(buffered) + 7,
			wantPayloadCount: 7,
			writeCalls:       3,
		},
		{
			name:             "flush partial buffered data",
			buffered:         buffered,
			useFlush:         true,
			acceptedBytes:    4, // 2-byte header + 2 bytes of buffered prefix
			wantPayloadCount: 0,
			writeCalls:       2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := NewMockDatagramStream(gomock.NewController(t))
			raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()

			// Accept the initial HEADERS frame completely.
			raw.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
				return len(p), nil
			})

			remaining := tc.acceptedBytes
			reset := &quic.StreamError{ErrorCode: quic.StreamErrorCode(ErrCodeRequestCanceled)}
			raw.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
				n := min(len(p), remaining)
				remaining -= n
				if n < len(p) || (tc.deadlineWithFullWrite && remaining == 0) {
					return n, os.ErrDeadlineExceeded
				}
				return n, nil
			}).Times(tc.writeCalls)

			resetSent := false
			raw.EXPECT().CancelWrite(reset.ErrorCode).Do(func(quic.StreamErrorCode) {
				resetSent = true
			})

			str := newStream(raw, nil, nil, nil, nil)
			rw := newResponseWriter(str, nil, false, nil)
			rw.Header().Set("Trailer", "X-After")
			rw.Header().Set("X-After", "ignored")
			if len(tc.buffered) > 0 {
				n, err := rw.Write(tc.buffered)
				require.NoError(t, err)
				require.Equal(t, len(tc.buffered), n)
			} else {
				// Write response headers first so the tested small Write emits a DATA frame directly.
				rw.WriteHeader(http.StatusOK)
				require.NoError(t, rw.FlushError())
			}

			var n int
			var err error
			if tc.useFlush {
				err = rw.FlushError()
			} else {
				n, err = rw.Write(tc.payload)
			}
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			require.Equal(t, tc.wantPayloadCount, n)
			require.True(t, resetSent, "incomplete DATA deadline must cancel send direction before returning")

			// Handler finalization must preserve the reset and must not emit trailers or Close.
			require.Equal(t, responseFinishAborted, rw.finishResponse())
			require.Error(t, str.Close())

			// A subsequent write observes the stream cancellation error.
			raw.EXPECT().Write(gomock.Any()).Return(0, reset)
			n, err = rw.Write([]byte("retry"))
			require.Zero(t, n)
			require.ErrorIs(t, err, &Error{ErrorCode: ErrCodeRequestCanceled})
		})
	}
}

func TestResponseWriterWriteDeadlineKeepsFrameBoundary(t *testing.T) {
	t.Run("before first DATA byte with Content-Length permits retry", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()

		payload := bytes.Repeat([]byte("a"), maxSmallResponseSize)
		// 1. HEADERS write succeeds.
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write)
		// 2. First DATA header write times out before accepting any byte.
		raw.EXPECT().Write(gomock.Any()).Return(0, os.ErrDeadlineExceeded)

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.Header().Set("Content-Length", "4099")
		n, err := rw.Write([]byte("pre"))
		require.NoError(t, err)
		require.Equal(t, 3, n)

		n, err = rw.Write(payload)
		require.Zero(t, n)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)

		// Clear deadline and retry: buffered prefix and Content-Length accounting must remain intact.
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write).Times(3) // DATA header, "pre", payload
		n, err = rw.Write(payload)
		require.NoError(t, err)
		require.Equal(t, len(payload), n)

		raw.EXPECT().Close().Return(nil)
		require.Equal(t, responseFinishClose, rw.finishResponse())
		require.NoError(t, str.Close())

		// Verify wire has HEADERS followed by one complete DATA frame with "pre" + payload.
		fp := &frameParser{r: &wire}
		f, err := fp.ParseNext(nil)
		require.NoError(t, err)
		hf, ok := f.(*headersFrame)
		require.True(t, ok)
		_, err = io.CopyN(io.Discard, &wire, int64(hf.Length))
		require.NoError(t, err)

		f, err = fp.ParseNext(nil)
		require.NoError(t, err)
		df, ok := f.(*dataFrame)
		require.True(t, ok)
		require.Equal(t, uint64(3+len(payload)), df.Length)
		got := make([]byte, df.Length)
		_, err = io.ReadFull(&wire, got)
		require.NoError(t, err)
		require.Equal(t, append([]byte("pre"), payload...), got)
	})

	t.Run("before first DATA byte on FlushError permits retry", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()

		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write)           // HEADERS
		raw.EXPECT().Write([]byte{0, 3}).Return(0, os.ErrDeadlineExceeded) // DATA header byte 0

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		n, err := rw.Write([]byte("pre"))
		require.NoError(t, err)
		require.Equal(t, 3, n)

		err = rw.FlushError()
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)

		raw.EXPECT().Write([]byte{0, 3}).DoAndReturn(wire.Write)
		raw.EXPECT().Write([]byte("pre")).DoAndReturn(wire.Write)
		require.NoError(t, rw.FlushError())

		raw.EXPECT().Close().Return(nil)
		require.Equal(t, responseFinishClose, rw.finishResponse())
		require.NoError(t, str.Close())
	})

	t.Run("deadline accompanying fully accepted Write leaves frame complete", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()

		payload := bytes.Repeat([]byte("b"), maxSmallResponseSize)
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write) // HEADERS
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write) // DATA header ("pre"+payload)
		raw.EXPECT().Write([]byte("pre")).DoAndReturn(wire.Write)
		raw.EXPECT().Write(payload).DoAndReturn(func(p []byte) (int, error) {
			n, _ := wire.Write(p)
			return n, os.ErrDeadlineExceeded
		})

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		n, err := rw.Write([]byte("pre"))
		require.NoError(t, err)
		require.Equal(t, 3, n)

		n, err = rw.Write(payload)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, len(payload), n)

		// Clear deadline and write another frame; buffered "pre" must not be duplicated.
		raw.EXPECT().Write([]byte{0, 1}).DoAndReturn(wire.Write)
		raw.EXPECT().Write([]byte("!")).DoAndReturn(wire.Write)
		n, err = rw.Write([]byte("!"))
		require.NoError(t, err)
		require.Equal(t, 1, n)

		raw.EXPECT().Close().Return(nil)
		require.Equal(t, responseFinishClose, rw.finishResponse())
		require.NoError(t, str.Close())

		fp := &frameParser{r: &wire}
		f, err := fp.ParseNext(nil)
		require.NoError(t, err)
		_, err = io.CopyN(io.Discard, &wire, int64(f.(*headersFrame).Length))
		require.NoError(t, err)

		var got []byte
		for {
			f, err := fp.ParseNext(nil)
			if err == io.EOF {
				break
			}
			require.NoError(t, err)
			chunk := make([]byte, f.(*dataFrame).Length)
			_, err = io.ReadFull(&wire, chunk)
			require.NoError(t, err)
			got = append(got, chunk...)
		}
		want := append(append([]byte("pre"), payload...), '!')
		require.Equal(t, want, got)
	})

	t.Run("deadline accompanying fully accepted FlushError leaves frame complete", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()

		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write) // HEADERS
		raw.EXPECT().Write([]byte{0, 3}).DoAndReturn(wire.Write) // DATA header
		raw.EXPECT().Write([]byte("pre")).DoAndReturn(func(p []byte) (int, error) {
			n, _ := wire.Write(p)
			return n, os.ErrDeadlineExceeded
		})

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		n, err := rw.Write([]byte("pre"))
		require.NoError(t, err)
		require.Equal(t, 3, n)

		err = rw.FlushError()
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)

		// Next write must not duplicate "pre".
		raw.EXPECT().Write([]byte{0, 1}).DoAndReturn(wire.Write)
		raw.EXPECT().Write([]byte("!")).DoAndReturn(wire.Write)
		n, err = rw.Write([]byte("!"))
		require.NoError(t, err)
		require.Equal(t, 1, n)

		raw.EXPECT().Close().Return(nil)
		require.Equal(t, responseFinishClose, rw.finishResponse())
		require.NoError(t, str.Close())

		fp := &frameParser{r: &wire}
		f, err := fp.ParseNext(nil)
		require.NoError(t, err)
		_, err = io.CopyN(io.Discard, &wire, int64(f.(*headersFrame).Length))
		require.NoError(t, err)

		var got []byte
		for {
			f, err := fp.ParseNext(nil)
			if err == io.EOF {
				break
			}
			require.NoError(t, err)
			chunk := make([]byte, f.(*dataFrame).Length)
			_, err = io.ReadFull(&wire, chunk)
			require.NoError(t, err)
			got = append(got, chunk...)
		}
		require.Equal(t, "pre!", string(got))
	})
}

func TestResponseWriterWriteDeadlineRealStreamPreservesResetAndReceive(t *testing.T) {
	client, server := newConnPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
	defer cancel()

	// Send request headers, leaving request body open until after handler hits write deadline.
	reqStr, err := client.OpenStream()
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "https://example.com", nil)
	_, err = reqStr.Write(encodeRequest(t, req))
	require.NoError(t, err)

	writeTimedOut := make(chan struct{})
	handlerResult := make(chan struct {
		writeN   int
		writeErr error
		reqBody  string
		bodyErr  error
	}, 1)

	s := &Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc := http.NewResponseController(w)
			w.WriteHeader(http.StatusOK)
			require.NoError(t, rc.Flush())

			// Write a payload larger than the client's unread stream window so the DATA
			// header and partial payload are accepted before the write deadline fires.
			require.NoError(t, rc.SetWriteDeadline(time.Now().Add(scaleDuration(20*time.Millisecond))))
			n, writeErr := w.Write(bytes.Repeat([]byte("a"), 2<<20))
			close(writeTimedOut)

			// Receive direction must stay open after send-side reset.
			body, bodyErr := io.ReadAll(r.Body)
			handlerResult <- struct {
				writeN   int
				writeErr error
				reqBody  string
				bodyErr  error
			}{writeN: n, writeErr: writeErr, reqBody: string(body), bodyErr: bodyErr}
		}),
	}
	hconn, err := s.NewRawServerConn(server)
	require.NoError(t, err)
	incoming, err := server.AcceptStream(ctx)
	require.NoError(t, err)

	handled := make(chan struct{})
	go func() {
		defer close(handled)
		hconn.HandleRequestStream(incoming)
	}()

	// Wait until the handler's response write has timed out and reset the send direction,
	// without reading from reqStr yet so QUIC flow control stalls mid-DATA frame.
	select {
	case <-writeTimedOut:
	case <-ctx.Done():
		t.Fatal("timed out waiting for handler write deadline")
	}

	// Send request body in the reverse direction after the server's send reset.
	_, err = reqStr.Write(getDataFrame([]byte("reverse")))
	require.NoError(t, err)
	require.NoError(t, reqStr.Close())

	select {
	case res := <-handlerResult:
		require.ErrorIs(t, res.writeErr, os.ErrDeadlineExceeded)
		require.Less(t, res.writeN, 2<<20)
		require.NoError(t, res.bodyErr)
		require.Equal(t, "reverse", res.reqBody)
	case <-ctx.Done():
		t.Fatal("timed out waiting for handler result")
	}

	select {
	case <-handled:
	case <-ctx.Done():
		t.Fatal("timed out waiting for HandleRequestStream")
	}

	// Client observes remote H3_REQUEST_CANCELLED rather than a truncated FIN.
	require.NoError(t, reqStr.SetReadDeadline(time.Now().Add(scaleDuration(time.Second))))
	_, err = io.ReadAll(reqStr)
	require.ErrorIs(t, err, &quic.StreamError{
		StreamID:  reqStr.StreamID(),
		ErrorCode: quic.StreamErrorCode(ErrCodeRequestCanceled),
		Remote:    true,
	})
	require.NoError(t, client.Context().Err())
	require.NoError(t, server.Context().Err())
}

func TestResponseWriterContentLengthOverrunIsSticky(t *testing.T) {
	rw := newTestResponseWriter(t)
	rw.Header().Set("Content-Length", "3")

	n, err := rw.Write([]byte("four"))
	require.Zero(t, n)
	require.ErrorIs(t, err, http.ErrContentLength)

	// A later write that would fit in Content-Length must remain rejected.
	n, err = rw.Write([]byte("abc"))
	require.Zero(t, n)
	require.ErrorIs(t, err, http.ErrContentLength)
}

func decodeWireFrames(t *testing.T, wire *bytes.Buffer) (headers []map[string][]string, body []byte) {
	t.Helper()
	fp := &frameParser{r: wire}
	for {
		f, err := fp.ParseNext(nil)
		if err == io.EOF {
			return headers, body
		}
		require.NoError(t, err)
		switch frame := f.(type) {
		case *headersFrame:
			data := make([]byte, frame.Length)
			_, err := io.ReadFull(wire, data)
			require.NoError(t, err)
			fields := make(map[string][]string)
			for _, hf := range decodeQpackHeaderFields(t, data) {
				fields[hf.Name] = append(fields[hf.Name], hf.Value)
			}
			headers = append(headers, fields)
		case *dataFrame:
			chunk := make([]byte, frame.Length)
			_, err := io.ReadFull(wire, chunk)
			require.NoError(t, err)
			body = append(body, chunk...)
		default:
			t.Fatalf("unexpected frame type %T", frame)
		}
	}
}

func TestResponseWriterWriteDeadlineHeadersFrame(t *testing.T) {
	t.Run("before first final HEADERS byte permits retry", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).Return(0, os.ErrDeadlineExceeded)

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		n, err := rw.Write([]byte("pre"))
		require.NoError(t, err)
		require.Equal(t, 3, n)
		require.ErrorIs(t, rw.FlushError(), os.ErrDeadlineExceeded)

		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write) // HEADERS
		raw.EXPECT().Write([]byte{0, 3}).DoAndReturn(wire.Write) // DATA header
		raw.EXPECT().Write([]byte("pre")).DoAndReturn(wire.Write)
		require.NoError(t, rw.FlushError())

		raw.EXPECT().Close().Return(nil)
		require.Equal(t, responseFinishClose, rw.finishResponse())
		require.NoError(t, str.Close())

		hdrs, body := decodeWireFrames(t, &wire)
		require.Len(t, hdrs, 1)
		require.Equal(t, []string{"200"}, hdrs[0][":status"])
		require.Equal(t, "pre", string(body))
	})

	t.Run("full final HEADERS with deadline while body buffered permits retry without duplicate headers", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
			n, _ := wire.Write(p)
			return n, os.ErrDeadlineExceeded
		})

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		n, err := rw.Write([]byte("pre"))
		require.NoError(t, err)
		require.Equal(t, 3, n)
		require.ErrorIs(t, rw.FlushError(), os.ErrDeadlineExceeded)

		// Retry must send only the DATA frame and must not duplicate HEADERS.
		raw.EXPECT().Write([]byte{0, 3}).DoAndReturn(wire.Write)
		raw.EXPECT().Write([]byte("pre")).DoAndReturn(wire.Write)
		require.NoError(t, rw.FlushError())

		raw.EXPECT().Close().Return(nil)
		require.Equal(t, responseFinishClose, rw.finishResponse())
		require.NoError(t, str.Close())

		hdrs, body := decodeWireFrames(t, &wire)
		require.Len(t, hdrs, 1)
		require.Equal(t, []string{"200"}, hdrs[0][":status"])
		require.Equal(t, "pre", string(body))
	})

	t.Run("full final HEADERS with deadline while body buffered resets at finishResponse", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
			n, _ := wire.Write(p)
			return n, os.ErrDeadlineExceeded
		})

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.Header().Set("Trailer", "X-After")
		rw.Header().Set("X-After", "ignored")
		n, err := rw.Write([]byte("pre"))
		require.NoError(t, err)
		require.Equal(t, 3, n)
		require.ErrorIs(t, rw.FlushError(), os.ErrDeadlineExceeded)

		// Handler returns without clearing deadline: finalizer retries DATA at byte 0 and must reset without trailers.
		raw.EXPECT().Write([]byte{0, 3}).Return(0, os.ErrDeadlineExceeded)
		require.Equal(t, responseFinishReset, rw.finishResponse())
	})

	t.Run("partial final HEADERS resets immediately and rejects subsequent small write", func(t *testing.T) {
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		reset := &quic.StreamError{ErrorCode: quic.StreamErrorCode(ErrCodeRequestCanceled)}
		raw.EXPECT().Write(gomock.Any()).Return(1, os.ErrDeadlineExceeded)
		resetSent := false
		raw.EXPECT().CancelWrite(reset.ErrorCode).Do(func(quic.StreamErrorCode) {
			resetSent = true
		})

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.Header().Set("Trailer", "X-After")
		rw.Header().Set("X-After", "ignored")
		n, err := rw.Write([]byte("pre"))
		require.NoError(t, err)
		require.Equal(t, 3, n)
		require.ErrorIs(t, rw.FlushError(), os.ErrDeadlineExceeded)
		require.True(t, resetSent)

		// Subsequent small write must not silently buffer after abort.
		raw.EXPECT().Write(gomock.Any()).Return(0, reset)
		n, err = rw.Write([]byte("small"))
		require.Zero(t, n)
		require.ErrorIs(t, err, &Error{ErrorCode: ErrCodeRequestCanceled})

		// Finalization must preserve the reset without sending trailers or Close.
		require.Equal(t, responseFinishAborted, rw.finishResponse())
		require.Error(t, str.Close())
	})

	t.Run("partial informational HEADERS resets immediately and rejects subsequent small write", func(t *testing.T) {
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		reset := &quic.StreamError{ErrorCode: quic.StreamErrorCode(ErrCodeRequestCanceled)}
		raw.EXPECT().Write(gomock.Any()).Return(1, os.ErrDeadlineExceeded)
		resetSent := false
		raw.EXPECT().CancelWrite(reset.ErrorCode).Do(func(quic.StreamErrorCode) {
			resetSent = true
		})

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.Header().Add("Link", "</style.css>; rel=preload; as=style")
		rw.WriteHeader(http.StatusEarlyHints)
		require.True(t, resetSent)

		raw.EXPECT().Write(gomock.Any()).Return(0, reset)
		n, err := rw.Write([]byte("small"))
		require.Zero(t, n)
		require.ErrorIs(t, err, &Error{ErrorCode: ErrCodeRequestCanceled})

		require.Equal(t, responseFinishAborted, rw.finishResponse())
		require.Error(t, str.Close())
	})
}

func TestResponseWriterFinishResponseDeadlineDisposition(t *testing.T) {
	t.Run("final headers unsent at byte 0 resets without trailer attempt", func(t *testing.T) {
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).Return(0, os.ErrDeadlineExceeded)

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.Header().Set("Trailer", "X-After")
		n, err := rw.Write([]byte("foobar"))
		require.NoError(t, err)
		require.Equal(t, 6, n)
		rw.Header().Set("X-After", "done")

		require.Equal(t, responseFinishReset, rw.finishResponse())
	})

	t.Run("smallResponseBuf unsent at byte 0 after headers sent resets without trailer attempt", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write)           // HEADERS without Content-Length
		raw.EXPECT().Write([]byte{0, 6}).Return(0, os.ErrDeadlineExceeded) // handler FlushError
		raw.EXPECT().Write([]byte{0, 6}).Return(0, os.ErrDeadlineExceeded) // finishResponse FlushError

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.Header().Set("Trailer", "X-After")
		n, err := rw.Write([]byte("foobar"))
		require.NoError(t, err)
		require.Equal(t, 6, n)
		require.ErrorIs(t, rw.FlushError(), os.ErrDeadlineExceeded)
		rw.Header().Set("X-After", "done")

		require.Equal(t, responseFinishReset, rw.finishResponse())
	})

	t.Run("full final HEADERS with deadline during finishResponse while body buffered resets", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
			n, _ := wire.Write(p)
			return n, os.ErrDeadlineExceeded
		})

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.Header().Set("Trailer", "X-After")
		n, err := rw.Write([]byte("foobar"))
		require.NoError(t, err)
		require.Equal(t, 6, n)
		rw.Header().Set("X-After", "done")

		require.Equal(t, responseFinishReset, rw.finishResponse())
	})

	t.Run("pending announced trailer unsent at byte 0 resets", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write) // HEADERS
		raw.EXPECT().Write([]byte{0, 6}).DoAndReturn(wire.Write) // DATA header
		raw.EXPECT().Write([]byte("foobar")).DoAndReturn(wire.Write)
		raw.EXPECT().Write(gomock.Any()).Return(0, os.ErrDeadlineExceeded) // trailer HEADERS

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.Header().Set("Trailer", "X-After")
		n, err := rw.Write([]byte("foobar"))
		require.NoError(t, err)
		require.Equal(t, 6, n)
		rw.Header().Set("X-After", "done")

		require.Equal(t, responseFinishReset, rw.finishResponse())
	})

	t.Run("pending prefixed trailer partially written resets", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write) // HEADERS
		raw.EXPECT().Write([]byte{0, 6}).DoAndReturn(wire.Write) // DATA header
		raw.EXPECT().Write([]byte("foobar")).DoAndReturn(wire.Write)
		raw.EXPECT().Write(gomock.Any()).Return(2, os.ErrDeadlineExceeded) // partial trailer HEADERS

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		n, err := rw.Write([]byte("foobar"))
		require.NoError(t, err)
		require.Equal(t, 6, n)
		rw.Header().Set(http.TrailerPrefix+"X-After", "done")

		require.Equal(t, responseFinishReset, rw.finishResponse())
	})

	t.Run("announced nil trailer with prefixed value resets on deadline", func(t *testing.T) {
		// Repeat to catch map-iteration-order nondeterminism if both entries collide.
		for range 32 {
			var wire bytes.Buffer
			raw := NewMockDatagramStream(gomock.NewController(t))
			raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
			raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write) // HEADERS
			raw.EXPECT().Write([]byte{0, 6}).DoAndReturn(wire.Write) // DATA header
			raw.EXPECT().Write([]byte("foobar")).DoAndReturn(wire.Write)
			raw.EXPECT().Write(gomock.Any()).Return(0, os.ErrDeadlineExceeded) // trailer HEADERS

			str := newStream(raw, nil, nil, nil, nil)
			rw := newResponseWriter(str, nil, false, nil)
			rw.Header().Set("Trailer", "X-Result")
			rw.Header()["X-Result"] = nil
			n, err := rw.Write([]byte("foobar"))
			require.NoError(t, err)
			require.Equal(t, 6, n)
			require.NoError(t, rw.FlushError())
			rw.Header().Set(http.TrailerPrefix+"X-Result", "done")

			require.Equal(t, responseFinishReset, rw.finishResponse())
		}
	})

	t.Run("announced value with nil prefixed entry resets on deadline", func(t *testing.T) {
		for range 32 {
			var wire bytes.Buffer
			raw := NewMockDatagramStream(gomock.NewController(t))
			raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
			raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write) // HEADERS
			raw.EXPECT().Write([]byte{0, 6}).DoAndReturn(wire.Write) // DATA header
			raw.EXPECT().Write([]byte("foobar")).DoAndReturn(wire.Write)
			raw.EXPECT().Write(gomock.Any()).Return(0, os.ErrDeadlineExceeded) // trailer HEADERS

			str := newStream(raw, nil, nil, nil, nil)
			rw := newResponseWriter(str, nil, false, nil)
			rw.Header().Set("Trailer", "X-Result")
			n, err := rw.Write([]byte("foobar"))
			require.NoError(t, err)
			require.Equal(t, 6, n)
			require.NoError(t, rw.FlushError())
			rw.Header().Set("X-Result", "announced")
			rw.Header()[http.TrailerPrefix+"X-Result"] = nil

			require.Equal(t, responseFinishReset, rw.finishResponse())
		}
	})

	t.Run("announced and prefixed trailers merge deterministically without loss", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			prefixedKey string
		}{
			{name: "canonical prefixed key", prefixedKey: http.TrailerPrefix + "X-Result"},
			{name: "lowercase prefixed key", prefixedKey: http.TrailerPrefix + "x-result"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for range 16 {
					var wire bytes.Buffer
					raw := NewMockDatagramStream(gomock.NewController(t))
					raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
					raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write) // HEADERS
					raw.EXPECT().Write([]byte{0, 6}).DoAndReturn(wire.Write) // DATA header
					raw.EXPECT().Write([]byte("foobar")).DoAndReturn(wire.Write)
					raw.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
						n, _ := wire.Write(p)
						return n, os.ErrDeadlineExceeded
					})
					raw.EXPECT().Close().Return(nil)

					str := newStream(raw, nil, nil, nil, nil)
					rw := newResponseWriter(str, nil, false, nil)
					rw.Header().Set("Trailer", "X-Result")
					n, err := rw.Write([]byte("foobar"))
					require.NoError(t, err)
					require.Equal(t, 6, n)
					require.NoError(t, rw.FlushError())
					rw.Header().Add("X-Result", "a1")
					rw.Header().Add("X-Result", "a2")
					rw.Header().Add(tc.prefixedKey, "p1")
					rw.Header().Add(tc.prefixedKey, "p2")

					require.Equal(t, responseFinishClose, rw.finishResponse())
					require.NoError(t, str.Close())

					hdrs, body := decodeWireFrames(t, &wire)
					require.Len(t, hdrs, 2)
					require.Equal(t, "foobar", string(body))
					require.Equal(t, []string{"a1", "a2", "p1", "p2"}, hdrs[1]["x-result"])
				}
			})
		}
	})

	t.Run("complete bodyless response when final HEADERS also reports deadline finishes cleanly", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
			n, _ := wire.Write(p)
			return n, os.ErrDeadlineExceeded
		})
		raw.EXPECT().Close().Return(nil)

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.WriteHeader(http.StatusOK)

		require.Equal(t, responseFinishClose, rw.finishResponse())
		require.NoError(t, str.Close())

		hdrs, body := decodeWireFrames(t, &wire)
		require.Len(t, hdrs, 1)
		require.Equal(t, []string{"200"}, hdrs[0][":status"])
		require.Equal(t, []string{"0"}, hdrs[0]["content-length"])
		require.Empty(t, body)
	})

	t.Run("complete buffered body response when final DATA also reports deadline finishes cleanly", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			setupTrailers func(http.Header)
		}{
			{name: "no trailers"},
			{
				name: "declared unset and invalid trailers",
				setupTrailers: func(h http.Header) {
					h.Set("Trailer", "X-Unset")
					h.Set(http.TrailerPrefix+"Content-Length", "999")
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var wire bytes.Buffer
				raw := NewMockDatagramStream(gomock.NewController(t))
				raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
				raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write) // HEADERS
				raw.EXPECT().Write([]byte{0, 6}).DoAndReturn(wire.Write) // DATA header
				raw.EXPECT().Write([]byte("foobar")).DoAndReturn(func(p []byte) (int, error) {
					n, _ := wire.Write(p)
					return n, os.ErrDeadlineExceeded
				})
				raw.EXPECT().Close().Return(nil)

				str := newStream(raw, nil, nil, nil, nil)
				rw := newResponseWriter(str, nil, false, nil)
				if tc.setupTrailers != nil {
					tc.setupTrailers(rw.Header())
				}
				n, err := rw.Write([]byte("foobar"))
				require.NoError(t, err)
				require.Equal(t, 6, n)

				require.Equal(t, responseFinishClose, rw.finishResponse())
				require.NoError(t, str.Close())

				hdrs, body := decodeWireFrames(t, &wire)
				require.Len(t, hdrs, 1)
				require.Equal(t, []string{"200"}, hdrs[0][":status"])
				require.Equal(t, "foobar", string(body))
			})
		}
	})

	t.Run("complete response with trailers when final trailer write also reports deadline finishes cleanly", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write) // HEADERS
		raw.EXPECT().Write([]byte{0, 6}).DoAndReturn(wire.Write) // DATA header
		raw.EXPECT().Write([]byte("foobar")).DoAndReturn(wire.Write)
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
			n, _ := wire.Write(p)
			return n, os.ErrDeadlineExceeded
		})
		raw.EXPECT().Close().Return(nil)

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.Header().Set("Trailer", "X-After")
		n, err := rw.Write([]byte("foobar"))
		require.NoError(t, err)
		require.Equal(t, 6, n)
		rw.Header().Set("X-After", "done")

		require.Equal(t, responseFinishClose, rw.finishResponse())
		require.NoError(t, str.Close())

		hdrs, body := decodeWireFrames(t, &wire)
		require.Len(t, hdrs, 2)
		require.Equal(t, []string{"200"}, hdrs[0][":status"])
		require.Equal(t, "foobar", string(body))
		require.Equal(t, []string{"done"}, hdrs[1]["x-after"])
	})
}

func assertRawServerConnFollowUpOK(t *testing.T, ctx context.Context, client, server *quic.Conn, hconn *RawServerConn) {
	t.Helper()
	followStr, err := client.OpenStream()
	require.NoError(t, err)
	require.NoError(t, followStr.SetDeadline(time.Now().Add(scaleDuration(time.Second))))
	_, err = followStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://example.com/ok", nil)))
	require.NoError(t, err)
	require.NoError(t, followStr.Close())

	incoming, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	hconn.HandleRequestStream(incoming)

	hdrs := decodeHeader(t, followStr)
	require.Equal(t, []string{"200"}, hdrs[":status"])
	fp := frameParser{r: followStr}
	frame, err := fp.ParseNext(nil)
	require.NoError(t, err)
	require.Equal(t, &dataFrame{Length: 2}, frame)
	body := make([]byte, 2)
	_, err = io.ReadFull(followStr, body)
	require.NoError(t, err)
	require.Equal(t, "ok", string(body))
	_, err = fp.ParseNext(nil)
	require.ErrorIs(t, err, io.EOF)
}

func TestResponseWriterFinishResponseRealStreamDeadlines(t *testing.T) {
	assertFollowUpOK := assertRawServerConnFollowUpOK

	t.Run("unsent final headers resets and retains request body cleanup and connection", func(t *testing.T) {
		client, server := newConnPair(t)
		ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
		defer cancel()

		reqStr, err := client.OpenStream()
		require.NoError(t, err)
		require.NoError(t, reqStr.SetDeadline(time.Now().Add(scaleDuration(time.Second))))
		// Leave the request body open so ordinary handler-return cleanup must send STOP_SENDING(H3_NO_ERROR).
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodPost, "https://example.com/headers", nil)))
		require.NoError(t, err)

		s := &Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ok" {
					_, err := w.Write([]byte("ok"))
					require.NoError(t, err)
					return
				}
				require.NoError(t, http.NewResponseController(w).SetWriteDeadline(time.Now().Add(-time.Second)))
			}),
		}
		hconn, err := s.NewRawServerConn(server)
		require.NoError(t, err)
		incoming, err := server.AcceptStream(ctx)
		require.NoError(t, err)
		hconn.HandleRequestStream(incoming)

		_, err = io.ReadAll(reqStr)
		require.ErrorIs(t, err, &quic.StreamError{
			StreamID:  reqStr.StreamID(),
			ErrorCode: quic.StreamErrorCode(ErrCodeRequestCanceled),
			Remote:    true,
		})

		// Ordinary request-body cleanup must cancel the server's receive side with H3_NO_ERROR.
		select {
		case <-reqStr.Context().Done():
			require.ErrorIs(t, context.Cause(reqStr.Context()), &quic.StreamError{
				StreamID:  reqStr.StreamID(),
				ErrorCode: quic.StreamErrorCode(ErrCodeNoError),
				Remote:    true,
			})
		case <-ctx.Done():
			t.Fatal("timed out waiting for STOP_SENDING(H3_NO_ERROR) on unread request body")
		}

		assertFollowUpOK(t, ctx, client, server, hconn)
	})

	t.Run("unsent pending trailers resets and keeps connection usable", func(t *testing.T) {
		client, server := newConnPair(t)
		ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
		defer cancel()

		reqStr, err := client.OpenStream()
		require.NoError(t, err)
		require.NoError(t, reqStr.SetDeadline(time.Now().Add(scaleDuration(time.Second))))
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://example.com/trailers", nil)))
		require.NoError(t, err)
		require.NoError(t, reqStr.Close())

		bodyRead := make(chan struct{})
		handlerErrCh := make(chan error, 1)
		s := &Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ok" {
					_, err := w.Write([]byte("ok"))
					require.NoError(t, err)
					return
				}
				rc := http.NewResponseController(w)
				w.Header().Set("Trailer", "X-Result")
				if _, err := w.Write([]byte("foobar")); err != nil {
					handlerErrCh <- err
					return
				}
				if err := rc.Flush(); err != nil {
					handlerErrCh <- err
					return
				}
				select {
				case <-bodyRead:
				case <-ctx.Done():
					handlerErrCh <- ctx.Err()
					return
				}
				w.Header().Set("X-Result", "done")
				handlerErrCh <- rc.SetWriteDeadline(time.Now().Add(-time.Second))
			}),
		}
		hconn, err := s.NewRawServerConn(server)
		require.NoError(t, err)
		incoming, err := server.AcceptStream(ctx)
		require.NoError(t, err)
		handled := make(chan struct{})
		go func() {
			defer close(handled)
			hconn.HandleRequestStream(incoming)
		}()
		t.Cleanup(func() {
			cancel()
			<-handled
		})

		hdrs := decodeHeader(t, reqStr)
		require.Equal(t, []string{"200"}, hdrs[":status"])
		fp := frameParser{r: reqStr}
		frame, err := fp.ParseNext(nil)
		require.NoError(t, err)
		require.Equal(t, &dataFrame{Length: 6}, frame)
		body := make([]byte, 6)
		_, err = io.ReadFull(reqStr, body)
		require.NoError(t, err)
		require.Equal(t, "foobar", string(body))
		close(bodyRead)

		_, err = fp.ParseNext(nil)
		require.ErrorIs(t, err, &quic.StreamError{
			StreamID:  reqStr.StreamID(),
			ErrorCode: quic.StreamErrorCode(ErrCodeRequestCanceled),
			Remote:    true,
		})

		select {
		case <-handled:
			require.NoError(t, <-handlerErrCh)
		case <-ctx.Done():
			t.Fatal("timed out waiting for HandleRequestStream")
		}

		assertFollowUpOK(t, ctx, client, server, hconn)
	})

	t.Run("existing peer STOP_SENDING reset is preserved with expired write deadline", func(t *testing.T) {
		client, server := newConnPair(t)
		ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
		defer cancel()

		reqStr, err := client.OpenStream()
		require.NoError(t, err)
		require.NoError(t, reqStr.SetDeadline(time.Now().Add(scaleDuration(time.Second))))
		_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://example.com/stop", nil)))
		require.NoError(t, err)
		require.NoError(t, reqStr.Close())
		reqStr.CancelRead(quic.StreamErrorCode(ErrCodeExcessiveLoad))

		var flushErr error
		s := &Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ok" {
					_, err := w.Write([]byte("ok"))
					require.NoError(t, err)
					return
				}
				// Wait until the peer's STOP_SENDING(H3_EXCESSIVE_LOAD) has taken effect on the send side.
				select {
				case <-r.Context().Done():
				case <-ctx.Done():
					return
				}
				_, err := w.Write([]byte("foobar"))
				require.NoError(t, err)
				rc := http.NewResponseController(w)
				require.NoError(t, rc.SetWriteDeadline(time.Now().Add(-time.Second)))
				flushErr = rc.Flush()
			}),
		}
		hconn, err := s.NewRawServerConn(server)
		require.NoError(t, err)
		incoming, err := server.AcceptStream(ctx)
		require.NoError(t, err)
		hconn.HandleRequestStream(incoming)

		require.ErrorIs(t, flushErr, &Error{Remote: true, ErrorCode: ErrCodeExcessiveLoad})
		// SendStream must preserve the earlier peer reset code rather than replacing it with H3_REQUEST_CANCELLED.
		_, err = incoming.Write([]byte("after"))
		require.ErrorIs(t, err, &quic.StreamError{
			StreamID:  incoming.StreamID(),
			ErrorCode: quic.StreamErrorCode(ErrCodeExcessiveLoad),
			Remote:    true,
		})

		assertFollowUpOK(t, ctx, client, server, hconn)
	})
}

func TestResponseWriterTrailerDeclarationScope(t *testing.T) {
	t.Run("1xx excludes pre-populated Trailer key without committing it for final 200", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write).AnyTimes()
		raw.EXPECT().Close().Return(nil)

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.Header().Set("Trailer", "X-Result")
		rw.Header().Set("X-Result", "early-placeholder")
		rw.Header().Set(http.TrailerPrefix+"X-Prefixed", "prefixed-early")
		rw.WriteHeader(http.StatusEarlyHints)

		// Delete Trailer before final 200; X-Result must now be sent as an ordinary 200 header,
		// not suppressed from 200 or emitted as a trailer.
		rw.Header().Del("Trailer")
		rw.Header().Del(http.TrailerPrefix + "X-Prefixed")
		rw.Header().Set("X-Result", "normal-header")
		_, err := rw.Write([]byte("foobar"))
		require.NoError(t, err)
		require.Equal(t, responseFinishClose, rw.finishResponse())
		require.NoError(t, str.Close())

		hdrs, body := decodeWireFrames(t, &wire)
		require.Len(t, hdrs, 2) // 103 + 200 only; no trailer frame
		require.Equal(t, []string{"103"}, hdrs[0][":status"])
		require.NotContains(t, hdrs[0], "x-result")
		require.NotContains(t, hdrs[0], "trailer:x-prefixed")
		require.Equal(t, []string{"200"}, hdrs[1][":status"])
		require.NotContains(t, hdrs[1], "trailer")
		require.Equal(t, []string{"normal-header"}, hdrs[1]["x-result"])
		require.Equal(t, "foobar", string(body))
	})

	t.Run("multiple 1xx responses with replaced Trailer commit only final 200 declarations", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write).AnyTimes()
		raw.EXPECT().Close().Return(nil)

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.Header().Set("Trailer", "X-One")
		rw.Header().Set("X-One", "placeholder-1")
		rw.WriteHeader(http.StatusEarlyHints)

		rw.Header().Set("Trailer", "X-Two")
		rw.Header().Set("X-Two", "placeholder-2")
		rw.WriteHeader(http.StatusEarlyHints)

		// Replace Trailer again before final 200: X-One becomes an ordinary header,
		// X-Two is removed before flush and later set post-flush (must be ignored),
		// and X-Three is the only declared trailer in final 200.
		rw.Header().Set("Trailer", "X-Three")
		rw.Header().Set("X-One", "ordinary-200")
		rw.Header().Del("X-Two")
		rw.Header().Set("X-Three", "excluded-from-200")
		_, err := rw.Write([]byte("foobar"))
		require.NoError(t, err)
		require.NoError(t, rw.FlushError())

		rw.Header().Set("X-Two", "ignored-post-flush")
		rw.Header().Set("X-Three", "final-trailer")
		require.Equal(t, responseFinishClose, rw.finishResponse())
		require.NoError(t, str.Close())

		hdrs, body := decodeWireFrames(t, &wire)
		require.Len(t, hdrs, 4) // 103, 103, 200, trailers
		require.Equal(t, []string{"103"}, hdrs[0][":status"])
		require.NotContains(t, hdrs[0], "x-one")
		require.Equal(t, []string{"103"}, hdrs[1][":status"])
		require.NotContains(t, hdrs[1], "x-two")
		require.Equal(t, []string{"200"}, hdrs[2][":status"])
		require.Equal(t, []string{"X-Three"}, hdrs[2]["trailer"])
		require.Equal(t, []string{"ordinary-200"}, hdrs[2]["x-one"])
		require.NotContains(t, hdrs[2], "x-three")
		require.Equal(t, map[string][]string{"x-three": {"final-trailer"}}, hdrs[3])
		require.Equal(t, "foobar", string(body))
	})

	t.Run("byte-0 deadline retry with deleted Trailer finishes cleanly without stale trailer", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).Return(0, os.ErrDeadlineExceeded) // byte-0 failed 200 HEADERS
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write)           // retried 200 HEADERS
		raw.EXPECT().Write([]byte{0, 6}).DoAndReturn(wire.Write)           // DATA header
		raw.EXPECT().Write([]byte("foobar")).DoAndReturn(wire.Write)       // DATA payload
		// No trailer write must be attempted during finishResponse even if a deadline would fail writes.
		raw.EXPECT().Close().Return(nil)

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.Header().Set("Trailer", "X-Removed, X-Post")
		_, err := rw.Write([]byte("foobar"))
		require.NoError(t, err)
		require.ErrorIs(t, rw.FlushError(), os.ErrDeadlineExceeded)

		// Handler recovers, removes Trailer, sets X-Removed before retry, and retries flush.
		rw.Header().Del("Trailer")
		rw.Header().Set("X-Removed", "ordinary-header")
		require.NoError(t, rw.FlushError())

		// Post-flush ordinary header matching the abandoned Trailer must not trigger a trailer write.
		rw.Header().Set("X-Post", "ignored-post-flush")
		require.Equal(t, responseFinishClose, rw.finishResponse())
		require.NoError(t, str.Close())

		hdrs, body := decodeWireFrames(t, &wire)
		require.Len(t, hdrs, 1) // retried 200 only; no trailer frame
		require.Equal(t, []string{"200"}, hdrs[0][":status"])
		require.NotContains(t, hdrs[0], "trailer")
		require.Equal(t, []string{"ordinary-header"}, hdrs[0]["x-removed"])
		require.Equal(t, "foobar", string(body))
	})

	t.Run("byte-0 deadline retry with replaced Trailer commits only replacement", func(t *testing.T) {
		var wire bytes.Buffer
		raw := NewMockDatagramStream(gomock.NewController(t))
		raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
		raw.EXPECT().Write(gomock.Any()).Return(0, os.ErrDeadlineExceeded) // byte-0 failed 200 HEADERS
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write)           // retried 200 HEADERS
		raw.EXPECT().Write([]byte{0, 6}).DoAndReturn(wire.Write)           // DATA header
		raw.EXPECT().Write([]byte("foobar")).DoAndReturn(wire.Write)       // DATA payload
		raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write)           // trailer HEADERS
		raw.EXPECT().Close().Return(nil)

		str := newStream(raw, nil, nil, nil, nil)
		rw := newResponseWriter(str, nil, false, nil)
		rw.Header().Set("Trailer", "X-Old")
		_, err := rw.Write([]byte("foobar"))
		require.NoError(t, err)
		require.ErrorIs(t, rw.FlushError(), os.ErrDeadlineExceeded)

		rw.Header().Set("Trailer", "X-New")
		rw.Header().Set("X-Old", "now-header")
		require.NoError(t, rw.FlushError())

		rw.Header().Set("X-New", "committed")
		require.Equal(t, responseFinishClose, rw.finishResponse())
		require.NoError(t, str.Close())

		hdrs, body := decodeWireFrames(t, &wire)
		require.Len(t, hdrs, 2)
		require.Equal(t, []string{"X-New"}, hdrs[0]["trailer"])
		require.Equal(t, []string{"now-header"}, hdrs[0]["x-old"])
		require.Equal(t, map[string][]string{"x-new": {"committed"}}, hdrs[1])
		require.Equal(t, "foobar", string(body))
	})

	t.Run("full final HEADERS accepted alongside deadline commits Trailer declarations", func(t *testing.T) {
		for _, failTrailerWrite := range []bool{false, true} {
			name := "emits committed trailer after recovery"
			if failTrailerWrite {
				name = "resets when expired deadline blocks committed trailer"
			}
			t.Run(name, func(t *testing.T) {
				var wire bytes.Buffer
				raw := NewMockDatagramStream(gomock.NewController(t))
				raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
				raw.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
					n, _ := wire.Write(p)
					return n, os.ErrDeadlineExceeded
				})
				raw.EXPECT().Write([]byte{0, 6}).DoAndReturn(wire.Write)
				raw.EXPECT().Write([]byte("foobar")).DoAndReturn(wire.Write)
				if failTrailerWrite {
					raw.EXPECT().Write(gomock.Any()).Return(0, os.ErrDeadlineExceeded)
				} else {
					raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write)
					raw.EXPECT().Close().Return(nil)
				}

				str := newStream(raw, nil, nil, nil, nil)
				rw := newResponseWriter(str, nil, false, nil)
				rw.Header().Set("Trailer", "X-Result")
				_, err := rw.Write([]byte("foobar"))
				require.NoError(t, err)
				require.ErrorIs(t, rw.FlushError(), os.ErrDeadlineExceeded)

				// Mutating or deleting Trailer after QUIC accepted final HEADERS must not discard committed declarations.
				rw.Header().Del("Trailer")
				require.NoError(t, rw.FlushError())
				rw.Header().Set("X-Result", "committed")

				if failTrailerWrite {
					require.Equal(t, responseFinishReset, rw.finishResponse())
					return
				}
				require.Equal(t, responseFinishClose, rw.finishResponse())
				require.NoError(t, str.Close())

				hdrs, body := decodeWireFrames(t, &wire)
				require.Len(t, hdrs, 2)
				require.Equal(t, []string{"X-Result"}, hdrs[0]["trailer"])
				require.Equal(t, map[string][]string{"x-result": {"committed"}}, hdrs[1])
				require.Equal(t, "foobar", string(body))
			})
		}
	})

	t.Run("stale removed Trailer does not leak into same-named TrailerPrefix merge", func(t *testing.T) {
		for range 16 {
			var wire bytes.Buffer
			raw := NewMockDatagramStream(gomock.NewController(t))
			raw.EXPECT().StreamID().Return(quic.StreamID(0)).AnyTimes()
			raw.EXPECT().Write(gomock.Any()).DoAndReturn(wire.Write).AnyTimes()
			raw.EXPECT().Close().Return(nil)

			str := newStream(raw, nil, nil, nil, nil)
			rw := newResponseWriter(str, nil, false, nil)
			rw.Header().Set("Trailer", "X-Result")
			rw.WriteHeader(http.StatusEarlyHints)
			rw.Header().Del("Trailer")
			_, err := rw.Write([]byte("foobar"))
			require.NoError(t, err)
			require.NoError(t, rw.FlushError())

			rw.Header().Set("X-Result", "stale-ordinary")
			rw.Header().Set(http.TrailerPrefix+"X-Result", "prefixed-only")
			require.Equal(t, responseFinishClose, rw.finishResponse())
			require.NoError(t, str.Close())

			hdrs, body := decodeWireFrames(t, &wire)
			require.Len(t, hdrs, 3) // 103, 200, prefixed trailer
			require.Equal(t, map[string][]string{"x-result": {"prefixed-only"}}, hdrs[2])
			require.Equal(t, "foobar", string(body))
		}
	})
}

func TestResponseWriterTrailerDeclarationScopeRealStream(t *testing.T) {
	for _, expireDeadline := range []bool{false, true} {
		name := "1xx then deleted Trailer emits no undeclared trailer"
		if expireDeadline {
			name = "1xx then deleted Trailer finishes cleanly under expired post-flush write deadline"
		}
		t.Run(name, func(t *testing.T) {
			client, server := newConnPair(t)
			ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
			defer cancel()

			reqStr, err := client.OpenStream()
			require.NoError(t, err)
			require.NoError(t, reqStr.SetDeadline(time.Now().Add(scaleDuration(time.Second))))
			_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodGet, "https://example.com/1xx-del", nil)))
			require.NoError(t, err)
			require.NoError(t, reqStr.Close())

			bodyRead := make(chan struct{})
			handlerErrCh := make(chan error, 1)
			s := &Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/ok" {
						_, err := w.Write([]byte("ok"))
						require.NoError(t, err)
						return
					}
					rc := http.NewResponseController(w)
					w.Header().Set("Trailer", "X-Result")
					w.WriteHeader(http.StatusEarlyHints)
					w.Header().Del("Trailer")
					if _, err := w.Write([]byte("foobar")); err != nil {
						handlerErrCh <- err
						return
					}
					if err := rc.Flush(); err != nil {
						handlerErrCh <- err
						return
					}
					select {
					case <-bodyRead:
					case <-ctx.Done():
						handlerErrCh <- ctx.Err()
						return
					}
					w.Header().Set("X-Result", "ordinary-post-flush")
					if expireDeadline {
						handlerErrCh <- rc.SetWriteDeadline(time.Now().Add(-time.Second))
						return
					}
					handlerErrCh <- nil
				}),
			}
			hconn, err := s.NewRawServerConn(server)
			require.NoError(t, err)
			incoming, err := server.AcceptStream(ctx)
			require.NoError(t, err)
			handled := make(chan struct{})
			go func() {
				defer close(handled)
				hconn.HandleRequestStream(incoming)
			}()
			t.Cleanup(func() {
				cancel()
				<-handled
			})

			h103 := decodeHeader(t, reqStr)
			require.Equal(t, []string{"103"}, h103[":status"])
			h200 := decodeHeader(t, reqStr)
			require.Equal(t, []string{"200"}, h200[":status"])
			require.NotContains(t, h200, "trailer")

			fp := frameParser{r: reqStr}
			frame, err := fp.ParseNext(nil)
			require.NoError(t, err)
			require.Equal(t, &dataFrame{Length: 6}, frame)
			body := make([]byte, 6)
			_, err = io.ReadFull(reqStr, body)
			require.NoError(t, err)
			require.Equal(t, "foobar", string(body))
			close(bodyRead)

			_, err = fp.ParseNext(nil)
			require.ErrorIs(t, err, io.EOF)

			select {
			case <-handled:
				require.NoError(t, <-handlerErrCh)
			case <-ctx.Done():
				t.Fatal("timed out waiting for HandleRequestStream")
			}

			assertRawServerConnFollowUpOK(t, ctx, client, server, hconn)
		})
	}
}
