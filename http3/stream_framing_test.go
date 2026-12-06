package http3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/quicvarint"
	"github.com/quic-go/qpack"
	"github.com/stretchr/testify/require"
)

func waitForPeerAppError(t *testing.T, ctx context.Context, conn *quic.Conn, wantCode ErrCode) {
	t.Helper()
	select {
	case <-conn.Context().Done():
		require.ErrorIs(t, context.Cause(conn.Context()), &quic.ApplicationError{
			Remote:    true,
			ErrorCode: quic.ApplicationErrorCode(wantCode),
		})
	case <-ctx.Done():
		t.Fatalf("timed out waiting for peer connection close %s", wantCode)
	}
}

func assertSiblingStreamUsable(t *testing.T, ctx context.Context, client, server *quic.Conn) {
	t.Helper()
	require.NoError(t, client.Context().Err())
	require.NoError(t, server.Context().Err())
	s, err := client.OpenStream()
	require.NoError(t, err)
	_, err = s.Write([]byte("ok"))
	require.NoError(t, err)
	require.NoError(t, s.Close())

	peer, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(scaleDuration(time.Second))))
	got, err := io.ReadAll(peer)
	require.NoError(t, err)
	require.Equal(t, "ok", string(got))
}

func TestStreamLiveFramingValidBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name         string
		wire         []byte
		want         string
		separateRead bool
	}{
		{
			name: "complete DATA same-read EOF",
			wire: getDataFrame([]byte("abc")),
			want: "abc",
		},
		{
			name:         "complete DATA next-read EOF",
			wire:         getDataFrame([]byte("abc")),
			want:         "abc",
			separateRead: true,
		},
		{
			name: "empty body",
			wire: nil,
			want: "",
		},
		{
			name: "zero-length DATA frame",
			wire: getDataFrame(nil),
			want: "",
		},
		{
			name: "complete unknown frame after DATA",
			wire: append(getDataFrame([]byte("abc")), 0x21, 3, 'e', 'x', 't'),
			want: "abc",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newConnPair(t)
			ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
			defer cancel()

			cc := (&Transport{}).NewClientConn(client)
			reqStr, err := cc.OpenRequestStream(ctx)
			require.NoError(t, err)
			require.NoError(t, reqStr.SendRequestHeader(httptest.NewRequest(http.MethodGet, "https://example.com", nil)))
			require.NoError(t, reqStr.Close())

			srvStr, err := server.AcceptStream(ctx)
			require.NoError(t, err)

			if tc.separateRead {
				_, err = srvStr.Write(append(encodeResponse(t, http.StatusOK), tc.wire...))
				require.NoError(t, err)

				rsp, err := reqStr.ReadResponse()
				require.NoError(t, err)
				defer rsp.Body.Close()

				buf := make([]byte, len(tc.want))
				_, err = io.ReadFull(rsp.Body, buf)
				require.NoError(t, err)
				require.Equal(t, tc.want, string(buf))

				// Deliver FIN separately after payload bytes were already read.
				require.NoError(t, srvStr.Close())
				n, err := rsp.Body.Read(make([]byte, 8))
				require.Zero(t, n)
				require.ErrorIs(t, err, io.EOF)
			} else {
				_, err = srvStr.Write(append(encodeResponse(t, http.StatusOK), tc.wire...))
				require.NoError(t, err)
				require.NoError(t, srvStr.Close())

				rsp, err := reqStr.ReadResponse()
				require.NoError(t, err)
				defer rsp.Body.Close()

				// Ensure FIN arrived with the buffered payload before reading.
				if len(tc.wire) > 0 {
					_, peekErr := reqStr.str.QUICStream().Peek(make([]byte, len(tc.wire)+16))
					require.ErrorIs(t, peekErr, io.EOF)
				}
				got, err := io.ReadAll(rsp.Body)
				require.NoError(t, err)
				require.Equal(t, tc.want, string(got))
			}

			assertSiblingStreamUsable(t, ctx, client, server)
		})
	}
}

func TestStreamLiveFramingTruncatedClosesWithFrameError(t *testing.T) {
	for _, tc := range []struct {
		name         string
		wire         []byte
		wantPrefix   string
		separateRead bool
	}{
		{
			name:       "truncated multi-byte frame type",
			wire:       append(getDataFrame([]byte("abc")), 0x40),
			wantPrefix: "abc",
		},
		{
			name:       "truncated frame length missing",
			wire:       append(getDataFrame([]byte("abc")), 0x00),
			wantPrefix: "abc",
		},
		{
			name:       "truncated multi-byte frame length",
			wire:       append(getDataFrame([]byte("abc")), 0x00, 0x40),
			wantPrefix: "abc",
		},
		{
			name:       "truncated unknown frame payload",
			wire:       append(getDataFrame([]byte("abc")), 0x21, 6, 'f', 'o', 'o'),
			wantPrefix: "abc",
		},
		{
			name:       "declared DATA frame with zero payload bytes",
			wire:       (&dataFrame{Length: 5}).Append(nil),
			wantPrefix: "",
		},
		{
			name:       "truncated DATA payload same-read EOF",
			wire:       append((&dataFrame{Length: 8}).Append(nil), []byte("abc")...),
			wantPrefix: "abc",
		},
		{
			name:         "truncated DATA payload next-read EOF",
			wire:         append((&dataFrame{Length: 8}).Append(nil), []byte("abc")...),
			wantPrefix:   "abc",
			separateRead: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newConnPair(t)
			ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
			defer cancel()

			cc := (&Transport{}).NewClientConn(client)
			reqStr, err := cc.OpenRequestStream(ctx)
			require.NoError(t, err)
			require.NoError(t, reqStr.SendRequestHeader(httptest.NewRequest(http.MethodGet, "https://example.com", nil)))
			require.NoError(t, reqStr.Close())

			srvStr, err := server.AcceptStream(ctx)
			require.NoError(t, err)

			if tc.separateRead {
				_, err = srvStr.Write(append(encodeResponse(t, http.StatusOK), tc.wire...))
				require.NoError(t, err)

				rsp, err := reqStr.ReadResponse()
				require.NoError(t, err)
				defer rsp.Body.Close()

				// Read available prefix first without EOF.
				buf := make([]byte, len(tc.wantPrefix))
				_, err = io.ReadFull(rsp.Body, buf)
				require.NoError(t, err)
				require.Equal(t, tc.wantPrefix, string(buf))

				// Now send FIN mid-frame; next Read must return io.ErrUnexpectedEOF.
				require.NoError(t, srvStr.Close())
				n, err := rsp.Body.Read(make([]byte, 8))
				require.Zero(t, n)
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)

				// Sticky on repeated read.
				n, err = rsp.Body.Read(make([]byte, 8))
				require.Zero(t, n)
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			} else {
				_, err = srvStr.Write(append(encodeResponse(t, http.StatusOK), tc.wire...))
				require.NoError(t, err)
				require.NoError(t, srvStr.Close())

				rsp, err := reqStr.ReadResponse()
				require.NoError(t, err)
				defer rsp.Body.Close()

				// Synchronize so the full truncated wire bytes + FIN are buffered before reading.
				_, peekErr := reqStr.str.QUICStream().Peek(make([]byte, len(tc.wire)+16))
				require.ErrorIs(t, peekErr, io.EOF)

				if tc.name == "truncated DATA payload same-read EOF" {
					// Single Read delivers available prefix alongside io.ErrUnexpectedEOF even
					// when QUIC transmitted Write and Close in separate STREAM frames.
					reqStr.str.datagramStream = &coalesceEOFStream{
						stateTrackingStream: reqStr.str.datagramStream.(*stateTrackingStream),
					}
					buf := make([]byte, 16)
					n, err := rsp.Body.Read(buf)
					require.Equal(t, tc.wantPrefix, string(buf[:n]))
					require.ErrorIs(t, err, io.ErrUnexpectedEOF)
				} else {
					got, err := io.ReadAll(rsp.Body)
					require.Equal(t, tc.wantPrefix, string(got))
					require.ErrorIs(t, err, io.ErrUnexpectedEOF)
				}

				// Sticky on repeated read.
				n, err := rsp.Body.Read(make([]byte, 8))
				require.Zero(t, n)
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			}

			waitForPeerAppError(t, ctx, server, ErrCodeFrameError)
			require.ErrorIs(t, context.Cause(client.Context()), &quic.ApplicationError{
				Remote:    false,
				ErrorCode: quic.ApplicationErrorCode(ErrCodeFrameError),
			})
		})
	}
}

func TestStreamLiveFramingTruncatedInitialHeaderAndRequestBody(t *testing.T) {
	t.Run("client ReadResponse truncated initial frame header", func(t *testing.T) {
		client, server := newConnPair(t)
		ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
		defer cancel()

		cc := (&Transport{}).NewClientConn(client)
		reqStr, err := cc.OpenRequestStream(ctx)
		require.NoError(t, err)
		require.NoError(t, reqStr.SendRequestHeader(httptest.NewRequest(http.MethodGet, "https://example.com", nil)))
		require.NoError(t, reqStr.Close())

		srvStr, err := server.AcceptStream(ctx)
		require.NoError(t, err)
		_, err = srvStr.Write([]byte{0x01}) // HEADERS type without length
		require.NoError(t, err)
		require.NoError(t, srvStr.Close())

		_, err = reqStr.ReadResponse()
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		waitForPeerAppError(t, ctx, server, ErrCodeFrameError)
	})

	t.Run("server HandleRequestStream truncated initial frame header", func(t *testing.T) {
		client, server := newConnPair(t)
		ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
		defer cancel()

		s := &Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("handler must not be invoked for truncated initial frame header")
		})}
		hconn, err := s.NewRawServerConn(server)
		require.NoError(t, err)

		cliStr, err := client.OpenStream()
		require.NoError(t, err)
		_, err = cliStr.Write([]byte{0x01}) // HEADERS type without length
		require.NoError(t, err)
		require.NoError(t, cliStr.Close())

		incoming, err := server.AcceptStream(ctx)
		require.NoError(t, err)
		hconn.HandleRequestStream(incoming)

		waitForPeerAppError(t, ctx, client, ErrCodeFrameError)
	})

	t.Run("server request body truncated DATA payload", func(t *testing.T) {
		client, server := newConnPair(t)
		ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
		defer cancel()

		bodyRes := make(chan struct {
			data string
			err  error
		}, 1)
		s := &Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			data, err := io.ReadAll(r.Body)
			bodyRes <- struct {
				data string
				err  error
			}{data: string(data), err: err}
		})}
		hconn, err := s.NewRawServerConn(server)
		require.NoError(t, err)

		cliStr, err := client.OpenStream()
		require.NoError(t, err)
		wire := append(encodeRequest(t, httptest.NewRequest(http.MethodPost, "https://example.com", nil)), (&dataFrame{Length: 8}).Append(nil)...)
		wire = append(wire, []byte("abc")...)
		_, err = cliStr.Write(wire)
		require.NoError(t, err)
		require.NoError(t, cliStr.Close())

		incoming, err := server.AcceptStream(ctx)
		require.NoError(t, err)
		hconn.HandleRequestStream(incoming)

		res := <-bodyRes
		require.Equal(t, "abc", res.data)
		require.ErrorIs(t, res.err, io.ErrUnexpectedEOF)
		waitForPeerAppError(t, ctx, client, ErrCodeFrameError)
	})
}

func TestStreamLiveFramingPeerResetRetainsStreamError(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire []byte
	}{
		{
			name: "reset mid-DATA payload",
			wire: append((&dataFrame{Length: 8}).Append(nil), []byte("abc")...),
		},
		{
			name: "reset mid-frame header",
			wire: append(getDataFrame([]byte("abc")), 0x00),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newConnPair(t)
			ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
			defer cancel()

			cc := (&Transport{}).NewClientConn(client)
			reqStr, err := cc.OpenRequestStream(ctx)
			require.NoError(t, err)
			require.NoError(t, reqStr.SendRequestHeader(httptest.NewRequest(http.MethodGet, "https://example.com", nil)))
			require.NoError(t, reqStr.Close())

			srvStr, err := server.AcceptStream(ctx)
			require.NoError(t, err)
			_, err = srvStr.Write(append(encodeResponse(t, http.StatusOK), tc.wire...))
			require.NoError(t, err)

			rsp, err := reqStr.ReadResponse()
			require.NoError(t, err)
			defer rsp.Body.Close()

			// Wait for the partial bytes to be read, then reset the stream instead of FIN.
			buf := make([]byte, 3)
			_, err = io.ReadFull(rsp.Body, buf)
			require.NoError(t, err)
			require.Equal(t, "abc", string(buf))

			srvStr.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))

			_, err = io.ReadAll(rsp.Body)
			require.NotErrorIs(t, err, io.ErrUnexpectedEOF)
			require.ErrorIs(t, err, &Error{
				Remote:    true,
				ErrorCode: ErrCodeRequestCanceled,
			})

			assertSiblingStreamUsable(t, ctx, client, server)
		})
	}
}

func TestClientConnGoAwayFinalFrameOrdering(t *testing.T) {
	for _, tc := range []struct {
		name              string
		wire              []byte
		initialTruncated  bool
		separateRead      bool
		finAfterResponse  bool
		closeBodyOnEOF    bool
		coalesceParserEOF bool
		wantBody          string
		wantErr           error
		wantErrContains   string
		wantPeerCloseCode ErrCode
	}{
		{
			name:              "truncated DATA payload same-read EOF closes with H3_FRAME_ERROR",
			wire:              append((&dataFrame{Length: 8}).Append(nil), []byte("abc")...),
			wantBody:          "abc",
			wantErr:           io.ErrUnexpectedEOF,
			wantPeerCloseCode: ErrCodeFrameError,
		},
		{
			name:              "truncated DATA payload with Body.Close on EOF still closes with H3_FRAME_ERROR",
			wire:              append((&dataFrame{Length: 8}).Append(nil), []byte("abc")...),
			closeBodyOnEOF:    true,
			wantBody:          "abc",
			wantErr:           io.ErrUnexpectedEOF,
			wantPeerCloseCode: ErrCodeFrameError,
		},
		{
			name:              "truncated DATA payload next-read EOF closes with H3_FRAME_ERROR",
			wire:              append((&dataFrame{Length: 8}).Append(nil), []byte("abc")...),
			separateRead:      true,
			wantBody:          "abc",
			wantErr:           io.ErrUnexpectedEOF,
			wantPeerCloseCode: ErrCodeFrameError,
		},
		{
			name:              "declared DATA with zero payload bytes closes with H3_FRAME_ERROR",
			wire:              (&dataFrame{Length: 5}).Append(nil),
			wantBody:          "",
			wantErr:           io.ErrUnexpectedEOF,
			wantPeerCloseCode: ErrCodeFrameError,
		},
		{
			name:              "truncated frame length closes with H3_FRAME_ERROR",
			wire:              append(getDataFrame([]byte("abc")), 0x00),
			wantBody:          "abc",
			wantErr:           io.ErrUnexpectedEOF,
			wantPeerCloseCode: ErrCodeFrameError,
		},
		{
			name:              "truncated frame type closes with H3_FRAME_ERROR",
			wire:              append(getDataFrame([]byte("abc")), 0x40),
			wantBody:          "abc",
			wantErr:           io.ErrUnexpectedEOF,
			wantPeerCloseCode: ErrCodeFrameError,
		},
		{
			name:              "truncated initial response header closes with H3_FRAME_ERROR",
			wire:              []byte{0x01},
			initialTruncated:  true,
			wantErr:           io.ErrUnexpectedEOF,
			wantPeerCloseCode: ErrCodeFrameError,
		},
		{
			name:              "complete final DATA same-read EOF closes with H3_NO_ERROR",
			wire:              getDataFrame([]byte("abc")),
			wantBody:          "abc",
			wantPeerCloseCode: ErrCodeNoError,
		},
		{
			name:              "complete final DATA next-read EOF closes with H3_NO_ERROR",
			wire:              getDataFrame([]byte("abc")),
			separateRead:      true,
			wantBody:          "abc",
			wantPeerCloseCode: ErrCodeNoError,
		},
		{
			name:              "inconsistent-length GOAWAY with FIN retires final stream before Body.Close",
			wire:              []byte{0x07, 0x02, 0x00},
			finAfterResponse:  true,
			coalesceParserEOF: true,
			wantErrContains:   "GOAWAY frame: inconsistent length",
			wantPeerCloseCode: ErrCodeNoError,
		},
		{
			name:              "oversized trailer header with FIN retires final stream before Body.Close",
			wire:              (&headersFrame{Length: defaultMaxResponseHeaderBytes + 1}).Append(nil),
			coalesceParserEOF: true,
			wantErrContains:   "HEADERS frame too large",
			wantPeerCloseCode: ErrCodeNoError,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newConnPair(t)
			ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
			defer cancel()

			cc := (&Transport{}).NewClientConn(client)
			reqStr, err := cc.OpenRequestStream(ctx)
			require.NoError(t, err)
			require.NoError(t, reqStr.SendRequestHeader(httptest.NewRequest(http.MethodGet, "https://example.com", nil)))
			// Close send half so receive completion is the sole remaining stream obligation.
			require.NoError(t, reqStr.Close())

			srvStr, err := server.AcceptStream(ctx)
			require.NoError(t, err)

			// Server sends SETTINGS + GOAWAY while stream 0 is the only active stream.
			ctrlBytes := quicvarint.Append(nil, streamTypeControlStream)
			ctrlBytes = (&settingsFrame{}).Append(ctrlBytes)
			ctrlBytes = (&goAwayFrame{StreamID: 4}).Append(ctrlBytes)
			ctrlStr, err := server.OpenUniStream()
			require.NoError(t, err)
			_, err = ctrlStr.Write(ctrlBytes)
			require.NoError(t, err)

			select {
			case <-cc.goAwayCtx.Done():
			case <-ctx.Done():
				t.Fatal("timed out waiting for client to process GOAWAY")
			}
			require.NoError(t, client.Context().Err(), "connection must stay open while final stream is active")

			if tc.initialTruncated {
				_, err = srvStr.Write(tc.wire)
				require.NoError(t, err)
				require.NoError(t, srvStr.Close())

				_, err = reqStr.ReadResponse()
				require.ErrorIs(t, err, tc.wantErr)
			} else if tc.separateRead {
				_, err = srvStr.Write(append(encodeResponse(t, http.StatusOK), tc.wire...))
				require.NoError(t, err)

				rsp, err := reqStr.ReadResponse()
				require.NoError(t, err)
				defer rsp.Body.Close()

				buf := make([]byte, len(tc.wantBody))
				_, err = io.ReadFull(rsp.Body, buf)
				require.NoError(t, err)
				require.Equal(t, tc.wantBody, string(buf))

				require.NoError(t, srvStr.Close())
				n, err := rsp.Body.Read(make([]byte, 8))
				require.Zero(t, n)
				if tc.wantErr != nil {
					require.ErrorIs(t, err, tc.wantErr)
				} else {
					require.ErrorIs(t, err, io.EOF)
				}
			} else {
				_, err = srvStr.Write(append(encodeResponse(t, http.StatusOK), tc.wire...))
				require.NoError(t, err)
				if !tc.finAfterResponse {
					require.NoError(t, srvStr.Close())
				}

				rsp, err := reqStr.ReadResponse()
				require.NoError(t, err)
				defer rsp.Body.Close()

				if tc.finAfterResponse {
					require.NoError(t, srvStr.Close())
				}
				_, peekErr := reqStr.str.QUICStream().Peek(make([]byte, len(tc.wire)+16))
				require.ErrorIs(t, peekErr, io.EOF)

				if tc.coalesceParserEOF {
					// Peek established that FIN is buffered. Consume it with the
					// final parser byte before the framing error is returned.
					sts := reqStr.str.datagramStream.(*stateTrackingStream)
					reader := reqStr.str.frameParser.r.(*tracingReader)
					reader.Reader = unclassifiedReader{r: &coalesceEOFStream{stateTrackingStream: sts}}
				}

				if tc.closeBodyOnEOF {
					sts := reqStr.str.datagramStream.(*stateTrackingStream)
					reqStr.str.datagramStream = &cancelOnEOFStream{
						stateTrackingStream: sts,
						onEOF: func() {
							_ = rsp.Body.Close()
						},
					}
				}

				got, err := io.ReadAll(rsp.Body)
				require.Equal(t, tc.wantBody, string(got))
				switch {
				case tc.wantErr != nil:
					require.ErrorIs(t, err, tc.wantErr)
				case tc.wantErrContains != "":
					require.ErrorContains(t, err, tc.wantErrContains)
					require.False(t, cc.rawConn.hasActiveStreams(), "consumed FIN on terminal parser error must retire stream before Body.Close")
				default:
					require.NoError(t, err)
				}
			}

			waitForPeerAppError(t, ctx, server, tc.wantPeerCloseCode)
			require.ErrorIs(t, context.Cause(client.Context()), &quic.ApplicationError{
				Remote:    false,
				ErrorCode: quic.ApplicationErrorCode(tc.wantPeerCloseCode),
			})
		})
	}
}

func TestBodyTruncatedDataFramePrecedesContentLengthOverrun(t *testing.T) {
	t.Run("same-read FIN returns ErrUnexpectedEOF and H3_FRAME_ERROR", func(t *testing.T) {
		client, server := newConnPair(t)
		ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
		defer cancel()

		cc := (&Transport{}).NewClientConn(client)
		reqStr, err := cc.OpenRequestStream(ctx)
		require.NoError(t, err)
		require.NoError(t, reqStr.SendRequestHeader(httptest.NewRequest(http.MethodGet, "https://example.com", nil)))
		require.NoError(t, reqStr.Close())

		srvStr, err := server.AcceptStream(ctx)
		require.NoError(t, err)

		headers := encodeHeaderFields(t, []qpack.HeaderField{
			{Name: ":status", Value: "200"},
			{Name: "content-length", Value: "3"},
		})
		wire := append(headers, (&dataFrame{Length: 8}).Append(nil)...)
		wire = append(wire, []byte("abc")...)
		_, err = srvStr.Write(wire)
		require.NoError(t, err)

		rsp, err := reqStr.ReadResponse()
		require.NoError(t, err)
		defer rsp.Body.Close()
		require.Equal(t, int64(3), rsp.ContentLength)

		// Close after ReadResponse so FIN arrives in a separate STREAM frame, then
		// synchronize with Peek and coalesce EOF onto the exact Content-Length read.
		require.NoError(t, srvStr.Close())
		_, peekErr := reqStr.str.QUICStream().Peek(make([]byte, 32))
		require.ErrorIs(t, peekErr, io.EOF)
		reqStr.str.datagramStream = &coalesceEOFStream{
			stateTrackingStream: reqStr.str.datagramStream.(*stateTrackingStream),
		}

		buf := make([]byte, 16)
		n, err := rsp.Body.Read(buf)
		require.Equal(t, "abc", string(buf[:n]))
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		require.NotErrorIs(t, err, errTooMuchData)

		// Sticky io.ErrUnexpectedEOF on repeat read rather than flipping to errTooMuchData.
		n, err = rsp.Body.Read(buf)
		require.Zero(t, n)
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		require.NotErrorIs(t, err, errTooMuchData)

		waitForPeerAppError(t, ctx, server, ErrCodeFrameError)
	})

	t.Run("FIN withheld preserves immediate errTooMuchData and H3_MESSAGE_ERROR", func(t *testing.T) {
		client, server := newConnPair(t)
		ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
		defer cancel()

		cc := (&Transport{}).NewClientConn(client)
		reqStr, err := cc.OpenRequestStream(ctx)
		require.NoError(t, err)
		require.NoError(t, reqStr.SendRequestHeader(httptest.NewRequest(http.MethodGet, "https://example.com", nil)))
		require.NoError(t, reqStr.Close())

		srvStr, err := server.AcceptStream(ctx)
		require.NoError(t, err)

		headers := encodeHeaderFields(t, []qpack.HeaderField{
			{Name: ":status", Value: "200"},
			{Name: "content-length", Value: "3"},
		})
		wire := append(headers, (&dataFrame{Length: 8}).Append(nil)...)
		wire = append(wire, []byte("abc")...)
		_, err = srvStr.Write(wire)
		require.NoError(t, err)

		rsp, err := reqStr.ReadResponse()
		require.NoError(t, err)
		defer rsp.Body.Close()

		buf := make([]byte, 16)
		n, err := rsp.Body.Read(buf)
		require.Equal(t, "abc", string(buf[:n]))
		require.ErrorIs(t, err, errTooMuchData)

		expectStreamWriteReset(t, srvStr, quic.StreamErrorCode(ErrCodeMessageError))
		assertSiblingStreamUsable(t, ctx, client, server)
	})
}

// coalesceEOFStream wraps a stateTrackingStream whose remaining bytes and FIN
// are already buffered (confirmed via Peek) so readDeferringEOF returns the
// available prefix alongside io.EOF in a single call even when QUIC split
// Write and Close across separate STREAM frames.
type coalesceEOFStream struct {
	*stateTrackingStream
}

func (s *coalesceEOFStream) readDeferringEOF(b []byte) (int, error) {
	var total int
	for total < len(b) {
		n, err := s.stateTrackingStream.readDeferringEOF(b[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	if total > 0 {
		// When b filled exactly (e.g. clipped to Content-Length), a separate empty
		// FIN frame may already be buffered; probe and consume it so the caller
		// observes same-read EOF deterministically.
		var probe [1]byte
		if n, err := s.Peek(probe[:]); n == 0 && err == io.EOF {
			_, err = s.stateTrackingStream.readDeferringEOF(probe[:])
			return total, err
		}
	}
	return total, nil
}

type cancelOnEOFStream struct {
	*stateTrackingStream
	once  sync.Once
	onEOF func()
}

func (s *cancelOnEOFStream) readDeferringEOF(b []byte) (int, error) {
	n, err := s.stateTrackingStream.readDeferringEOF(b)
	if err == io.EOF {
		// Interleave cancellation immediately after QUIC delivers FIN
		// and before Stream.Read classifies the frame or requests H3_FRAME_ERROR.
		s.once.Do(func() {
			if s.onEOF != nil {
				s.onEOF()
				return
			}
			s.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
		})
	}
	return n, err
}

func TestServerOptInShutdownTakenOverFramedReadOrdering(t *testing.T) {
	for _, tc := range []struct {
		name              string
		wire              []byte
		cancelOnEOF       bool
		wantBody          string
		wantErr           error
		wantErrContains   string
		wantPeerCloseCode ErrCode
	}{
		{
			name:              "truncated final frame closes with H3_FRAME_ERROR",
			wire:              append((&dataFrame{Length: 8}).Append(nil), []byte("abc")...),
			wantBody:          "abc",
			wantErr:           io.ErrUnexpectedEOF,
			wantPeerCloseCode: ErrCodeFrameError,
		},
		{
			name:              "concurrent CancelRead after EOF delivery still closes with H3_FRAME_ERROR",
			wire:              append((&dataFrame{Length: 8}).Append(nil), []byte("abc")...),
			cancelOnEOF:       true,
			wantBody:          "abc",
			wantErr:           io.ErrUnexpectedEOF,
			wantPeerCloseCode: ErrCodeFrameError,
		},
		{
			name:              "complete final frame closes with H3_NO_ERROR",
			wire:              getDataFrame([]byte("abc")),
			wantBody:          "abc",
			wantPeerCloseCode: ErrCodeNoError,
		},
		{
			name:              "oversized trailer header with FIN releases shutdown drain",
			wire:              (&headersFrame{Length: http.DefaultMaxHeaderBytes + 1}).Append(nil),
			wantErrContains:   "HEADERS frame too large",
			wantPeerCloseCode: ErrCodeNoError,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type drainDecisionResult struct {
				authorized bool
				connCause  error
			}
			hijackedCh := make(chan *Stream, 1)
			workerDone := make(chan struct{})
			goAwayAcked := make(chan struct{})
			drainBlocked := make(chan int, 1)
			drainDecision := make(chan drainDecisionResult, 1)
			termAcked := make(chan struct{})
			var goAwayAckOnce sync.Once

			clientConn, serverConn := newConnPair(t)

			s := &Server{
				CloseDrainedConnectionsOnShutdown: true,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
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
					drainDecision <- drainDecisionResult{
						authorized: authorized,
						connCause:  context.Cause(serverConn.Context()),
					}
				},
				testWrapTerminalAckCallback: func(_ *quic.Stream, cb func(error)) func(error) {
					return func(err error) {
						cb(err)
						close(termAcked)
					}
				},
			}

			ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(3*time.Second))
			defer cancel()

			served := make(chan error, 1)
			go func() { served <- s.ServeQUICConn(serverConn) }()

			ctrlStr := acceptServerControlStreamAndSettings(t, clientConn)

			reqStr, err := clientConn.OpenStream()
			require.NoError(t, err)
			_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodPost, "https://example.com", nil)))
			require.NoError(t, err)

			var hijacked *Stream
			select {
			case hijacked = <-hijackedCh:
			case <-ctx.Done():
				t.Fatal("timed out waiting for hijacked stream")
			}
			select {
			case <-workerDone:
			case <-ctx.Done():
				t.Fatal("timed out waiting for handler worker return")
			}

			// Complete the server's send half so receive completion is the sole remaining drain obligation.
			require.NoError(t, hijacked.Close())
			_, err = io.ReadAll(reqStr)
			require.NoError(t, err)
			select {
			case <-termAcked:
			case <-ctx.Done():
				t.Fatal("timed out waiting for response terminal ACK")
			}

			shutdownErr := make(chan error, 1)
			go func() { shutdownErr <- s.Shutdown(ctx) }()

			// Drain GOAWAY on client control stream so GOAWAY is acknowledged.
			fp := &frameParser{r: ctrlStr}
			f, err := fp.ParseNext(nil)
			require.NoError(t, err)
			require.IsType(t, &goAwayFrame{}, f)

			select {
			case <-goAwayAcked:
			case <-ctx.Done():
				t.Fatal("timed out waiting for GOAWAY ACK")
			}
			select {
			case pending := <-drainBlocked:
				require.Equal(t, 1, pending, "only receive-side clearStream obligation should remain")
			case <-ctx.Done():
				t.Fatal("timed out waiting for drainBlocked")
			}

			// Deliver final request body bytes + FIN, then read through the framed *http3.Stream.
			_, err = reqStr.Write(tc.wire)
			require.NoError(t, err)
			require.NoError(t, reqStr.Close())

			_, peekErr := hijacked.QUICStream().Peek(make([]byte, len(tc.wire)+16))
			require.ErrorIs(t, peekErr, io.EOF)

			if tc.cancelOnEOF {
				sts := hijacked.datagramStream.(*stateTrackingStream)
				hijacked.datagramStream = &cancelOnEOFStream{stateTrackingStream: sts}
			}

			got, err := io.ReadAll(hijacked)
			require.Equal(t, tc.wantBody, string(got))
			switch {
			case tc.wantErr != nil:
				require.ErrorIs(t, err, tc.wantErr)
			case tc.wantErrContains != "":
				require.ErrorContains(t, err, tc.wantErrContains)
			default:
				require.NoError(t, err)
			}

			select {
			case decision := <-drainDecision:
				if tc.wantPeerCloseCode == ErrCodeFrameError {
					// Even if context.AfterFunc has not yet propagated conn.Context()
					// cancellation into waitCtx, closeFrameError must already have closed
					// serverConn with H3_FRAME_ERROR before drain was released.
					var appErr *quic.ApplicationError
					require.ErrorAs(t, decision.connCause, &appErr)
					require.False(t, appErr.Remote)
					require.Equal(t, quic.ApplicationErrorCode(ErrCodeFrameError), appErr.ErrorCode)
				} else {
					require.True(t, decision.authorized)
					require.NoError(t, decision.connCause)
				}
			case <-ctx.Done():
				t.Fatal("timed out waiting for drainDecision")
			}

			waitForPeerAppError(t, ctx, clientConn, tc.wantPeerCloseCode)
			select {
			case err := <-shutdownErr:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal("timed out waiting for Server.Shutdown")
			}
			select {
			case <-served:
			case <-ctx.Done():
				t.Fatal("timed out waiting for ServeQUICConn")
			}
		})
	}
}

func TestStreamTruncatedFrameClosesConnEvenWhenParentConnContextCanceled(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(3*time.Second))
	defer cancel()

	parentCtx, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()

	serverTr := &quic.Transport{
		Conn: newUDPConnLocalhost(t),
		ConnContext: func(context.Context, *quic.ClientInfo) (context.Context, error) {
			return parentCtx, nil
		},
	}
	t.Cleanup(func() { serverTr.Close() })
	ln, err := serverTr.Listen(getTLSConfig(), &quic.Config{})
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })

	clientTr := &quic.Transport{Conn: newUDPConnLocalhost(t)}
	t.Cleanup(func() { clientTr.Close() })
	clientConn, err := clientTr.Dial(ctx, ln.Addr(), getTLSClientConfig(), &quic.Config{})
	require.NoError(t, err)
	t.Cleanup(func() { clientConn.CloseWithError(0, "") })

	serverConn, err := ln.Accept(ctx)
	require.NoError(t, err)

	entered := make(chan struct{})
	parentCanceled := make(chan struct{})
	bodyRes := make(chan struct {
		data string
		err  error
	}, 1)
	s := &Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(entered)
			<-parentCanceled
			data, err := io.ReadAll(r.Body)
			bodyRes <- struct {
				data string
				err  error
			}{data: string(data), err: err}
		}),
	}
	hconn, err := s.NewRawServerConn(serverConn)
	require.NoError(t, err)

	reqStr, err := clientConn.OpenStream()
	require.NoError(t, err)
	_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodPost, "https://example.com", nil)))
	require.NoError(t, err)

	incoming, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	handled := make(chan struct{})
	go func() {
		defer close(handled)
		hconn.HandleRequestStream(incoming)
	}()
	t.Cleanup(func() {
		serverConn.CloseWithError(0, "")
		<-handled
	})

	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("timed out waiting for handler entry")
	}

	// Cancel the Transport.ConnContext parent while the QUIC connection is still live.
	cancelParent()
	require.ErrorIs(t, serverConn.Context().Err(), context.Canceled)
	close(parentCanceled)

	wire := append((&dataFrame{Length: 8}).Append(nil), []byte("abc")...)
	_, err = reqStr.Write(wire)
	require.NoError(t, err)
	require.NoError(t, reqStr.Close())

	select {
	case res := <-bodyRes:
		require.Equal(t, "abc", res.data)
		require.ErrorIs(t, res.err, io.ErrUnexpectedEOF)
	case <-ctx.Done():
		t.Fatal("timed out waiting for handler body read")
	}

	waitForPeerAppError(t, ctx, clientConn, ErrCodeFrameError)
}

func TestStateTrackingStreamFramedReadDefersCancelReadEOF(t *testing.T) {
	parserErr := errors.New("http3: parser failed")
	for _, tc := range []struct {
		name        string
		commitVia   string // "finishReceive", "endFramedRead", "endFramedReadErr", "lateCancelRead", "replayAfterFinishReceive"
		wantRecvErr error
	}{
		{name: "active framed read defers CancelRead until finishReceive", commitVia: "finishReceive", wantRecvErr: io.ErrUnexpectedEOF},
		{name: "active framed read commits deferred CancelRead on endFramedRead", commitVia: "endFramedRead", wantRecvErr: io.EOF},
		{name: "active framed read settles pending EOF on terminal parser error", commitVia: "endFramedReadErr", wantRecvErr: parserErr},
		{name: "late CancelRead after framed read commits pending EOF", commitVia: "lateCancelRead", wantRecvErr: io.EOF},
		{name: "takeover callback replay between finishReceive and endFramedRead commits clean EOF", commitVia: "replayAfterFinishReceive", wantRecvErr: io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newStreamPair(t)
			var clearer mockStreamClearer
			sts := newStateTrackingStream(client, &clearer, func([]byte) error { return nil })
			if tc.commitVia != "replayAfterFinishReceive" {
				sts.observeRawReceiveDone(func(error) {})
			}

			// Close send side so receive completion is the sole remaining clearStream obligation.
			require.NoError(t, sts.Close())
			require.Nil(t, clearer.cleared)

			_, err := server.Write([]byte("abc"))
			require.NoError(t, err)
			require.NoError(t, server.Close())
			_, peekErr := client.Peek(make([]byte, 16))
			require.ErrorIs(t, peekErr, io.EOF)

			sts.beginFramedRead()
			// Server Write and Close can arrive in separate STREAM frames, so Read may
			// deliver "abc" with err == nil and io.EOF on the following read.
			var got []byte
			buf := make([]byte, 16)
			for {
				n, err := sts.readDeferringEOF(buf)
				got = append(got, buf[:n]...)
				if err == io.EOF {
					break
				}
				require.NoError(t, err)
			}
			require.Equal(t, "abc", string(got))
			require.Nil(t, clearer.cleared, "FIN must remain deferred while framed read is active")

			switch tc.commitVia {
			case "finishReceive":
				sts.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
				require.Nil(t, clearer.cleared, "concurrent CancelRead must not release tracking before classification")
				sts.finishReceive(io.ErrUnexpectedEOF)
				sts.endFramedRead(io.ErrUnexpectedEOF)
			case "endFramedRead":
				sts.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
				require.Nil(t, clearer.cleared, "concurrent CancelRead must wait for endFramedRead")
				sts.endFramedRead(nil)
			case "endFramedReadErr":
				sts.endFramedRead(parserErr)
			case "lateCancelRead":
				sts.endFramedRead(nil)
				require.Nil(t, clearer.cleared)
				sts.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
			case "replayAfterFinishReceive":
				// Simulate observeRawReceiveDone setting rawReceiveObserved before
				// readDeferringEOF acquires s.mx and before finishReceive runs, then
				// NotifyReceiveDone replaying the already-consumed FIN synchronously
				// before endFramedRead runs (no subsequent read or CancelRead).
				sts.mx.Lock()
				sts.rawReceiveObserved = true
				sts.rawEOFArrived = false
				sts.mx.Unlock()
				sts.finishReceive(io.EOF)
				require.Nil(t, clearer.cleared)
				// Registering the callback now replays the already-consumed clean EOF while framedReads > 0.
				sts.mx.Lock()
				sts.rawReceiveObserved = false
				sts.mx.Unlock()
				sts.observeRawReceiveDone(func(error) {})
				sts.endFramedRead(io.EOF)
			}

			id := client.StreamID()
			require.Equal(t, &id, clearer.cleared)
			sts.mx.Lock()
			recvErr := sts.recvErr
			sts.mx.Unlock()
			require.ErrorIs(t, recvErr, tc.wantRecvErr)
		})
	}
}

func TestRequestStreamReadResponseCleanEOFPreservesReceiveDatagramEOF(t *testing.T) {
	t.Run("genuine initial FIN preserves io.EOF", func(t *testing.T) {
		client, server := newConnPair(t)
		ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
		defer cancel()

		cc := (&Transport{}).NewClientConn(client)
		reqStr, err := cc.OpenRequestStream(ctx)
		require.NoError(t, err)
		require.NoError(t, reqStr.SendRequestHeader(httptest.NewRequest(http.MethodGet, "https://example.com", nil)))

		srvStr, err := server.AcceptStream(ctx)
		require.NoError(t, err)
		// Peer finishes the stream cleanly before sending any response frames.
		require.NoError(t, srvStr.Close())

		_, err = reqStr.ReadResponse()
		require.ErrorIs(t, err, io.EOF)

		_, err = reqStr.ReceiveDatagram(ctx)
		require.Equal(t, io.EOF, err)
	})

	t.Run("in-buffer parser io.EOF without FIN preserves local H3_FRAME_ERROR", func(t *testing.T) {
		client, server := newConnPair(t)
		ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
		defer cancel()

		cc := (&Transport{}).NewClientConn(client)
		reqStr, err := cc.OpenRequestStream(ctx)
		require.NoError(t, err)
		require.NoError(t, reqStr.SendRequestHeader(httptest.NewRequest(http.MethodGet, "https://example.com", nil)))

		srvStr, err := server.AcceptStream(ctx)
		require.NoError(t, err)
		// SETTINGS frame (type 0x04, len 1) with a setting ID and no value returns io.EOF
		// from the in-memory frame buffer while the QUIC stream stays open (no FIN).
		_, err = srvStr.Write([]byte{0x04, 0x01, 0x01})
		require.NoError(t, err)

		_, err = reqStr.ReadResponse()
		require.ErrorIs(t, err, io.EOF)

		_, err = reqStr.ReceiveDatagram(ctx)
		require.ErrorIs(t, err, &Error{
			Remote:    false,
			ErrorCode: ErrCodeFrameError,
		})
	})
}

func TestClientBodyCloseUnblocksPendingReadAndRetiresStream(t *testing.T) {
	client, server := newConnPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
	defer cancel()

	cc := (&Transport{}).NewClientConn(client)
	reqStr, err := cc.OpenRequestStream(ctx)
	require.NoError(t, err)
	require.NoError(t, reqStr.SendRequestHeader(httptest.NewRequest(http.MethodGet, "https://example.com", nil)))
	require.NoError(t, reqStr.Close())

	srvStr, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	_, err = srvStr.Write(encodeResponse(t, http.StatusOK))
	require.NoError(t, err)

	rsp, err := reqStr.ReadResponse()
	require.NoError(t, err)

	readErr := make(chan error, 1)
	go func() {
		_, err := rsp.Body.Read(make([]byte, 8))
		readErr <- err
	}()
	// Give the reader a moment to block inside Stream.Read, then cancel via Body.Close.
	time.Sleep(scaleDuration(20 * time.Millisecond))
	require.NoError(t, rsp.Body.Close())

	select {
	case err := <-readErr:
		require.Error(t, err)
	case <-ctx.Done():
		t.Fatal("timed out waiting for Body.Close to unblock Read")
	}
	require.False(t, cc.rawConn.hasActiveStreams())
}

func TestParserErrorWithoutFINDoesNotRetireClientStream(t *testing.T) {
	client, server := newConnPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
	defer cancel()

	cc := (&Transport{}).NewClientConn(client)
	reqStr, err := cc.OpenRequestStream(ctx)
	require.NoError(t, err)
	require.NoError(t, reqStr.SendRequestHeader(httptest.NewRequest(http.MethodGet, "https://example.com", nil)))
	require.NoError(t, reqStr.Close())

	srvStr, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	oversizedTrailer := (&headersFrame{Length: defaultMaxResponseHeaderBytes + 1}).Append(nil)
	_, err = srvStr.Write(append(encodeResponse(t, http.StatusOK), oversizedTrailer...))
	require.NoError(t, err)
	// Deliberately do NOT close srvStr (no FIN).

	rsp, err := reqStr.ReadResponse()
	require.NoError(t, err)

	_, err = io.ReadAll(rsp.Body)
	require.ErrorContains(t, err, "HEADERS frame too large")
	require.True(t, cc.rawConn.hasActiveStreams(), "parser error alone without FIN must not retire receive tracking")
	require.NoError(t, rsp.Body.Close())
	require.False(t, cc.rawConn.hasActiveStreams())
}

func TestDefaultModeServerTakeoverOversizedTrailerWithFINRetiresTracking(t *testing.T) {
	hijackedCh := make(chan *Stream, 1)
	rawConnCh := make(chan *RawServerConn, 1)
	workerDone := make(chan struct{})

	s := &Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			hijackedCh <- w.(HTTPStreamer).HTTPStream()
		}),
		testOnRawServerConn: func(c *RawServerConn) {
			rawConnCh <- c
		},
		testAfterWorkerDone: func() {
			close(workerDone)
		},
	}

	clientConn, serverConn := newConnPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Second))
	defer cancel()

	served := make(chan error, 1)
	go func() { served <- s.ServeQUICConn(serverConn) }()

	_ = acceptServerControlStreamAndSettings(t, clientConn)

	reqStr, err := clientConn.OpenStream()
	require.NoError(t, err)
	_, err = reqStr.Write(encodeRequest(t, httptest.NewRequest(http.MethodPost, "https://example.com", nil)))
	require.NoError(t, err)

	var hijacked *Stream
	select {
	case hijacked = <-hijackedCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for hijacked stream")
	}
	var hconn *RawServerConn
	select {
	case hconn = <-rawConnCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for RawServerConn")
	}
	select {
	case <-workerDone:
	case <-ctx.Done():
		t.Fatal("timed out waiting for handler worker return")
	}

	oversizedTrailer := (&headersFrame{Length: http.DefaultMaxHeaderBytes + 1}).Append(nil)
	_, err = reqStr.Write(oversizedTrailer)
	require.NoError(t, err)
	require.NoError(t, reqStr.Close())
	_, peekErr := hijacked.QUICStream().Peek(make([]byte, len(oversizedTrailer)+16))
	require.ErrorIs(t, peekErr, io.EOF)

	_, err = io.ReadAll(hijacked)
	require.ErrorContains(t, err, "HEADERS frame too large")

	// Closing the send half must clear both rawConn.streams and activeRequests
	// without another read or CancelRead.
	require.NoError(t, hijacked.Close())

	id := hijacked.StreamID()
	hconn.rawConn.streamMx.Lock()
	_, inRawStreams := hconn.rawConn.streams[id]
	_, inActiveRequests := hconn.activeRequests[id]
	hconn.rawConn.streamMx.Unlock()
	require.False(t, inRawStreams, "stream must be removed from rawConn.streams")
	require.False(t, inActiveRequests, "stream must be removed from activeRequests")

	require.NoError(t, clientConn.CloseWithError(0, ""))
	select {
	case <-served:
	case <-ctx.Done():
		t.Fatal("timed out waiting for ServeQUICConn")
	}
}
