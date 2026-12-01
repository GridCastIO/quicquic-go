package http3

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestStreamWriteDeadlineResetsIncompleteDataFrame(t *testing.T) {
	body := []byte("body")
	for _, cutoff := range []struct {
		name                  string
		acceptedBytes         int
		payloadBytes          int
		writeCalls            int
		deadlineWithFullWrite bool
	}{
		{"partial header", 1, 0, 1, false},
		{"complete header before payload deadline", 2, 0, 2, false},
		{"complete header with deadline", 2, 0, 1, true},
		{"partial payload", 3, 1, 2, false},
	} {
		t.Run(cutoff.name, func(t *testing.T) {
			for _, action := range []string{"write", "try write", "close"} {
				t.Run(action, func(t *testing.T) {
					raw := NewMockDatagramStream(gomock.NewController(t))
					raw.EXPECT().StreamID().Return(quic.StreamID(0))
					remaining := cutoff.acceptedBytes
					reset := &quic.StreamError{ErrorCode: quic.StreamErrorCode(ErrCodeRequestCanceled)}
					raw.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
						n := min(len(p), remaining)
						remaining -= n
						if n < len(p) || cutoff.deadlineWithFullWrite {
							return n, os.ErrDeadlineExceeded
						}
						return n, nil
					}).Times(cutoff.writeCalls)
					resetSent := false
					raw.EXPECT().CancelWrite(reset.ErrorCode).Do(func(quic.StreamErrorCode) {
						resetSent = true
					})
					s := newStream(raw, nil, nil, nil, nil)

					n, err := s.Write(body)
					require.ErrorIs(t, err, os.ErrDeadlineExceeded)
					require.Equal(t, cutoff.payloadBytes, n)
					require.True(t, resetSent, "Write must reset the send direction before returning")

					want := &Error{ErrorCode: ErrCodeRequestCanceled}
					switch action {
					case "write":
						raw.EXPECT().Write(gomock.Any()).Return(0, reset)
						n, err = s.Write([]byte("retry"))
						require.Zero(t, n)
						require.ErrorIs(t, err, want)
					case "try write":
						raw.EXPECT().TryWriteAll(gomock.Any()).Return(reset)
						require.ErrorIs(t, s.TryWriteAll([]byte("retry")), want)
					case "close":
						require.Error(t, s.Close())
					}
				})
			}
		})
	}
}

func TestStreamWriteDeadlineKeepsFrameBoundary(t *testing.T) {
	for _, tc := range []struct {
		name         string
		payload      []byte
		writes       [][]byte
		lastCount    int
		payloadCount int
		wire         []byte
	}{
		{"before framing", []byte("body"), [][]byte{{0, 4}}, 0, 0, nil},
		{"after full payload", []byte("body"), [][]byte{{0, 4}, []byte("body")}, 4, 4, []byte{0, 4, 'b', 'o', 'd', 'y'}},
		{"after empty frame header", nil, [][]byte{{0, 0}}, 2, 0, []byte{0, 0}},
		{"after empty frame payload", nil, [][]byte{{0, 0}, nil}, 0, 0, []byte{0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, action := range []string{"write", "try write", "close"} {
				t.Run(action, func(t *testing.T) {
					var wire bytes.Buffer
					raw := NewMockDatagramStream(gomock.NewController(t))
					raw.EXPECT().StreamID().Return(quic.StreamID(0))
					for i, p := range tc.writes {
						raw.EXPECT().Write(p).DoAndReturn(func(p []byte) (int, error) {
							if i == len(tc.writes)-1 {
								n, _ := wire.Write(p[:tc.lastCount])
								return n, os.ErrDeadlineExceeded
							}
							return wire.Write(p)
						})
					}
					s := newStream(raw, nil, nil, nil, nil)

					n, err := s.Write(tc.payload)
					require.ErrorIs(t, err, os.ErrDeadlineExceeded)
					require.Equal(t, tc.payloadCount, n)
					wantWire := bytes.Clone(tc.wire)
					switch action {
					case "write":
						raw.EXPECT().Write([]byte{0, 1}).DoAndReturn(wire.Write)
						raw.EXPECT().Write([]byte("x")).DoAndReturn(wire.Write)
						n, err = s.Write([]byte("x"))
						require.NoError(t, err)
						require.Equal(t, 1, n)
						wantWire = append(wantWire, 0, 1, 'x')
					case "try write":
						raw.EXPECT().TryWriteAll([]byte{0, 1, 'x'}).DoAndReturn(func(p []byte) error {
							_, err := wire.Write(p)
							return err
						})
						require.NoError(t, s.TryWriteAll([]byte("x")))
						wantWire = append(wantWire, 0, 1, 'x')
					}
					raw.EXPECT().Close().Return(nil)
					require.NoError(t, s.Close())
					if len(wantWire) == 0 {
						require.Empty(t, wire.Bytes())
					} else {
						require.Equal(t, wantWire, wire.Bytes())
					}
				})
			}
		})
	}
}

type streamWithWriteHook struct {
	datagramStream
	afterWrite func()
}

func (s *streamWithWriteHook) Write(p []byte) (int, error) {
	n, err := s.datagramStream.Write(p)
	if s.afterWrite != nil {
		f := s.afterWrite
		s.afterWrite = nil
		f()
	}
	return n, err
}

func TestRequestStreamWriteDeadlineResetsOnlySendDirection(t *testing.T) {
	client, peer := newStreamPair(t)
	tracked := newStateTrackingStream(client, &mockStreamClearer{}, func([]byte) error { return nil })
	transport := &streamWithWriteHook{datagramStream: tracked}
	stream := newStream(transport, nil, nil, nil, nil)
	reqStream := &RequestStream{str: stream, requestWriter: newRequestWriter()}
	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	require.NoError(t, err)
	require.NoError(t, reqStream.SendRequestHeader(req))

	// Accept the DATA header on the real stream, then expire its deadline
	// synchronously before the payload reaches QUIC.
	transport.afterWrite = func() {
		require.NoError(t, reqStream.SetWriteDeadline(time.Now().Add(-time.Second)))
	}
	n, err := reqStream.Write([]byte("body"))
	require.Zero(t, n)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	require.NoError(t, peer.SetReadDeadline(time.Now().Add(scaleDuration(time.Second))))
	_, err = io.ReadAll(peer)
	require.ErrorIs(t, err, &quic.StreamError{
		StreamID:  peer.StreamID(),
		ErrorCode: quic.StreamErrorCode(ErrCodeRequestCanceled),
		Remote:    true,
	})

	require.NoError(t, reqStream.SetWriteDeadline(time.Time{}))
	want := &Error{ErrorCode: ErrCodeRequestCanceled}
	n, err = reqStream.Write([]byte("retry"))
	require.Zero(t, n)
	require.ErrorIs(t, err, want)
	require.ErrorIs(t, reqStream.TryWriteAll([]byte("retry")), want)
	require.Error(t, reqStream.Close())

	_, err = peer.Write([]byte("reverse direction"))
	require.NoError(t, err)
	require.NoError(t, peer.Close())
	require.NoError(t, client.SetReadDeadline(time.Now().Add(scaleDuration(time.Second))))
	data, err := io.ReadAll(client)
	require.NoError(t, err)
	require.Equal(t, "reverse direction", string(data))
}
