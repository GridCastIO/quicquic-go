package quic

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"testing/synctest"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Every two-byte word identifies its original position, including across
// the 8,900-byte packet and 4,000-byte retransmission boundaries.
func jumboStreamPayload(size int) []byte {
	data := make([]byte, size)
	for i := 0; i < size; i += 2 {
		binary.BigEndian.PutUint16(data[i:], uint16(i/2))
	}
	return data
}

type jumboWrite struct {
	done               chan struct{}
	n                  int
	writeErr, closeErr error
}

func startJumboWrite(str *SendStream, data []byte) *jumboWrite {
	w := &jumboWrite{done: make(chan struct{})}
	go func() {
		defer close(w.done)
		w.n, w.writeErr = str.Write(data)
		if w.writeErr == nil {
			w.closeErr = str.Close()
		}
	}()
	return w
}

func (w *jumboWrite) stop(str *SendStream) {
	select {
	case <-w.done:
	default:
		str.closeForShutdown(context.Canceled)
		<-w.done
	}
}

func (w *jumboWrite) requireBlocked(t *testing.T) {
	t.Helper()
	synctest.Wait()
	select {
	case <-w.done:
		require.NoError(t, w.writeErr)
		t.Fatal("Write returned with more than 1,452 bytes still queued")
	default:
	}
}

func (w *jumboWrite) requireSuccess(t *testing.T, size int) {
	t.Helper()
	<-w.done
	require.NoError(t, w.writeErr)
	require.Equal(t, size, w.n)
	require.NoError(t, w.closeErr)
}

func TestSendStreamJumboWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const streamID protocol.StreamID = 42
		sender := NewMockStreamSender(gomock.NewController(t))
		str := newSendStream(context.Background(), streamID, sender, newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount), false)
		sender.EXPECT().onHasStreamData(streamID, str).AnyTimes()
		data := jumboStreamPayload(17900)
		require.False(t, bytes.Equal(data[:8900], data[8900:17800]))
		require.False(t, bytes.Equal(data[:100], data[17800:]))
		write := startJumboWrite(str, bytes.Clone(data))
		defer write.stop(str)
		write.requireBlocked(t)

		for i := range 2 {
			maxBytes := protocol.ByteCount(8904)
			if i > 0 {
				maxBytes = 8906
			}
			frame, blocked, more := str.popStreamFrame(maxBytes, protocol.Version1)
			require.Nil(t, blocked)
			require.True(t, more)
			require.Equal(t, protocol.ByteCount(i*8900), frame.Frame.Offset)
			require.Len(t, frame.Frame.Data, 8900)
			require.Equal(t, data[i*8900:(i+1)*8900], frame.Frame.Data)
			require.Equal(t, 8972, cap(frame.Frame.Data))
			requireJumboStreamFrameRoundTrip(t, frame.Frame)
			frame.Frame.PutBack()
			if i == 0 {
				write.requireBlocked(t)
			}
		}
		write.requireSuccess(t, len(data))
		frame, blocked, more := str.popStreamFrame(8972, protocol.Version1)
		require.Nil(t, blocked)
		require.False(t, more)
		require.Equal(t, protocol.ByteCount(17800), frame.Frame.Offset)
		require.Equal(t, data[17800:], frame.Frame.Data)
		require.Equal(t, 1452, cap(frame.Frame.Data))
		require.True(t, frame.Frame.Fin)
		requireJumboStreamFrameRoundTrip(t, frame.Frame)
		frame.Frame.PutBack()
	})
}

func TestSendStreamJumboTryWriteAll(t *testing.T) {
	const streamID protocol.StreamID = 42
	sender := NewMockStreamSender(gomock.NewController(t))
	str := newSendStream(context.Background(), streamID, sender, newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount), false)
	sender.EXPECT().onHasStreamData(streamID, str).AnyTimes()
	data := jumboStreamPayload(17900)
	require.False(t, bytes.Equal(data[:8900], data[8900:17800]))
	require.False(t, bytes.Equal(data[:100], data[17800:]))
	require.NoError(t, str.TryWriteAll(bytes.Clone(data)))
	require.NoError(t, str.Close())

	for i := range 2 {
		maxBytes := protocol.ByteCount(8904)
		if i > 0 {
			maxBytes = 8906
		}
		frame, blocked, more := str.popStreamFrame(maxBytes, protocol.Version1)
		require.Nil(t, blocked)
		require.True(t, more)
		require.Equal(t, protocol.ByteCount(i*8900), frame.Frame.Offset)
		require.Len(t, frame.Frame.Data, 8900)
		require.Equal(t, data[i*8900:(i+1)*8900], frame.Frame.Data)
		require.Equal(t, 8972, cap(frame.Frame.Data))
		requireJumboStreamFrameRoundTrip(t, frame.Frame)
		frame.Frame.PutBack()
	}
	frame, blocked, more := str.popStreamFrame(8972, protocol.Version1)
	require.Nil(t, blocked)
	require.False(t, more)
	require.Equal(t, protocol.ByteCount(17800), frame.Frame.Offset)
	require.Equal(t, data[17800:], frame.Frame.Data)
	require.Equal(t, 1452, cap(frame.Frame.Data))
	require.True(t, frame.Frame.Fin)
	frame.Frame.PutBack()
}

func requireJumboStreamFrameRoundTrip(t *testing.T, frame *wire.StreamFrame) {
	t.Helper()
	parser := wire.NewFrameParser(false, false, false)
	parser.SetMaxStreamDataLen(8972)
	encoded, err := frame.Append(nil, protocol.Version1)
	require.NoError(t, err)
	parsed, n, err := parser.ParseStreamFrame(wire.FrameType(encoded[0]), encoded[1:], protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, len(encoded)-1, n)
	require.Equal(t, frame.StreamID, parsed.StreamID)
	require.Equal(t, frame.Offset, parsed.Offset)
	require.Equal(t, frame.Data, parsed.Data)
	require.Equal(t, frame.Fin, parsed.Fin)
	parsed.PutBack()
}

func TestSendStreamJumboRetransmission(t *testing.T) {
	for _, queued := range []bool{false, true} {
		name := "Write"
		if queued {
			name = "TryWriteAll"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const streamID protocol.StreamID = 42
				sender := NewMockStreamSender(gomock.NewController(t))
				str := newSendStream(context.Background(), streamID, sender, newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount), false)
				sender.EXPECT().onHasStreamData(streamID, str).AnyTimes()
				sender.EXPECT().onHasStreamRetransmission(streamID, str).AnyTimes()
				sender.EXPECT().onStreamCompleted(streamID).AnyTimes()
				data := jumboStreamPayload(8900)
				require.False(t, bytes.Equal(data[:4000], data[4000:8000]))
				var write *jumboWrite
				if queued {
					require.NoError(t, str.TryWriteAll(bytes.Clone(data)))
					require.NoError(t, str.Close())
				} else {
					write = startJumboWrite(str, bytes.Clone(data))
					defer write.stop(str)
					write.requireBlocked(t)
				}
				original, _, _ := str.popStreamFrame(8904, protocol.Version1)
				require.Equal(t, data, original.Frame.Data)
				synctest.Wait()
				if write != nil {
					write.requireSuccess(t, len(data))
				}
				original.Handler.OnLost(original.Frame)

				prefix, more := str.popRetransmissionFrame(4004, protocol.Version1)
				require.True(t, more)
				require.Len(t, prefix.Frame.Data, 4000)
				require.Equal(t, data[:4000], prefix.Frame.Data)
				requireJumboStreamFrameRoundTrip(t, prefix.Frame)
				prefix.Handler.OnLost(prefix.Frame)

				tail, more := str.popRetransmissionFrame(8972, protocol.Version1)
				require.True(t, more)
				require.Equal(t, protocol.ByteCount(4000), tail.Frame.Offset)
				require.Equal(t, data[4000:], tail.Frame.Data)
				requireJumboStreamFrameRoundTrip(t, tail.Frame)
				tail.Handler.OnAcked(tail.Frame)

				resent, more := str.popRetransmissionFrame(8972, protocol.Version1)
				require.False(t, more)
				require.Zero(t, resent.Frame.Offset)
				require.Equal(t, data[:4000], resent.Frame.Data)
				requireJumboStreamFrameRoundTrip(t, resent.Frame)
				resent.Handler.OnAcked(resent.Frame)
			})
		})
	}
}

func TestSendStreamJumboReliableCancellation(t *testing.T) {
	for _, closed := range []bool{false, true} {
		for _, cancelFirst := range []bool{false, true} {
			name := "loss before cancellation"
			if cancelFirst {
				name = "cancellation before loss"
			}
			if closed {
				name = "closed/" + name
			}
			t.Run(name, func(t *testing.T) {
				const streamID protocol.StreamID = 42
				sender := NewMockStreamSender(gomock.NewController(t))
				str := newSendStream(context.Background(), streamID, sender, newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount), true)
				expectedDataCalls := 2
				if closed {
					expectedDataCalls = 3
				}
				sender.EXPECT().onHasStreamData(streamID, str).Times(expectedDataCalls)
				sender.EXPECT().onHasStreamControlFrame(streamID, str)
				sender.EXPECT().onHasStreamRetransmission(streamID, str)
				prefix := bytes.Repeat([]byte("r"), 100)
				require.NoError(t, str.TryWriteAll(prefix))
				str.SetReliableBoundary()
				require.NoError(t, str.TryWriteAll(bytes.Repeat([]byte("x"), 8800)))
				if closed {
					require.NoError(t, str.Close())
				}
				original, blocked, more := str.popStreamFrame(8904, protocol.Version1)
				require.Nil(t, blocked)
				require.False(t, more)
				require.Len(t, original.Frame.Data, 8900)
				require.Equal(t, 8972, cap(original.Frame.Data))
				require.Equal(t, closed, original.Frame.Fin)
				if cancelFirst {
					str.CancelWrite(123)
					original.Handler.OnLost(original.Frame)
				} else {
					original.Handler.OnLost(original.Frame)
					str.CancelWrite(123)
				}

				retransmission, more := str.popRetransmissionFrame(1452, protocol.Version1)
				require.False(t, more)
				require.Same(t, original.Frame, retransmission.Frame)
				require.Equal(t, 1452, cap(retransmission.Frame.Data))
				require.Equal(t, prefix, retransmission.Frame.Data)
				require.Equal(t, streamID, retransmission.Frame.StreamID)
				require.Zero(t, retransmission.Frame.Offset)
				require.True(t, retransmission.Frame.DataLenPresent)
				require.False(t, retransmission.Frame.Fin)
				requireJumboStreamFrameRoundTrip(t, retransmission.Frame)
				control, ok, more := str.getControlFrame(monotime.Now())
				require.True(t, ok)
				require.False(t, more)
				require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, ErrorCode: 123, FinalSize: 8900, ReliableSize: 100}, control.Frame)
				control.Handler.OnAcked(control.Frame)
				sender.EXPECT().onStreamCompleted(streamID)
				retransmission.Handler.OnAcked(retransmission.Frame)
			})
		}
	}
}
