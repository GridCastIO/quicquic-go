package quic

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"runtime"
	"testing"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestSendStreamTryWriteAllLinearStorage(t *testing.T) {
	for _, size := range []int{32 << 10, 128 << 10, 512 << 10} {
		for _, chunkSize := range []int{size, 2048} {
			t.Run(fmt.Sprintf("bytes=%d/chunk=%d", size, chunkSize), func(t *testing.T) {
				const streamID protocol.StreamID = 42
				fc := newTestStreamFlowControllerWithSendWindow(streamID, protocol.ByteCount(size))
				sender := NewMockStreamSender(gomock.NewController(t))
				str := newSendStream(context.Background(), streamID, sender, fc, false)
				sender.EXPECT().onHasStreamData(streamID, str).Times(size / chunkSize)
				data := make([]byte, size)
				for i := range data {
					data[i] = byte(i)
				}
				var before, admitted, drained runtime.MemStats
				runtime.ReadMemStats(&before)
				for start := 0; start < size; start += chunkSize {
					require.NoError(t, str.TryWriteAll(data[start:start+chunkSize]))
				}
				runtime.ReadMemStats(&admitted)
				// A fixed byte budget per accepted byte catches exact-size growth on
				// every admission. Slack includes runtime, assertions and mock overhead.
				require.Less(t, admitted.TotalAlloc-before.TotalAlloc, uint64(8*size+128<<10))
				require.Zero(t, fc.SendWindowSize())
				require.ErrorIs(t, str.TryWriteAll([]byte("rejected")), ErrWouldBlock)
				clear(data) // the caller can reuse every accepted byte immediately

				for offset := 0; offset < size; {
					const packetData = 1024
					n := min(packetData, size-offset)
					pending := str.nextFrame.Data
					frame, blocked, more := str.popStreamFrame(expectedFrameHeaderLen(streamID, protocol.ByteCount(offset))+protocol.ByteCount(n), protocol.Version1)
					require.NotNil(t, frame.Frame)
					require.Equal(t, protocol.ByteCount(offset), frame.Frame.Offset)
					require.NotEmpty(t, frame.Frame.Data)
					require.LessOrEqual(t, len(frame.Frame.Data), n)
					n = len(frame.Frame.Data)
					require.LessOrEqual(t, cap(frame.Frame.Data), int(protocol.MaxPacketBufferSize))
					for i, b := range frame.Frame.Data {
						if b != byte(offset+i) {
							t.Fatalf("corrupted byte at offset %d", offset+i)
						}
					}
					offset += n
					require.Equal(t, offset < size, more)
					if more {
						require.Nil(t, blocked)
					}
					if len(pending)-n > int(protocol.MaxPacketBufferSize) {
						// This storage invariant rules out moving the tail in place as
						// well as allocating a fresh tail: only the prefix is copied.
						require.True(t, &pending[n] == &str.nextFrame.Data[0], "large tail must advance without copying")
					}
					frame.Handler.OnAcked(frame.Frame)
				}
				runtime.ReadMemStats(&drained)
				require.Less(t, drained.TotalAlloc-admitted.TotalAlloc, uint64(8*size+128<<10))
				require.Nil(t, str.nextFrame)
				require.Zero(t, str.numOutstandingFrames)
				t.Logf("accepted %d bytes: admission %d B, segmentation %d B", size, admitted.TotalAlloc-before.TotalAlloc, drained.TotalAlloc-admitted.TotalAlloc)
			})
		}
	}
}

func TestSendStreamLargeTryWriteAllRetransmissionLifetime(t *testing.T) {
	const streamID protocol.StreamID = 42
	sender := NewMockStreamSender(gomock.NewController(t))
	str := newSendStream(context.Background(), streamID, sender, newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount), false)
	sender.EXPECT().onHasStreamData(streamID, str).AnyTimes()
	sender.EXPECT().onHasStreamRetransmission(streamID, str).AnyTimes()
	data := bytes.Repeat([]byte("a"), 32<<10)
	require.NoError(t, str.TryWriteAll(data))
	first, _, _ := str.popStreamFrame(1024, protocol.Version1)
	expected := bytes.Clone(first.Frame.Data)
	first.Handler.OnLost(first.Frame)
	// Append while the large pending allocation is partially consumed, then
	// overwrite caller storage and drain/ACK newer frames before retransmitting.
	appended := bytes.Repeat([]byte("b"), 64<<10)
	require.NoError(t, str.TryWriteAll(appended))
	clear(data)
	clear(appended)
	var drained []byte
	for str.nextFrame != nil {
		f, _, _ := str.popStreamFrame(1024, protocol.Version1)
		require.NotNil(t, f.Frame)
		require.Equal(t, protocol.ByteCount(len(expected)+len(drained)), f.Frame.Offset)
		drained = append(drained, f.Frame.Data...)
		f.Handler.OnAcked(f.Frame)
	}
	expectedTail := append(bytes.Repeat([]byte("a"), (32<<10)-len(expected)), bytes.Repeat([]byte("b"), 64<<10)...)
	require.Equal(t, expectedTail, drained)
	var retransmitted []byte
	for more := true; more; {
		f, hasMore := str.popRetransmissionFrame(128, protocol.Version1)
		require.NotNil(t, f.Frame)
		require.Equal(t, protocol.ByteCount(len(retransmitted)), f.Frame.Offset)
		require.LessOrEqual(t, cap(f.Frame.Data), int(protocol.MaxPacketBufferSize))
		retransmitted = append(retransmitted, f.Frame.Data...)
		f.Handler.OnAcked(f.Frame)
		more = hasMore
	}
	require.Equal(t, expected, retransmitted)
	require.Zero(t, str.numOutstandingFrames)
}

func TestSendStreamShutdownAfterCloseWithUnsentData(t *testing.T) {
	const size = 32 << 10
	str := newTestAckBidiStream(size, false)
	require.NoError(t, str.TryWriteAll(make([]byte, size)))
	require.NoError(t, str.Close())
	require.NotNil(t, str.sendStr.nextFrame)
	require.Len(t, str.sendStr.nextFrame.Data, size)
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{
		StreamID: str.StreamID(), Data: []byte("reply"), Fin: true,
	}, monotime.Now()))

	cause := &ApplicationError{Remote: true}
	str.closeForShutdown(cause)
	require.False(t, str.sendStr.nextFrameReserved)
	require.Nil(t, str.sendStr.nextFrame)
	require.Equal(t, protocol.ByteCount(size), str.sendStr.flowController.BytesSent())
	require.Equal(t, protocol.MaxByteCount-size, str.sendStr.flowController.connection.SendWindowSize())
	state, err := str.WaitFINAckedV1(t.Context())
	require.Equal(t, StreamFINConnectionClosedV1, state)
	require.ErrorIs(t, err, cause)

	// The complete receive half can still drain after a remote application close.
	reply, err := io.ReadAll(str)
	require.NoError(t, err)
	require.Equal(t, "reply", string(reply))
}

func TestSendStreamShutdownAfterCloseWithPacketizedData(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		lost bool
	}{
		{"partial with packet in flight", 32 << 10, false},
		{"partial with retransmission", 32 << 10, true},
		{"lost data and FIN", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			str := newTestAckSendStream(protocol.ByteCount(tc.size), false)
			require.NoError(t, str.TryWriteAll(make([]byte, tc.size)))
			require.NoError(t, str.Close())
			const packetSize = 1024
			f, _, more := str.popStreamFrame(packetSize, protocol.Version1)
			require.NotNil(t, f.Frame)
			require.Equal(t, tc.size > packetSize, more)
			require.Equal(t, !more, f.Frame.Fin)
			if more {
				require.NotNil(t, str.nextFrame)
				require.Len(t, str.nextFrame.Data, tc.size-len(f.Frame.Data))
			}
			if tc.lost {
				f.Handler.OnLost(f.Frame)
				require.Len(t, str.retransmissionQueue, 1)
			}

			cause := &ApplicationError{}
			str.closeForShutdown(cause)
			require.Nil(t, str.retransmissionQueue)
			require.False(t, str.nextFrameReserved)
			require.Nil(t, str.nextFrame)
			require.Equal(t, protocol.ByteCount(tc.size), str.flowController.BytesSent())
			if !tc.lost {
				f.Handler.OnAcked(f.Frame)
			}
			require.Zero(t, str.numOutstandingFrames)
			state, err := str.WaitFINAckedV1(t.Context())
			require.Equal(t, StreamFINConnectionClosedV1, state)
			require.ErrorIs(t, err, cause)
		})
	}
}

func TestSendStreamShutdownBeforeDataAndFINLoss(t *testing.T) {
	str := newTestAckSendStream(1, false)
	require.NoError(t, str.TryWriteAll([]byte("x")))
	require.NoError(t, str.Close())
	f, _, _ := str.popStreamFrame(1024, protocol.Version1)
	require.NotNil(t, f.Frame)
	require.Equal(t, "x", string(f.Frame.Data))
	require.True(t, f.Frame.Fin)

	cause := &ApplicationError{}
	str.closeForShutdown(cause)
	f.Handler.OnLost(f.Frame)
	require.Nil(t, str.retransmissionQueue)
	require.Zero(t, str.numOutstandingFrames)
	state, err := str.WaitFINAckedV1(t.Context())
	require.Equal(t, StreamFINConnectionClosedV1, state)
	require.ErrorIs(t, err, cause)
}

func TestSendStreamShutdownBeforeReliablePrefixLoss(t *testing.T) {
	str := newTestAckSendStream(protocol.MaxByteCount, true)
	require.NoError(t, str.TryWriteAll([]byte("prefix")))
	str.SetReliableBoundary()
	require.NoError(t, str.Close())
	str.CancelWrite(42)
	reset, ok, _ := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	f, _, _ := str.popStreamFrame(1024, protocol.Version1)
	require.NotNil(t, f.Frame)
	reset.Handler.OnAcked(reset.Frame)

	// Recovery still owns the prefix. Losing it after shutdown cannot complete the reset.
	cause := &ApplicationError{}
	str.closeForShutdown(cause)
	require.Equal(t, "prefix", string(f.Frame.Data))
	f.Handler.OnLost(f.Frame)
	require.Nil(t, str.retransmissionQueue)
	require.Zero(t, str.numOutstandingFrames)
	require.Zero(t, str.numReliableInFlight)
	state, err := str.WaitFINAckedV1(t.Context())
	require.Equal(t, StreamFINConnectionClosedV1, state)
	require.ErrorIs(t, err, cause)
}

func TestSendStreamLargeTryWriteAllCancellationLifetime(t *testing.T) {
	for _, reliableSize := range []int{0, 40, 32 << 10} {
		t.Run(fmt.Sprintf("reliable=%d", reliableSize), func(t *testing.T) {
			const streamID protocol.StreamID = 42
			const size = 32 << 10
			sender := NewMockStreamSender(gomock.NewController(t))
			str := newSendStream(context.Background(), streamID, sender, newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount), reliableSize > 0)
			sender.EXPECT().onHasStreamData(streamID, str).AnyTimes()
			sender.EXPECT().onHasStreamRetransmission(streamID, str).AnyTimes()
			sender.EXPECT().onHasStreamControlFrame(streamID, str)
			require.NoError(t, str.TryWriteAll(bytes.Repeat([]byte("r"), max(reliableSize, 40))))
			if reliableSize > 0 {
				str.SetReliableBoundary()
				// The suffix must be discarded, including its large backing store.
				require.NoError(t, str.TryWriteAll(bytes.Repeat([]byte("x"), size)))
			}
			if reliableSize == 0 {
				require.NoError(t, str.TryWriteAll(bytes.Repeat([]byte("r"), size-40)))
			}
			first, _, _ := str.popStreamFrame(expectedFrameHeaderLen(streamID, 0)+20, protocol.Version1)
			pending := str.nextFrame.Data
			str.CancelWrite(42)
			str.SetReliableBoundary()
			str.SetReliableBoundary()
			require.Equal(t, protocol.ByteCount(reliableSize), str.reliableSize)
			require.Equal(t, protocol.ByteCount(reliableSize), str.reliableOffset())
			if reliableSize > 0 {
				require.LessOrEqual(t, cap(str.nextFrame.Data), max(int(protocol.MaxPacketBufferSize), reliableSize))
				require.True(t, &pending[0] != &str.nextFrame.Data[0], "cancellation must release discarded suffix storage")
			}
			control, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			str.SetReliableBoundary()
			require.Equal(t, protocol.ByteCount(reliableSize), str.reliableSize)
			reset := control.Frame.(*wire.ResetStreamFrame)
			if reliableSize > 0 {
				require.Equal(t, protocol.ByteCount(size+reliableSize), reset.FinalSize)
				require.Equal(t, protocol.ByteCount(reliableSize), reset.ReliableSize)
				first.Handler.OnLost(first.Frame)
				f, more := str.popRetransmissionFrame(1024, protocol.Version1)
				require.False(t, more)
				require.Equal(t, bytes.Repeat([]byte("r"), len(f.Frame.Data)), f.Frame.Data)
				f.Handler.OnAcked(f.Frame)
				for str.nextFrame != nil {
					f, _, _ := str.popStreamFrame(1024, protocol.Version1)
					require.NotNil(t, f.Frame)
					require.LessOrEqual(t, cap(f.Frame.Data), int(protocol.MaxPacketBufferSize))
					require.Equal(t, bytes.Repeat([]byte("r"), len(f.Frame.Data)), f.Frame.Data)
					f.Handler.OnAcked(f.Frame)
				}
				require.Equal(t, protocol.ByteCount(reliableSize), str.writeOffset)
			} else {
				require.Equal(t, protocol.ByteCount(size), reset.FinalSize)
				require.Nil(t, str.nextFrame)
				// A late recovery callback still owns its packet storage after reset.
				require.Equal(t, bytes.Repeat([]byte("r"), len(first.Frame.Data)), first.Frame.Data)
				first.Handler.OnLost(first.Frame)
			}
			require.Empty(t, str.retransmissionQueue)
			f, _, more := str.popStreamFrame(1024, protocol.Version1)
			require.Nil(t, f.Frame)
			require.False(t, more)
			sender.EXPECT().onStreamCompleted(streamID)
			control.Handler.OnAcked(control.Frame)
			require.True(t, str.completed)
			require.Zero(t, str.numOutstandingFrames)
		})
	}
}
