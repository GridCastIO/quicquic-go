package quic

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type writerWithTimeout struct {
	Writer interface {
		io.Writer
		SetWriteDeadline(time.Time) error
	}
	Timeout time.Duration
}

func (w *writerWithTimeout) Write(p []byte) (int, error) {
	stop := interruptAfter(w.Timeout, func() { _ = w.Writer.SetWriteDeadline(time.Now()) })
	defer stop()
	return w.Writer.Write(p)
}

func expectedFrameHeaderLen(strID protocol.StreamID, offset protocol.ByteCount) protocol.ByteCount {
	return (&wire.StreamFrame{StreamID: strID, Offset: offset, DataLenPresent: true}).Length(protocol.Version1)
}

func TestSendStreamSetup(t *testing.T) {
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	ctx := context.WithValue(context.Background(), "foo", "bar")
	str := newSendStream(ctx, 1337, nil, mockFC, false)
	require.NotNil(t, str.Context())
	require.Equal(t, "bar", str.Context().Value("foo"))
	require.Equal(t, protocol.StreamID(1337), str.StreamID())
}

func TestSendStreamPriorityGeneration(t *testing.T) {
	const streamID = protocol.StreamID(42)
	mockSender := NewMockStreamSender(gomock.NewController(t))
	str := newSendStream(context.Background(), streamID, mockSender, newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount), false)

	str.SetPriority(defaultUrgency, true)
	urgency, incremental, generation := str.priority()
	require.Equal(t, int8(defaultUrgency), urgency)
	require.True(t, incremental)
	require.Zero(t, generation)

	mockSender.EXPECT().updateStreamPriority(streamID).Times(3)
	mockSender.EXPECT().recordStreamPriorityUpdated(streamID, int8(2), false)
	mockSender.EXPECT().recordStreamPriorityUpdated(streamID, int8(2), true)
	mockSender.EXPECT().recordStreamPriorityUpdated(streamID, int8(1), false)
	str.SetPriority(2, false)
	str.SetPriority(2, false)
	urgency, incremental, generation = str.priority()
	require.Equal(t, int8(2), urgency)
	require.False(t, incremental)
	require.Equal(t, uint32(1), generation)

	str.SetPriority(2, true)
	urgency, incremental, generation = str.priority()
	require.Equal(t, int8(2), urgency)
	require.True(t, incremental)
	require.Equal(t, uint32(2), generation)

	str.SetPriority(1, false)
	urgency, incremental, generation = str.priority()
	require.Equal(t, int8(1), urgency)
	require.False(t, incremental)
	require.Equal(t, uint32(3), generation)

	str.closeForShutdown(assert.AnError)
	str.SetPriority(0, true)
	urgency, incremental, generation = str.priority()
	require.Equal(t, int8(1), urgency)
	require.False(t, incremental)
	require.Equal(t, uint32(3), generation)
}

func TestSendStreamWriteData(t *testing.T) {
	const streamID protocol.StreamID = 42
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)
	strWithTimeout := &writerWithTimeout{Writer: str, Timeout: time.Second}

	mockSender.EXPECT().onHasStreamData(streamID, str)
	n, err := strWithTimeout.Write([]byte("foobar"))
	require.NoError(t, err)
	require.Equal(t, 6, n)

	frame, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.False(t, hasMore)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Data: []byte("foobar"), DataLenPresent: true},
		frame.Frame,
	)
	require.True(t, mockCtrl.Satisfied())

	// nothing more to send at this point
	_, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	// nil writes don't do anything
	n, err = strWithTimeout.Write(nil)
	require.NoError(t, err)
	require.Zero(t, n)
	require.True(t, mockCtrl.Satisfied())

	// empty slices writes don't do anything
	n, err = strWithTimeout.Write([]byte{})
	require.NoError(t, err)
	require.Zero(t, n)
	require.True(t, mockCtrl.Satisfied())

	// multiple writes are bundled into a single frame
	mockSender.EXPECT().onHasStreamData(streamID, str).Times(2)
	n, err = strWithTimeout.Write([]byte{0xde, 0xad})
	require.NoError(t, err)
	require.Equal(t, 2, n)
	n, err = strWithTimeout.Write([]byte{0xbe, 0xef})
	require.NoError(t, err)
	require.Equal(t, 2, n)

	frame, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.False(t, hasMore)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: 42, Offset: 6, Data: []byte{0xde, 0xad, 0xbe, 0xef}, DataLenPresent: true},
		frame.Frame,
	)

	// a single write is split up into smaller frames
	mockSender.EXPECT().onHasStreamData(streamID, str)
	n, err = strWithTimeout.Write([]byte("foobaz"))
	require.NoError(t, err)
	require.Equal(t, 6, n)
	frame, _, hasMore = str.popStreamFrame(expectedFrameHeaderLen(streamID, 10), protocol.Version1)
	require.Nil(t, frame.Frame)
	require.True(t, hasMore)
	frame, _, hasMore = str.popStreamFrame(expectedFrameHeaderLen(streamID, 10)+3, protocol.Version1)
	require.True(t, hasMore)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Offset: 10, Data: []byte("foo"), DataLenPresent: true},
		frame.Frame,
	)
	frame, _, hasMore = str.popStreamFrame(expectedFrameHeaderLen(streamID, 13)+3, protocol.Version1)
	require.False(t, hasMore)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Offset: 13, Data: []byte("baz"), DataLenPresent: true},
		frame.Frame,
	)
}

func TestSendStreamWriteWithLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const streamID protocol.StreamID = 42
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowControllerWithSendWindow(streamID, 56)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

		mockSender.EXPECT().onHasStreamData(streamID, str).Times(4)
		_, err := str.Write([]byte("header"))
		require.NoError(t, err)

		type result struct {
			n   int
			err error
		}
		results := make(chan result, 1)
		data := make([]byte, 51)
		calls := 0
		go func() {
			n, err := str.WriteWithLimit(data, func(maxBytes int) int {
				calls++
				return min(maxBytes, 25)
			})
			results <- result{n: n, err: err}
		}()

		synctest.Wait()
		frame, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.True(t, hasMore)
		require.Equal(t, []byte("header"), frame.Frame.Data)
		require.Zero(t, calls)

		frame, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.False(t, hasMore)
		require.Equal(t, data[:25], frame.Frame.Data)
		synctest.Wait()
		writeResult := <-results
		require.Equal(t, 25, writeResult.n)
		require.ErrorIs(t, writeResult.err, ErrWriteLimitReached)
		require.Equal(t, 1, calls)

		go func() {
			n, err := str.WriteWithLimit(data[25:], func(maxBytes int) int {
				calls++
				return maxBytes
			})
			results <- result{n: n, err: err}
		}()
		synctest.Wait()

		frame, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.False(t, hasMore)
		require.Equal(t, data[25:50], frame.Frame.Data)
		require.Equal(t, 2, calls)

		frame, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Nil(t, frame.Frame)
		require.True(t, hasMore)
		require.Equal(t, 2, calls)

		str.updateSendWindow(57)
		frame, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.False(t, hasMore)
		require.Equal(t, data[50:], frame.Frame.Data)
		synctest.Wait()
		writeResult = <-results
		require.Equal(t, 26, writeResult.n)
		require.NoError(t, writeResult.err)
		require.Equal(t, 3, calls)
	})
}

func TestSendStreamTryWriteAll(t *testing.T) {
	const streamID protocol.StreamID = 42
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

	require.NoError(t, str.TryWriteAll(nil))
	require.NoError(t, str.TryWriteAll([]byte{}))

	mockSender.EXPECT().onHasStreamData(streamID, str)
	data := []byte("foobar")
	require.NoError(t, str.TryWriteAll(data))
	data[0] = 'x' // make sure the data was copied

	frame, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.False(t, hasMore)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Data: []byte("foobar"), DataLenPresent: true},
		frame.Frame,
	)
}

func TestSendStreamTryWriteAllFlowControlBlocked(t *testing.T) {
	const streamID protocol.StreamID = 42
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(streamID, 3)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

	require.ErrorIs(t, str.TryWriteAll([]byte("foobar")), ErrWouldBlock)
	require.Equal(t, protocol.ByteCount(3), mockFC.SendWindowSize())

	frame, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Nil(t, frame.Frame)
	require.False(t, hasMore)

	mockSender.EXPECT().onHasStreamData(streamID, str)
	require.NoError(t, str.TryWriteAll([]byte("foo")))
	frame, blocked, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.False(t, hasMore)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Data: []byte("foo"), DataLenPresent: true},
		frame.Frame,
	)
	require.Equal(t, &wire.StreamDataBlockedFrame{StreamID: streamID, MaximumStreamData: 3}, blocked)
}

func TestSendStreamTryWriteAllAfterBufferedWrite(t *testing.T) {
	const streamID protocol.StreamID = 42

	t.Run("enough credit", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowControllerWithSendWindow(streamID, 6)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

		mockSender.EXPECT().onHasStreamData(streamID, str).Times(2)
		n, err := str.Write([]byte("foo"))
		require.NoError(t, err)
		require.Equal(t, 3, n)
		require.NoError(t, str.TryWriteAll([]byte("bar")))

		frame, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.False(t, hasMore)
		require.EqualExportedValues(t,
			&wire.StreamFrame{StreamID: streamID, Data: []byte("foobar"), DataLenPresent: true},
			frame.Frame,
		)
		require.Zero(t, mockFC.SendWindowSize())
	})

	t.Run("not enough credit", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowControllerWithSendWindow(streamID, 5)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

		mockSender.EXPECT().onHasStreamData(streamID, str)
		n, err := str.Write([]byte("foo"))
		require.NoError(t, err)
		require.Equal(t, 3, n)
		require.ErrorIs(t, str.TryWriteAll([]byte("bar")), ErrWouldBlock)

		frame, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.False(t, hasMore)
		require.EqualExportedValues(t,
			&wire.StreamFrame{StreamID: streamID, Data: []byte("foo"), DataLenPresent: true},
			frame.Frame,
		)
		require.Equal(t, protocol.ByteCount(2), mockFC.SendWindowSize())
	})
}

func TestSendStreamWriteAfterTryWriteAll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const streamID protocol.StreamID = 42
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

		mockSender.EXPECT().onHasStreamData(streamID, str).Times(2)
		require.NoError(t, str.TryWriteAll([]byte("foo")))

		errChan := make(chan error, 1)
		go func() {
			n, err := str.Write([]byte("bar"))
			if n != 3 {
				errChan <- fmt.Errorf("expected to write 3 bytes, wrote %d", n)
				return
			}
			errChan <- err
		}()
		synctest.Wait()
		select {
		case err := <-errChan:
			t.Fatalf("Write should not have returned yet: %v", err)
		default:
		}

		frame, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.True(t, hasMore)
		require.EqualExportedValues(t,
			&wire.StreamFrame{StreamID: streamID, Data: []byte("foo"), DataLenPresent: true},
			frame.Frame,
		)

		synctest.Wait()
		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("Write should have returned")
		}

		frame, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.False(t, hasMore)
		require.EqualExportedValues(t,
			&wire.StreamFrame{StreamID: streamID, Offset: 3, Data: []byte("bar"), DataLenPresent: true},
			frame.Frame,
		)
	})
}

func TestSendStreamLargeTryWriteAll(t *testing.T) {
	const streamID protocol.StreamID = 42
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

	data := make([]byte, 10*protocol.MaxPacketBufferSize)
	for i := range data {
		data[i] = byte(i)
	}

	mockSender.EXPECT().onHasStreamData(streamID, str)
	require.NoError(t, str.TryWriteAll(data))

	var offset protocol.ByteCount
	for offset < protocol.ByteCount(len(data)) {
		frame, _, hasMore := str.popStreamFrame(expectedFrameHeaderLen(streamID, offset)+40, protocol.Version1)
		require.NotNil(t, frame.Frame)
		require.LessOrEqual(t, cap(frame.Frame.Data), int(protocol.MaxPacketBufferSize), "recovery must not retain a large accepted-write allocation")
		require.Equal(t, offset, frame.Frame.Offset)
		require.Equal(t, data[offset:offset+40], frame.Frame.Data)
		offset += 40
		require.Equal(t, offset < protocol.ByteCount(len(data)), hasMore)
	}
}

func TestSendStreamResetFinalSizeIncludesReservedData(t *testing.T) {
	const streamID protocol.StreamID = 42

	for _, tc := range []struct {
		name  string
		reset func(*SendStream)
	}{
		{
			name:  "CancelWrite",
			reset: func(str *SendStream) { str.CancelWrite(42) },
		},
		{
			name: "STOP_SENDING",
			reset: func(str *SendStream) {
				str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 42})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockCtrl := gomock.NewController(t)
			mockFC := newTestStreamFlowControllerWithSendWindow(streamID, 100)
			mockSender := NewMockStreamSender(mockCtrl)
			str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

			mockSender.EXPECT().onHasStreamData(streamID, str)
			require.NoError(t, str.TryWriteAll(make([]byte, 100)))

			frame, _, hasMore := str.popStreamFrame(expectedFrameHeaderLen(streamID, 0)+40, protocol.Version1)
			require.True(t, hasMore)
			require.Equal(t, protocol.ByteCount(40), frame.Frame.DataLen())

			mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
			tc.reset(str)
			str.SetReliableBoundary()
			str.SetReliableBoundary()
			require.Zero(t, str.reliableSize)
			require.Zero(t, str.reliableOffset())
			cf, ok, hasMore := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			require.False(t, hasMore)
			require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 100, ErrorCode: 42}, cf.Frame)
			str.SetReliableBoundary()
			require.Zero(t, str.reliableSize)
			require.Zero(t, str.reliableOffset())
			frame.Handler.OnAcked(frame.Frame)
			str.CancelWrite(42)
			mockSender.EXPECT().onStreamCompleted(streamID)
			cf.Handler.OnAcked(cf.Frame)
			require.Zero(t, str.numOutstandingFrames)
		})
	}
}

func TestSendStreamSetReliableBoundaryAfterTryWriteAll(t *testing.T) {
	const streamID protocol.StreamID = 42
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(streamID, 100)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, true)

	mockSender.EXPECT().onHasStreamData(streamID, str)
	require.NoError(t, str.TryWriteAll(make([]byte, 100)))

	frame, _, hasMore := str.popStreamFrame(expectedFrameHeaderLen(streamID, 0)+40, protocol.Version1)
	require.True(t, hasMore)
	require.Equal(t, protocol.ByteCount(40), frame.Frame.DataLen())

	str.SetReliableBoundary()

	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	str.CancelWrite(42)
	cf, ok, hasMore := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	require.False(t, hasMore)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 100, ErrorCode: 42, ReliableSize: 100}, cf.Frame)

	frame, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.False(t, hasMore)
	require.Equal(t, protocol.ByteCount(40), frame.Frame.Offset)
	require.Equal(t, protocol.ByteCount(60), frame.Frame.DataLen())
}

func TestSendStreamLargeWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const streamID protocol.StreamID = 1337
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

		mockSender.EXPECT().onHasStreamData(streamID, str)
		data := make([]byte, 5000)
		rand.Read(data)
		errChan := make(chan error, 1)
		go func() {
			_, err := (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write(data)
			str.Close()
			errChan <- err
		}()

		synctest.Wait()

		var offset protocol.ByteCount
		const size = 40
		for offset+size < protocol.ByteCount(len(data))-protocol.MaxPacketBufferSize {
			frame, _, hasMore := str.popStreamFrame(size+expectedFrameHeaderLen(streamID, offset), protocol.Version1)
			require.NotNil(t, frame.Frame)
			require.True(t, hasMore)
			require.Equal(t, offset, frame.Frame.Offset)
			require.Equal(t, data[offset:offset+size], frame.Frame.Data)
			offset += size
			require.True(t, mockCtrl.Satisfied())
		}

		// Write should still be blocked, since there's more than protocol.MaxPacketBufferSize left to send
		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
		}

		// empty frames are not sent
		frame, _, hasMore := str.popStreamFrame(expectedFrameHeaderLen(streamID, offset), protocol.Version1)
		require.Nil(t, frame.Frame)
		require.True(t, hasMore)

		mockSender.EXPECT().onHasStreamData(streamID, str) // from the Close call
		frame, _, hasMore = str.popStreamFrame(size+expectedFrameHeaderLen(streamID, offset), protocol.Version1)
		require.NotNil(t, frame.Frame)
		require.True(t, hasMore)
		require.Equal(t, data[offset:offset+size], frame.Frame.Data)
		require.Equal(t, offset, frame.Frame.Offset)
		offset += size

		synctest.Wait()
		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("write should have returned")
		}

		frame, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, frame.Frame)
		require.False(t, hasMore)
		require.Equal(t, data[offset:], frame.Frame.Data)
		require.True(t, frame.Frame.Fin)
	})
}

func TestSendStreamLargeWriteBlocking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const streamID protocol.StreamID = 1337
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

		mockSender.EXPECT().onHasStreamData(streamID, str).Times(2)
		_, err := (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
		require.NoError(t, err)
		errChan := make(chan error, 1)
		go func() {
			_, err := (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write(make([]byte, protocol.MaxPacketBufferSize))
			errChan <- err
		}()

		synctest.Wait()

		frame, _, hasMoreData := str.popStreamFrame(expectedFrameHeaderLen(streamID, 0)+3, protocol.Version1)
		require.NotNil(t, frame.Frame)
		require.True(t, hasMoreData)
		require.Equal(t, []byte("foo"), frame.Frame.Data)

		synctest.Wait()

		select {
		case err := <-errChan:
			t.Fatalf("write should not have returned yet: %v", err)
		default:
		}

		frame, _, hasMoreData = str.popStreamFrame(expectedFrameHeaderLen(streamID, 3)+3, protocol.Version1)
		require.NotNil(t, frame.Frame)
		require.True(t, hasMoreData)
		require.Equal(t, []byte("bar"), frame.Frame.Data)

		synctest.Wait()
		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("timeout")
		}
	})
}

func TestSendStreamCopyData(t *testing.T) {
	const streamID protocol.StreamID = 42
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)
	strWithTimeout := &writerWithTimeout{Writer: str, Timeout: time.Second}

	// for small writes
	data := []byte("foobar")
	mockSender.EXPECT().onHasStreamData(streamID, str)
	_, err := strWithTimeout.Write(data)
	require.NoError(t, err)
	frame, _, _ := str.popStreamFrame(protocol.MaxPacketBufferSize, protocol.Version1)
	data[1] = 'e' // modify the data after it has been written
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Data: []byte("foobar"), DataLenPresent: true},
		frame.Frame,
	)
}

func TestSendStreamDeadlineInThePast(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), 42, mockSender, mockFC, false)

	// no data is written when the deadline is in the past
	require.NoError(t, str.SetWriteDeadline(time.Now().Add(-time.Second)))
	n, err := (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.Zero(t, n)
	var nerr net.Error
	require.ErrorAs(t, err, &nerr)
	require.True(t, nerr.Timeout())

	// data is written when the deadline is in the future
	mockSender.EXPECT().onHasStreamData(gomock.Any(), str)
	require.NoError(t, str.SetWriteDeadline(time.Now().Add(time.Second)))
	n, err = (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
	require.NoError(t, err)
	require.Equal(t, 6, n)
}

func TestSendStreamDeadlineRemoval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newSendStream(context.Background(), 42, mockSender, mockFC, false)

		deadline := time.Second
		require.NoError(t, str.SetWriteDeadline(time.Now().Add(deadline)))
		mockSender.EXPECT().onHasStreamData(gomock.Any(), str).Times(2)

		// small writes are written immediately
		_, err := (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
		require.NoError(t, err)

		// large writes might block, and therefore subject to the deadline
		errChan := make(chan error, 1)
		go func() {
			_, err := (&writerWithTimeout{Writer: str, Timeout: 5 * time.Second}).Write(make([]byte, 2000))
			errChan <- err
		}()

		synctest.Wait()

		select {
		case err := <-errChan:
			t.Fatalf("write should not have returned yet: %v", err)
		case <-time.After(deadline / 2):
		}

		// remove the deadline after a while (but before it expires)
		require.NoError(t, str.SetWriteDeadline(time.Time{}))

		select {
		case err := <-errChan:
			t.Fatalf("write should not have returned yet: %v", err)
		case <-time.After(deadline):
		}

		// now set the deadline to the past to make Write return immediately
		require.NoError(t, str.SetWriteDeadline(time.Now().Add(-time.Second)))

		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		default:
		}

		frame, _, hasMoreData := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, frame.Frame)
		require.False(t, hasMoreData)
		require.Equal(t, []byte("foobar"), frame.Frame.Data)
	})
}

func TestSendStreamDeadlineExtension(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newSendStream(context.Background(), 42, mockSender, mockFC, false)

		deadline := time.Minute
		require.NoError(t, str.SetWriteDeadline(time.Now().Add(deadline)))

		mockSender.EXPECT().onHasStreamData(gomock.Any(), str)
		errChan := make(chan error, 1)
		go func() {
			_, err := str.Write(make([]byte, 2000))
			errChan <- err
		}()

		synctest.Wait()

		select {
		case err := <-errChan:
			t.Fatalf("write should not have returned yet: %v", err)
		case <-time.After(deadline / 2):
		}

		// extend the deadline
		start := time.Now()
		require.NoError(t, str.SetWriteDeadline(start.Add(deadline)))

		synctest.Wait()
		select {
		case err := <-errChan:
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			require.Equal(t, deadline, time.Since(start))
		case <-time.After(deadline + time.Nanosecond):
			t.Fatal("timeout")
		}

		frame, _, hasMoreData := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Nil(t, frame.Frame)
		require.False(t, hasMoreData)
	})
}

func TestSendStreamClose(t *testing.T) {
	const streamID protocol.StreamID = 1234
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)
	strWithTimeout := &writerWithTimeout{Writer: str, Timeout: time.Second}

	mockSender.EXPECT().onHasStreamData(streamID, str).Times(2)
	_, err := strWithTimeout.Write([]byte("foobar"))
	require.NoError(t, err)
	require.NoError(t, str.Close())

	select {
	case <-str.Context().Done():
	default:
		t.Fatal("stream context should have been canceled")
	}

	frame, _, hasMore := str.popStreamFrame(expectedFrameHeaderLen(streamID, 0)+3, protocol.Version1)
	require.NotNil(t, frame.Frame)
	require.True(t, hasMore)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Offset: 0, Data: []byte("foo"), DataLenPresent: true}, // no FIN yet
		frame.Frame,
	)
	frame, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.False(t, hasMore)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Offset: 3, Fin: true, Data: []byte("bar"), DataLenPresent: true},
		frame.Frame,
	)
	require.True(t, mockCtrl.Satisfied())

	// further calls to Write return an error
	_, err = strWithTimeout.Write([]byte("foobar"))
	require.ErrorContains(t, err, "write on closed stream 1234")
	require.ErrorContains(t, str.TryWriteAll([]byte("foobar")), "write on closed stream 1234")
	frame, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Nil(t, frame.Frame)
	require.False(t, hasMore)

	// further calls to Close don't do anything
	require.NoError(t, str.Close())
	frame, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Nil(t, frame.Frame)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	// shutting down has no effect
	str.closeForShutdown(errors.New("goodbye"))
	_, err = strWithTimeout.Write([]byte("foobar"))
	require.ErrorContains(t, err, "write on closed stream 1234")
}

func TestSendStreamImmediateClose(t *testing.T) {
	const streamID protocol.StreamID = 1337
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)
	mockSender.EXPECT().onHasStreamData(streamID, str)
	require.NoError(t, str.Close())
	frame, _, hasMore := str.popStreamFrame(expectedFrameHeaderLen(streamID, 13)+3, protocol.Version1)
	require.False(t, hasMore)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Fin: true, DataLenPresent: true},
		frame.Frame,
	)
}

func TestSendStreamFlowControlBlocked(t *testing.T) {
	const streamID protocol.StreamID = 42
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, 3)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

	mockSender.EXPECT().onHasStreamData(streamID, str)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)

	frame, blocked, hasMoreData := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.False(t, hasMoreData)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Data: []byte("foo"), DataLenPresent: true},
		frame.Frame,
	)
	require.Equal(t, &wire.StreamDataBlockedFrame{StreamID: streamID, MaximumStreamData: 3}, blocked)

	mockSender.EXPECT().onHasStreamData(streamID, str)
	str.updateSendWindow(10)
	frame, blocked, hasMoreData = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Offset: 3, Data: []byte("bar"), DataLenPresent: true},
		frame.Frame,
	)
	require.Nil(t, blocked)
	require.False(t, hasMoreData)

	_, ok, hasMore := str.getControlFrame(monotime.Now())
	require.False(t, ok)
	require.False(t, hasMore)
}

func TestSendStreamCloseForShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const streamID protocol.StreamID = 1337
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)
		strWithTimeout := &writerWithTimeout{Writer: str, Timeout: time.Second}

		mockSender.EXPECT().onHasStreamData(streamID, str)
		errChan := make(chan error, 1)
		go func() {
			_, err := strWithTimeout.Write(bytes.Repeat([]byte("foobar"), 1000))
			errChan <- err
		}()

		synctest.Wait()
		str.closeForShutdown(assert.AnError)

		synctest.Wait()
		require.True(t, mockCtrl.Satisfied())

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, assert.AnError)
		default:
		}

		select {
		case <-str.Context().Done():
			require.ErrorIs(t, context.Cause(str.Context()), assert.AnError)
		default:
			t.Fatal("context should be cancelled after closeForShutdown")
		}

		// STOP_SENDING frames are ignored
		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 1337})
		_, ok, hasMore := str.getControlFrame(monotime.Now())
		require.False(t, ok)
		require.False(t, hasMore)

		// future calls to Write should return the error
		_, err := strWithTimeout.Write([]byte("foobar"))
		require.ErrorIs(t, err, assert.AnError)

		// closing the stream doesn't do anything
		require.NoError(t, str.Close())

		// no STREAM frames popped
		frame, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Nil(t, frame.Frame)
		require.False(t, hasMore)

		// canceling the stream doesn't do anything
		str.CancelWrite(1234)
		_, err = strWithTimeout.Write([]byte("foobar"))
		require.ErrorIs(t, err, assert.AnError) // error unchanged
	})
}

func TestSendStreamUpdateSendWindow(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, 41)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), 42, mockSender, mockFC, false)

	mockSender.EXPECT().onHasStreamData(gomock.Any(), str)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)
	require.True(t, mockCtrl.Satisfied())

	// no calls to onHasStreamData if the window size wasn't increased
	str.updateSendWindow(41)

	mockSender.EXPECT().onHasStreamData(protocol.StreamID(42), str)
	str.updateSendWindow(123)
}

func TestSendStreamCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const streamID protocol.StreamID = 42
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)
		strWithTimeout := &writerWithTimeout{Writer: str, Timeout: time.Second}

		mockSender.EXPECT().onHasStreamData(streamID, str)
		_, err := strWithTimeout.Write([]byte("foobar"))
		require.NoError(t, err)
		frame, _, hasMore := str.popStreamFrame(3+expectedFrameHeaderLen(streamID, 0), protocol.Version1)
		require.NotNil(t, frame.Frame)
		require.True(t, hasMore)
		require.Equal(t, []byte("foo"), frame.Frame.Data)
		require.True(t, mockCtrl.Satisfied())

		// The stream doesn't support RESET_STREAM_AT.
		// Setting the reliable boundary has no effect.
		str.SetReliableBoundary()

		wrote := make(chan struct{})
		mockSender.EXPECT().onHasStreamData(streamID, str).Do(func(protocol.StreamID, *SendStream) { close(wrote) })
		errChan := make(chan error, 1)
		go func() {
			_, err := strWithTimeout.Write(make([]byte, 2000))
			errChan <- err
		}()

		synctest.Wait()

		// cancel the stream
		mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelWrite(1234)
		require.True(t, mockCtrl.Satisfied())

		cf, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		// only the "foo" was sent out, so the final size is 3
		require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 3, ErrorCode: 1234}, cf.Frame)
		require.False(t, hasMore)

		// the context was canceled
		select {
		case <-str.Context().Done():
		default:
			t.Fatal("stream context should have been canceled")
		}
		require.ErrorIs(t, context.Cause(str.Context()), &StreamError{StreamID: streamID, ErrorCode: 1234, Remote: false})

		// duplicate calls to CancelWrite don't do anything
		str.CancelWrite(1234)
		_, ok, _ = str.getControlFrame(monotime.Now())
		require.False(t, ok)

		synctest.Wait()

		// the Write call should return an error
		select {
		case err := <-errChan:
			require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 1234, Remote: false})
		default:
			t.Fatal("write should have returned")
		}

		// no data to send
		frame, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Nil(t, frame.Frame)
		require.False(t, hasMore)

		// future calls to Write should return an error
		_, err = strWithTimeout.Write([]byte("foo"))
		require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 1234, Remote: false})
		err = str.TryWriteAll([]byte("foo"))
		require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 1234, Remote: false})
		frame, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Nil(t, frame.Frame)
		require.False(t, hasMore)

		// Close has no effect
		require.ErrorContains(t, str.Close(), "close called for canceled stream")
		frame, _, _ = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Nil(t, frame.Frame)
		_, err = strWithTimeout.Write([]byte("foobar"))
		require.Error(t, err)
		require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 1234, Remote: false})

		// shutting down has no effect
		str.closeForShutdown(errors.New("goodbyte"))
		_, err = strWithTimeout.Write([]byte("foobar"))
		require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 1234, Remote: false})
	})
}

// It is possible to cancel a stream after it has been closed.
// This is useful if the applications wants to prevent the retransmission of outstanding stream data.
func TestSendStreamCancellationAfterClose(t *testing.T) {
	const streamID protocol.StreamID = 1234
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)
	strWithTimeout := &writerWithTimeout{Writer: str, Timeout: time.Second}

	mockSender.EXPECT().onHasStreamData(streamID, str).Times(2)
	_, err := strWithTimeout.Write([]byte("foobar"))
	require.NoError(t, err)
	require.NoError(t, str.Close())

	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	str.CancelWrite(1337)

	frame, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Nil(t, frame.Frame)
	require.False(t, hasMore)

	cf, ok, hasMore := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 0, ErrorCode: 1337}, cf.Frame)
	require.False(t, hasMore)

	_, err = strWithTimeout.Write([]byte("foobar"))
	require.Error(t, err)
	require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 1337, Remote: false})
}

func TestSendStreamCancellationStreamRetransmission(t *testing.T) {
	t.Run("local", func(t *testing.T) {
		testSendStreamCancellationStreamRetransmission(t, false)
	})
	t.Run("remote", func(t *testing.T) {
		testSendStreamCancellationStreamRetransmission(t, true)
	})
}

func testSendStreamCancellationStreamRetransmission(t *testing.T, remote bool) {
	const streamID protocol.StreamID = 1000
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

	mockSender.EXPECT().onHasStreamData(streamID, str)
	_, err := (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
	require.NoError(t, err)

	f1, _, hasMore := str.popStreamFrame(3+expectedFrameHeaderLen(streamID, 0), protocol.Version1)
	require.NotNil(t, f1.Frame)
	require.True(t, hasMore)
	f2, _, hasMore := str.popStreamFrame(3+expectedFrameHeaderLen(streamID, 3), protocol.Version1)
	require.NotNil(t, f2.Frame)
	require.False(t, hasMore)

	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	if remote {
		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 1337})
	} else {
		str.CancelWrite(1337)
	}
	cf, ok, hasMore := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	require.IsType(t, &wire.ResetStreamFrame{}, cf.Frame)
	require.False(t, hasMore)

	// it doesn't matter if the STREAM frames are acked or lost
	f1.Handler.OnAcked(f1.Frame)
	f2.Handler.OnLost(f2.Frame)
	frame, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Nil(t, frame.Frame)
	require.False(t, hasMore)
	// if CancelWrite was called, the stream is completed as soon as the RESET_STREAM frame is acked
	if !remote {
		mockSender.EXPECT().onStreamCompleted(streamID)
	}
	cf.Handler.OnAcked(cf.Frame)

	// but if it's a remote cancellation, the application has to consume the error first
	if remote {
		mockSender.EXPECT().onStreamCompleted(streamID)
		_, err := str.Write([]byte("foobar"))
		require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 1337, Remote: true})
	}
}

func TestSendStreamCancellationResetStreamRetransmission(t *testing.T) {
	const streamID protocol.StreamID = 1000
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	str.CancelWrite(1337)

	f1, ok, hasMore := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 0, ErrorCode: 1337}, f1.Frame)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	// lose the RESET_STREAM frame
	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	f1.Handler.OnLost(f1.Frame)
	// get the retransmission
	f2, ok, hasMore := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 0, ErrorCode: 1337}, f2.Frame)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	// acknowledging the RESET_STREAM frame completes the stream
	mockSender.EXPECT().onStreamCompleted(streamID)
	f2.Handler.OnAcked(f2.Frame)
}

func TestSendStreamStopSendingAfterWrite(t *testing.T) {
	t.Run("complete by Write", func(t *testing.T) {
		testSendStreamStopSendingAfterWrite(t, "write")
	})
	t.Run("complete by Close", func(t *testing.T) {
		testSendStreamStopSendingAfterWrite(t, "close")
	})
	t.Run("complete by CancelWrite", func(t *testing.T) {
		testSendStreamStopSendingAfterWrite(t, "cancelwrite")
	})
}

func testSendStreamStopSendingAfterWrite(t *testing.T, completeBy string) {
	const streamID protocol.StreamID = 1000
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

	mockSender.EXPECT().onHasStreamData(streamID, str).MaxTimes(2)
	_, err := (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
	require.NoError(t, err)
	frame, _, _ := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.NotNil(t, frame.Frame)
	require.True(t, mockCtrl.Satisfied())

	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 1337})

	cf, ok, hasMore := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 6, ErrorCode: 1337}, cf.Frame)
	require.False(t, hasMore)

	// acknowledging the RESET_STREAM frame doesn't complete the stream,
	// since it was neither cancelled nor closed
	cf.Handler.OnAcked(cf.Frame)
	require.True(t, mockCtrl.Satisfied())

	mockSender.EXPECT().onStreamCompleted(streamID)
	switch completeBy {
	case "write":
		// calls to Write should return an error
		_, err = (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
		require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 1337, Remote: true})
	case "close":
		require.ErrorContains(t, str.Close(), "close called for canceled stream")
	case "cancelwrite":
		str.CancelWrite(1234)
	}
	// error code and remote flag are unchanged
	_, err = (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
	require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 1337, Remote: true})
	frame, _, _ = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Nil(t, frame.Frame)
	_, ok, _ = str.getControlFrame(monotime.Now())
	require.False(t, ok)
}

func TestSendStreamStopSendingDuringWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const streamID protocol.StreamID = 1000
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

		mockSender.EXPECT().onHasStreamData(streamID, str).MaxTimes(2)
		_, err := (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
		require.NoError(t, err)
		frame, _, _ := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, frame.Frame)
		require.True(t, mockCtrl.Satisfied())

		errChan := make(chan error, 1)
		go func() {
			_, err := str.Write(make([]byte, 2000))
			errChan <- err
		}()

		mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 1337})

		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 1337, Remote: true})
		default:
			t.Fatal("write should have returned")
		}

		cf, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 6, ErrorCode: 1337}, cf.Frame)
		require.False(t, hasMore)

		// receiving another STOP_SENDING frame has no effect
		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 1234})
		_, ok, hasMore = str.getControlFrame(monotime.Now())
		require.False(t, ok)
		require.False(t, hasMore)

		// acknowledging the RESET_STREAM frame completes the stream
		mockSender.EXPECT().onStreamCompleted(streamID)
		cf.Handler.OnAcked(cf.Frame)
		require.True(t, mockCtrl.Satisfied())

		// calls to Write should return an error
		_, err = (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
		require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 1337, Remote: true})
		frame, _, _ = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Nil(t, frame.Frame)

		// calls to CancelWrite have no effect
		str.CancelWrite(1234)
		_, err = (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
		// error code and remote flag are unchanged
		require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 1337, Remote: true})
		_, ok, _ = str.getControlFrame(monotime.Now())
		require.False(t, ok)

		// Close has no effect
		require.ErrorContains(t, str.Close(), "close called for canceled stream")
		frame, _, _ = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Nil(t, frame.Frame)
		_, err = (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
		require.Error(t, err)
		require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 1337, Remote: true})
	})
}

// This test is inherently racy, as it tests a concurrent call to Write() and CancelRead().
// A single successful run of this test therefore doesn't mean a lot,
// for reliable results it has to be run many times.
func TestSendStreamConcurrentWriteAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const streamID protocol.StreamID = 1000
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

		mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).MaxTimes(1)
		mockSender.EXPECT().onHasStreamData(streamID, str).MaxTimes(1)
		mockSender.EXPECT().onStreamCompleted(streamID).MaxTimes(1)

		errChan := make(chan error, 1)
		go func() {
			n, err := (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write(make([]byte, 100))
			if n == 0 {
				errChan <- nil
				return
			}
			errChan <- err
		}()

		done := make(chan struct{}, 2)
		go func() {
			str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			done <- struct{}{}
		}()
		go func() {
			str.CancelWrite(1234)
			done <- struct{}{}
		}()

		synctest.Wait()

		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("write should have returned")
		}

		for range 2 {
			select {
			case <-done:
			default:
				t.Fatal("timeout waiting for cancel to complete")
			}
		}
	})
}

func TestSendStreamRetransmissions(t *testing.T) {
	const streamID protocol.StreamID = 1000
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

	mockSender.EXPECT().onHasStreamData(streamID, str)
	_, err := str.Write([]byte("foo"))
	require.NoError(t, err)

	f1, _, _ := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Data: []byte("foo"), DataLenPresent: true},
		f1.Frame,
	)
	require.True(t, mockCtrl.Satisfied())

	// write some more data
	mockSender.EXPECT().onHasStreamData(streamID, str).Times(2)
	_, err = (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("bar"))
	require.NoError(t, err)
	require.NoError(t, str.Close())
	require.True(t, mockCtrl.Satisfied())

	// lose the frame
	mockSender.EXPECT().onHasStreamRetransmission(streamID, str)
	f1.Handler.OnLost(f1.Frame)
	require.True(t, mockCtrl.Satisfied())

	// popping new data doesn't take queued retransmissions into account
	f2, _, hasMoreData := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t, &wire.StreamFrame{StreamID: streamID, Offset: 3, Fin: true, Data: []byte("bar"), DataLenPresent: true}, f2.Frame)
	require.False(t, hasMoreData)
	require.True(t, mockCtrl.Satisfied())

	// the retransmission queue independently returns the lost data
	f3, hasMoreRetransmissions := str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t, &wire.StreamFrame{StreamID: streamID, Data: []byte("foo"), DataLenPresent: true}, f3.Frame)
	require.False(t, hasMoreRetransmissions)
	require.True(t, mockCtrl.Satisfied())

	// acknowledge the retransmission...
	f3.Handler.OnAcked(f3.Frame)
	// ... and the last frame, which concludes this stream
	mockSender.EXPECT().onStreamCompleted(streamID)
	f2.Handler.OnAcked(f2.Frame)
}

func TestSendStreamRetransmissionFraming(t *testing.T) {
	const streamID protocol.StreamID = 1000
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

	mockSender.EXPECT().onHasStreamData(streamID, str)
	_, err := (&writerWithTimeout{Writer: str, Timeout: time.Second}).Write([]byte("foobar"))
	require.NoError(t, err)

	f, _, _ := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.NotNil(t, f.Frame)

	// lose the frame
	mockSender.EXPECT().onHasStreamRetransmission(streamID, str)
	f.Handler.OnLost(f.Frame)

	// retransmission doesn't fit
	f, hasMore := str.popRetransmissionFrame(expectedFrameHeaderLen(streamID, 0), protocol.Version1)
	require.Nil(t, f.Frame)
	require.True(t, hasMore)

	// split the retransmission
	r1, hasMore := str.popRetransmissionFrame(expectedFrameHeaderLen(streamID, 0)+3, protocol.Version1)
	require.True(t, hasMore)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Data: []byte("foo"), DataLenPresent: true},
		r1.Frame,
	)
	r2, hasMore := str.popRetransmissionFrame(expectedFrameHeaderLen(streamID, 3)+3, protocol.Version1)
	require.False(t, hasMore)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: streamID, Offset: 3, Data: []byte("bar"), DataLenPresent: true},
		r2.Frame,
	)
	_, hasMore = str.popRetransmissionFrame(expectedFrameHeaderLen(streamID, 3)+3, protocol.Version1)
	require.False(t, hasMore)
}

// This test is kind of an integration test.
// It writes 4 MB of data, and pops STREAM frames that sometimes are and sometimes aren't limited by flow control.
// Half of these STREAM frames are then received and their content saved, while the other half is reported lost
// and has to be retransmitted.
func TestSendStreamRetransmitDataUntilAcknowledged(t *testing.T) {
	testSendStreamRetransmission(t, (*SendStream).Write, nil)
}

// The hooks belong only to the writer-lifecycle regressions below.
func testSendStreamRetransmission(t *testing.T, write func(*SendStream, []byte) (int, error), beforeDrain func(*SendStream)) {
	t.Helper()
	const streamID protocol.StreamID = 123456
	const dataLen = 1 << 22 // 4 MB
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	mockFC := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

	mockSender.EXPECT().onHasStreamData(streamID, str).AnyTimes()
	mockSender.EXPECT().onHasStreamRetransmission(streamID, str).AnyTimes()

	data := make([]byte, dataLen)
	_, err := rand.Read(data)
	require.NoError(t, err)
	type writeResult struct {
		n   int
		err error
	}
	results := make(chan writeResult, 1)
	var result writeResult
	done := make(chan struct{})
	// Register after the controller so the writer joins before mock teardown.
	// Shutdown wakes a blocked Write even when the owner exits via Fatal.
	t.Cleanup(func() {
		str.closeForShutdown(errors.New("retransmission fixture shutdown"))
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("timeout joining retransmission writer")
		}
		if results != nil {
			result = <-results
		}
		t.Logf("retransmission writer joined: n=%d err=%v", result.n, result.err)
	})
	go func() {
		defer close(done)
		n, err := write(str, data)
		results <- writeResult{n: n, err: err}
	}()

	var completed bool
	// Completion is mandatory on success, but an early failure shuts down
	// locally without acknowledging FIN. Enforce success in the drain below.
	mockSender.EXPECT().onStreamCompleted(streamID).MaxTimes(1).Do(func(protocol.StreamID) { completed = true })
	if beforeDrain != nil {
		beforeDrain(str)
	}

	received := make([]byte, dataLen)
	var counter int
	frameQueue := make([]ackhandler.StreamFrame, 0, 32)
	for results != nil || !completed || len(frameQueue) > 0 {
		select {
		case result = <-results:
			results = nil
			require.NoError(t, result.err, "writing retransmission payload")
			require.Equal(t, len(data), result.n)
			require.NoError(t, str.Close())
		default:
		}
		counter++
		if counter > 1e6 {
			t.Fatal("stream should have completed")
		}
		maxSize := protocol.ByteCount(mrand.IntN(300) + 100)
		f, hasMoreRetransmissions := str.popRetransmissionFrame(maxSize, protocol.Version1)
		if f.Frame == nil && !hasMoreRetransmissions {
			f, _, _ = str.popStreamFrame(maxSize, protocol.Version1)
		}
		var dequeuedFrame bool
		if f.Frame != nil {
			frameQueue = append(frameQueue, f)
			dequeuedFrame = true
		}

		// Process one of the queued frames at random.
		// This simulates potential reordering.
		if len(frameQueue) > 0 && (!dequeuedFrame || len(frameQueue) == cap(frameQueue)) {
			idx := mrand.IntN(len(frameQueue))
			f := frameQueue[idx]
			// 50%: acknowledge the frame and save the data
			// 50%: lose the frame
			if mrand.Int()%2 == 0 {
				copy(received[f.Frame.Offset:f.Frame.Offset+f.Frame.DataLen()], f.Frame.Data)
				f.Handler.OnAcked(f.Frame)
			} else {
				f.Handler.OnLost(f.Frame)
			}
			frameQueue = slices.Delete(frameQueue, idx, idx+1)
		}
		runtime.Gosched()
	}
	require.Equal(t, data, received)
}

func TestSendStreamRetransmissionWriterLifecycle(t *testing.T) {
	const env = "QUIC_GO_RETRANSMISSION_WRITER_SCENARIO"
	if scenario := os.Getenv(env); scenario != "" {
		switch scenario {
		case "success":
			testSendStreamRetransmission(t, (*SendStream).Write, nil)
		case "writer-error":
			testSendStreamRetransmission(t, func(str *SendStream, data []byte) (int, error) {
				n, err := str.Write(data)
				if err != nil {
					return n, err
				}
				return n, errors.New("injected retransmission write error")
			}, nil)
		case "parent-failure":
			synctest.Test(t, func(t *testing.T) {
				testSendStreamRetransmission(t, (*SendStream).Write, func(str *SendStream) {
					synctest.Wait()
					str.mutex.Lock()
					outstanding := len(str.dataForWriting)
					str.mutex.Unlock()
					require.Equal(t, 1<<22, outstanding, "writer must still own the payload")
					t.Fatal("injected retransmission parent failure")
				})
			})
		default:
			t.Fatalf("unknown retransmission scenario %q", scenario)
		}
		return
	}

	executable, err := os.Executable()
	require.NoError(t, err)
	for _, tc := range []struct {
		name, failure, result string
	}{
		{"success", "", "n=4194304 err=<nil>"},
		{"writer-error", "injected retransmission write error", "n=4194304 err=injected retransmission write error"},
		{"parent-failure", "injected retransmission parent failure", "n=0 err=retransmission fixture shutdown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestSendStreamRetransmissionWriterLifecycle$", "-test.v", "-test.timeout=8s")
			cmd.Env = append(os.Environ(), env+"="+tc.name)
			output, err := cmd.CombinedOutput()
			require.NoError(t, ctx.Err(), "%s", output)
			if tc.failure == "" {
				require.NoError(t, err, "%s", output)
			} else {
				var exitErr *exec.ExitError
				require.ErrorAs(t, err, &exitErr, "%s", output)
				require.Equal(t, 1, exitErr.ExitCode(), "%s", output)
				require.Contains(t, string(output), tc.failure)
			}
			require.Contains(t, string(output), "retransmission writer joined: "+tc.result)
			require.NotContains(t, string(output), "stream should have completed")
			require.NotContains(t, string(output), "missing call(s)")
			require.NotContains(t, string(output), "DATA RACE")
		})
	}
}

func TestSendStreamSetReliableBoundaryAfterCancellation(t *testing.T) {
	for _, tc := range []struct {
		name           string
		reliableBefore protocol.ByteCount
		reliableAfter  protocol.ByteCount
		remote         bool
		cancelFirst    bool
	}{
		{name: "local_zero"},
		{name: "local_prefix", reliableBefore: 6, reliableAfter: 6},
		{name: "peer_zero", remote: true},
		{name: "peer_prefix", reliableBefore: 6, remote: true},
		{name: "peer_after_local_prefix", reliableBefore: 6, remote: true, cancelFirst: true},
	} {
		for _, resetInRecovery := range []bool{false, true} {
			for _, loseStream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/reset_in_recovery=%t/stream_lost=%t", tc.name, resetInRecovery, loseStream), func(t *testing.T) {
					const streamID protocol.StreamID = 1337
					sender := NewMockStreamSender(gomock.NewController(t))
					str := newSendStream(context.Background(), streamID, sender, newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount), true)

					sender.EXPECT().onHasStreamData(streamID, str).Times(2)
					_, err := str.Write([]byte("foobar"))
					require.NoError(t, err)
					if tc.reliableBefore > 0 {
						str.SetReliableBoundary()
					}
					_, err = str.Write([]byte("baz"))
					require.NoError(t, err)
					frame, _, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
					require.False(t, more)
					require.Equal(t, []byte("foobarbaz"), frame.Frame.Data)

					var previousReset ackhandler.Frame
					if tc.cancelFirst {
						sender.EXPECT().onHasStreamControlFrame(streamID, str)
						str.CancelWrite(42)
						var ok bool
						previousReset, ok, _ = str.getControlFrame(monotime.Now())
						require.True(t, ok)
						require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 9, ErrorCode: 42, ReliableSize: 6}, previousReset.Frame)
					}
					sender.EXPECT().onHasStreamControlFrame(streamID, str)
					if tc.remote {
						str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 42})
					} else {
						str.CancelWrite(42)
					}

					setLateBoundary := func() {
						t.Helper()
						str.SetReliableBoundary()
						str.SetReliableBoundary()
						require.Equal(t, tc.reliableAfter, str.reliableSize)
						require.Equal(t, tc.reliableAfter, str.reliableOffset())
					}
					takeReset := func() ackhandler.Frame {
						t.Helper()
						reset, ok, more := str.getControlFrame(monotime.Now())
						require.True(t, ok)
						require.False(t, more)
						require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 9, ErrorCode: 42, ReliableSize: tc.reliableAfter}, reset.Frame)
						return reset
					}
					if !resetInRecovery {
						setLateBoundary()
					}
					reset := takeReset()
					if resetInRecovery {
						setLateBoundary()
					}

					if previousReset.Frame != nil {
						// STOP_SENDING supersedes the earlier partial reset in recovery.
						if loseStream {
							previousReset.Handler.OnLost(previousReset.Frame)
						} else {
							previousReset.Handler.OnAcked(previousReset.Frame)
						}
					}
					if loseStream {
						if tc.reliableAfter > 0 {
							sender.EXPECT().onHasStreamRetransmission(streamID, str)
						}
						frame.Handler.OnLost(frame.Frame)
						if tc.reliableAfter > 0 {
							retransmission, more := str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
							require.False(t, more)
							require.Equal(t, []byte("foobar"), retransmission.Frame.Data)
							require.Zero(t, retransmission.Frame.Offset)
							retransmission.Handler.OnAcked(retransmission.Frame)
						}
					} else {
						frame.Handler.OnAcked(frame.Frame)
					}
					require.Empty(t, str.retransmissionQueue)
					require.EqualValues(t, 1, str.numOutstandingFrames)

					sender.EXPECT().onHasStreamControlFrame(streamID, str)
					reset.Handler.OnLost(reset.Frame)
					setLateBoundary()
					retransmittedReset := takeReset()
					require.Equal(t, reset.Frame, retransmittedReset.Frame)
					if !tc.remote || tc.cancelFirst {
						sender.EXPECT().onStreamCompleted(streamID)
					}
					retransmittedReset.Handler.OnAcked(retransmittedReset.Frame)
					if tc.remote && !tc.cancelFirst {
						// Remote cancellation is only complete once the application consumes it.
						require.False(t, str.completed)
						sender.EXPECT().onStreamCompleted(streamID)
						_, err := str.Write([]byte("later"))
						require.ErrorIs(t, err, &StreamError{StreamID: streamID, ErrorCode: 42, Remote: true})
					}
					require.True(t, str.completed)
					require.Zero(t, str.numOutstandingFrames)
					require.Nil(t, str.nextFrame)
					_, ok, _ := str.getControlFrame(monotime.Now())
					require.False(t, ok)
				})
			}
		}
	}
}

func TestSendStreamSetReliableBoundaryBeforeCancellation(t *testing.T) {
	for _, supportsResetStreamAt := range []bool{false, true} {
		t.Run(fmt.Sprintf("reset_stream_at=%t", supportsResetStreamAt), func(t *testing.T) {
			const streamID protocol.StreamID = 1337
			sender := NewMockStreamSender(gomock.NewController(t))
			str := newSendStream(context.Background(), streamID, sender, newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount), supportsResetStreamAt)
			sender.EXPECT().onHasStreamData(streamID, str).Times(2)
			_, err := str.Write([]byte("foobar"))
			require.NoError(t, err)
			str.SetReliableBoundary()
			str.SetReliableBoundary()
			if supportsResetStreamAt {
				require.EqualValues(t, 6, str.reliableOffset())
			} else {
				require.Zero(t, str.reliableOffset())
			}
			_, err = str.Write([]byte("baz"))
			require.NoError(t, err)
			str.SetReliableBoundary()
			if supportsResetStreamAt {
				require.EqualValues(t, 9, str.reliableOffset())
			} else {
				require.Zero(t, str.reliableOffset())
			}
			frame, _, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.False(t, more)
			require.Equal(t, []byte("foobarbaz"), frame.Frame.Data)
			sender.EXPECT().onHasStreamControlFrame(streamID, str)
			str.CancelWrite(42)
			str.SetReliableBoundary()
			reset, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			expected := &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 9, ErrorCode: 42}
			if supportsResetStreamAt {
				expected.ReliableSize = 9
			}
			require.Equal(t, expected, reset.Frame)
			frame.Handler.OnAcked(frame.Frame)
			sender.EXPECT().onStreamCompleted(streamID)
			reset.Handler.OnAcked(reset.Frame)
		})
	}
}

func TestSendStreamResetStreamAtCancelBeforeSend(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), 1337, mockSender, mockFC, true)

	mockSender.EXPECT().onHasStreamData(protocol.StreamID(1337), str).Times(2)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)
	str.SetReliableBoundary()
	_, err = str.Write([]byte("baz"))
	require.NoError(t, err)

	mockSender.EXPECT().onHasStreamControlFrame(protocol.StreamID(1337), str)
	str.CancelWrite(1337)
	cf, ok, hasMore := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: 1337, FinalSize: 6, ErrorCode: 1337, ReliableSize: 6}, cf.Frame)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	f, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: 1337, Data: []byte("foobar"), DataLenPresent: true},
		f.Frame,
	)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	// Lose the frame.
	// Since it's before the reliable size, we should get a retransmission.
	mockSender.EXPECT().onHasStreamRetransmission(protocol.StreamID(1337), str)
	f.Handler.OnLost(f.Frame)
	require.True(t, mockCtrl.Satisfied())

	retransmission, hasMore := str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: 1337, Data: []byte("foobar"), DataLenPresent: true},
		retransmission.Frame,
	)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())
	f, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Nil(t, f.Frame)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	// acknowledging the RESET_STREAM_AT and the retransmission completes the stream
	cf.Handler.OnAcked(cf.Frame)
	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(1337))
	retransmission.Handler.OnAcked(retransmission.Frame)
}

func TestSendStreamResetStreamAtCancelAfterSend(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), 1337, mockSender, mockFC, true)

	mockSender.EXPECT().onHasStreamData(protocol.StreamID(1337), str).Times(2)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)
	str.SetReliableBoundary()
	_, err = str.Write([]byte("baz"))
	require.NoError(t, err)

	f, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: 1337, Data: []byte("foobarbaz"), DataLenPresent: true},
		f.Frame,
	)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	mockSender.EXPECT().onHasStreamControlFrame(protocol.StreamID(1337), str)
	str.CancelWrite(42)
	cf, ok, hasMore := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: 1337, FinalSize: 9, ErrorCode: 42, ReliableSize: 6}, cf.Frame)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	cf.Handler.OnAcked(cf.Frame)
	// lose the STREAM frame
	mockSender.EXPECT().onHasStreamRetransmission(protocol.StreamID(1337), str)
	f.Handler.OnLost(f.Frame)
	// only the first 6 bytes need to be retransmitted
	retransmission1, hasMore := str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: 1337, Data: []byte("foobar"), DataLenPresent: true},
		retransmission1.Frame,
	)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())
	f, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Nil(t, f.Frame)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	// lose the retransmission as well
	mockSender.EXPECT().onHasStreamRetransmission(protocol.StreamID(1337), str)
	retransmission1.Handler.OnLost(retransmission1.Frame)
	retransmission2, hasMore := str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: 1337, Data: []byte("foobar"), DataLenPresent: true},
		retransmission2.Frame,
	)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())
	f, _, hasMore = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Nil(t, f.Frame)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	// acknowledge the 2nd retransmission
	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(1337))
	retransmission2.Handler.OnAcked(retransmission2.Frame)
}

func TestSendStreamResetStreamAtRetransmissions(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), 1337, mockSender, mockFC, true)

	// f1: lorem
	// f2: ipsumdolor (reliable offset: right after the "ipsum")
	// f3: sit
	// f4: amet
	// sitting in the write buffer: consectetur (but not popped)
	mockSender.EXPECT().onHasStreamData(protocol.StreamID(1337), str).AnyTimes()
	mockSender.EXPECT().onHasStreamRetransmission(protocol.StreamID(1337), str)
	_, err := str.Write([]byte("lorem"))
	require.NoError(t, err)
	f1, _, _ := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: 1337, Data: []byte("lorem"), DataLenPresent: true},
		f1.Frame,
	)
	_, err = str.Write([]byte("ipsum"))
	require.NoError(t, err)
	str.SetReliableBoundary()
	_, err = str.Write([]byte("dolor"))
	require.NoError(t, err)
	f2, _, _ := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: 1337, Offset: 5, Data: []byte("ipsumdolor"), DataLenPresent: true},
		f2.Frame,
	)
	_, err = str.Write([]byte("sit"))
	require.NoError(t, err)
	f3, _, _ := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: 1337, Offset: 15, Data: []byte("sit"), DataLenPresent: true},
		f3.Frame,
	)
	_, err = str.Write([]byte("amet"))
	require.NoError(t, err)
	f4, _, _ := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: 1337, Offset: 18, Data: []byte("amet"), DataLenPresent: true},
		f4.Frame,
	)
	_, err = str.Write([]byte("consectetur"))
	require.NoError(t, err)

	// lose the frames, in no particular order
	f2.Handler.OnLost(f2.Frame)
	f1.Handler.OnLost(f1.Frame)
	f3.Handler.OnLost(f3.Frame)
	// f4 is lost at a later point

	// Now cancel the stream.
	// We expect f1 and the first half of f2 to be retransmitted,
	// but f3 and the data in the buffer should not.
	mockSender.EXPECT().onHasStreamControlFrame(protocol.StreamID(1337), str)
	str.CancelWrite(42)
	cf, ok, hasMore := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: 1337, FinalSize: 22, ErrorCode: 42, ReliableSize: 10}, cf.Frame)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())
	cf.Handler.OnAcked(cf.Frame)

	// // the retransmission of f1 should be truncated to 6 bytes
	r1, hasMore := str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: 1337, Offset: 5, Data: []byte("ipsum"), DataLenPresent: true},
		r1.Frame,
	)
	require.True(t, hasMore)
	r2, hasMore := str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
	require.EqualExportedValues(t,
		&wire.StreamFrame{StreamID: 1337, Data: []byte("lorem"), DataLenPresent: true},
		r2.Frame,
	)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())
	r3, hasMore := str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
	require.Nil(t, r3.Frame)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	r1.Handler.OnAcked(r1.Frame)
	r2.Handler.OnAcked(r2.Frame)
	require.True(t, mockCtrl.Satisfied())

	// the stream is only completed once f4 is lost
	// it's beyond the reliable size, so it's not retransmitted
	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(1337))
	f4.Handler.OnLost(f4.Frame)
}

func TestSendStreamResetStreamAtStopSendingBeforeCancelation(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), 1337, mockSender, mockFC, true)

	mockSender.EXPECT().onHasStreamData(protocol.StreamID(1337), str).Times(2)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)
	str.SetReliableBoundary()
	_, err = str.Write([]byte("baz"))
	require.NoError(t, err)

	// send out a STREAM frame with all the data written so far
	f, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Equal(t, protocol.ByteCount(9), f.Frame.DataLen())
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	mockSender.EXPECT().onHasStreamControlFrame(protocol.StreamID(1337), str)
	str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 1337, ErrorCode: 42})
	cf, ok, hasMore := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	// Since the peer reset the stream, the resulting RESET_STREAM frame has a reliable size of 0
	require.Equal(t, &wire.ResetStreamFrame{StreamID: 1337, FinalSize: 9, ErrorCode: 42, ReliableSize: 0}, cf.Frame)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	// calling CancelWrite doesn't cause any more frames to be enqueued
	str.CancelWrite(1234)

	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(1337))
	cf.Handler.OnAcked(cf.Frame)
}

func TestSendStreamResetStreamAtStopSendingAfterCancelation(t *testing.T) {
	t.Run("RESET_STREAM_AT lost", func(t *testing.T) {
		testSendStreamResetStreamAtStopSendingAfterCancelation(t, true)
	})
	t.Run("RESET_STREAM_AT acknowledged", func(t *testing.T) {
		testSendStreamResetStreamAtStopSendingAfterCancelation(t, false)
	})
}

func testSendStreamResetStreamAtStopSendingAfterCancelation(t *testing.T, loseResetStreamAt bool) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), 1337, mockSender, mockFC, true)

	mockSender.EXPECT().onHasStreamData(protocol.StreamID(1337), str).Times(2)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)
	str.SetReliableBoundary()
	_, err = str.Write([]byte("baz"))
	require.NoError(t, err)

	// send out a STREAM frame with all the data written so far
	f, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Equal(t, protocol.ByteCount(9), f.Frame.DataLen())
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	// Canceling the stream results in a RESET_STREAM_AT frame.
	mockSender.EXPECT().onHasStreamControlFrame(protocol.StreamID(1337), str)
	str.CancelWrite(42)
	cf1, ok, hasMore := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: 1337, FinalSize: 9, ErrorCode: 42, ReliableSize: 6}, cf1.Frame)
	require.False(t, hasMore)

	// Receiving a STOP_SENDING frame results in a RESET_STREAM frame,
	// effectively reducing the reliable size to 0.
	mockSender.EXPECT().onHasStreamControlFrame(protocol.StreamID(1337), str)
	str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 1337, ErrorCode: 1234})
	cf2, ok, hasMore := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	// Since the peer reset the stream, the resulting RESET_STREAM frame has a reliable size of 0.
	// The error code is still the one used for the CancelWrite call.
	require.Equal(t, &wire.ResetStreamFrame{StreamID: 1337, FinalSize: 9, ErrorCode: 42, ReliableSize: 0}, cf2.Frame)
	require.False(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	if loseResetStreamAt {
		// losing the RESET_STREAM_AT frame does nothing
		cf1.Handler.OnLost(cf1.Frame)
	} else {
		// receiving an acknowledgment for the RESET_STREAM_AT frame does nothing either:
		// the RESET_STREAM frame still needs to be transmitted reliably
		cf1.Handler.OnAcked(cf1.Frame)
	}
	_, ok, _ = str.getControlFrame(monotime.Now())
	require.False(t, ok)

	// but when the RESET_STREAM frame is lost, it needs to be retransmitted
	mockSender.EXPECT().onHasStreamControlFrame(protocol.StreamID(1337), str)
	cf2.Handler.OnLost(cf2.Frame)
	cf3, ok, _ := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	require.Equal(t, cf2, cf3)

	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(1337))
	cf3.Handler.OnAcked(cf3.Frame)
}

func TestSendStreamResetStreamAtRandomized(t *testing.T) {
	const streamID protocol.StreamID = 123456
	const dataLen = 8 << 10
	reliableOffset := 1 + mrand.IntN(dataLen*3/4)
	t.Logf("reliable offset: %d", reliableOffset)

	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	mockFC := newTestStreamFlowControllerWithSendWindow(42, protocol.MaxByteCount)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, true)

	mockSender.EXPECT().onHasStreamData(streamID, str).AnyTimes()
	mockSender.EXPECT().onHasStreamRetransmission(streamID, str).AnyTimes()
	mockSender.EXPECT().onHasStreamControlFrame(streamID, str).AnyTimes()

	data := make([]byte, dataLen)
	_, err := rand.Read(data)
	require.NoError(t, err)
	errChan := make(chan error, 1)
	go func() {
		b := data
		var offset int
		for len(b) > 0 {
			m := mrand.IntN(1024)
			if offset < reliableOffset {
				m = min(m, reliableOffset-offset)
			}
			n, err := str.Write(b[:min(m, len(b))])
			if err != nil {
				errChan <- err
				return
			}
			offset += n
			if offset <= reliableOffset {
				str.SetReliableBoundary()
			}
			b = b[n:]
		}
		str.CancelWrite(1234)
		errChan <- nil
	}()

	var completed bool
	mockSender.EXPECT().onStreamCompleted(streamID).Do(func(protocol.StreamID) { completed = true })

	received := make([]byte, dataLen)
	var highestOffset int
	var receivedResetStreamAt bool
	var counter int
	frameQueue := make([]any, 0, 10)
	for !completed || len(frameQueue) > 0 {
		counter++
		if counter > 1e6 {
			t.Fatal("stream should have completed")
		}
		var dequeuedFrame bool
		cf, ok, _ := str.getControlFrame(monotime.Now())
		if ok {
			dequeuedFrame = true
			frameQueue = append(frameQueue, cf)
			receivedResetStreamAt = true
			require.Equal(t, protocol.ByteCount(reliableOffset), cf.Frame.(*wire.ResetStreamFrame).ReliableSize)
		} else {
			maxSize := protocol.ByteCount(mrand.IntN(300) + 100)
			f, hasMoreRetransmissions := str.popRetransmissionFrame(maxSize, protocol.Version1)
			if f.Frame == nil && !hasMoreRetransmissions {
				f, _, _ = str.popStreamFrame(maxSize, protocol.Version1)
			}
			if f.Frame != nil {
				// make sure that only retransmissions are sent once the RESET_STREAM_AT frame is sent
				if receivedResetStreamAt {
					require.LessOrEqualf(t,
						f.Frame.Offset+f.Frame.DataLen(),
						protocol.ByteCount(reliableOffset),
						"STREAM frame past reliable offset after RESET_STREAM_AT (offset: %d, data length: %d)",
						f.Frame.Offset, f.Frame.DataLen(),
					)
				}
				dequeuedFrame = true
				frameQueue = append(frameQueue, f)
			}
		}

		if len(frameQueue) > 0 && (!dequeuedFrame || len(frameQueue) == cap(frameQueue)) {
			idx := mrand.IntN(len(frameQueue))
			switch f := frameQueue[idx].(type) {
			case ackhandler.Frame:
				// 50%: acknowledge the frame
				// 50%: lose the frame
				if mrand.Int()%2 == 0 {
					f.Handler.OnLost(f.Frame)
				} else {
					f.Handler.OnAcked(f.Frame)
				}
			case ackhandler.StreamFrame:
				sf := f.Frame
				// 50%: acknowledge the frame and save the data
				// 50%: lose the frame
				if mrand.Int()%2 == 0 {
					f.Handler.OnLost(f.Frame)
				} else {
					highestOffset = max(highestOffset, int(sf.Offset+sf.DataLen()))
					copy(received[sf.Offset:sf.Offset+sf.DataLen()], sf.Data)
					f.Handler.OnAcked(f.Frame)
				}
			default:
				t.Fatalf("unexpected frame type: %T", f)
			}
			frameQueue = slices.Delete(frameQueue, idx, idx+1)
		}
		runtime.Gosched()
	}

	t.Logf("highest received offset: %d", highestOffset)
	require.GreaterOrEqual(t, highestOffset, reliableOffset)
	require.Equal(t, data[:reliableOffset], received[:reliableOffset])
}

func TestSendStreamBlockedWriteCanceled(t *testing.T) {
	const streamID protocol.StreamID = 42
	for _, remote := range []bool{false, true} {
		for _, reserved := range []bool{false, true} {
			for _, ackBeforeResume := range []bool{false, true} {
				t.Run(fmt.Sprintf("remote=%t/reserved=%t/ackBeforeResume=%t", remote, reserved, ackBeforeResume), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						ctrl := gomock.NewController(t)
						sender := NewMockStreamSender(ctrl)
						str := newSendStream(context.Background(), streamID, sender, newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount), false)
						sender.EXPECT().onHasStreamData(streamID, str)
						if reserved {
							require.NoError(t, str.TryWriteAll([]byte("prefix")))
						} else {
							_, err := str.Write([]byte("prefix"))
							require.NoError(t, err)
						}
						// Hold the unlocked sender notification to order the early ACK
						// before the writer can observe cancellation.
						resume := make(chan struct{})
						sender.EXPECT().onHasStreamData(streamID, str).Do(func(protocol.StreamID, *SendStream) {
							if ackBeforeResume {
								<-resume
							}
						})
						type result struct {
							n   int
							err error
						}
						results := make(chan result, 1)
						go func() {
							n, err := str.Write(make([]byte, protocol.MaxPacketBufferSize))
							results <- result{n, err}
						}()
						synctest.Wait()
						require.Empty(t, results, "write must be blocked behind the buffered prefix")
						sender.EXPECT().onHasStreamControlFrame(streamID, str)
						if remote {
							str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 123})
						} else {
							str.CancelWrite(123)
						}
						reset, ok, more := str.getControlFrame(monotime.Now())
						require.True(t, ok)
						require.False(t, more)
						var finalSize protocol.ByteCount
						if reserved {
							finalSize = 6
						}
						require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, ErrorCode: 123, FinalSize: finalSize}, reset.Frame)
						sender.EXPECT().onStreamCompleted(streamID)
						if ackBeforeResume {
							reset.Handler.OnAcked(reset.Frame)
							close(resume)
						}
						synctest.Wait()
						r := <-results
						require.Zero(t, r.n)
						require.Same(t, context.Cause(str.Context()), r.err)
						require.ErrorIs(t, r.err, &StreamError{StreamID: streamID, ErrorCode: 123, Remote: remote})
						require.Nil(t, str.dataForWriting)
						require.Nil(t, str.nextFrame)
						require.False(t, str.nextFrameReserved)
						frame, _, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
						require.Nil(t, frame.Frame)
						require.False(t, more)
						if !ackBeforeResume {
							reset.Handler.OnAcked(reset.Frame)
						}
						str.CancelWrite(456)
						_, err := str.Write([]byte("later"))
						require.Same(t, r.err, err)
					})
				})
			}
		}
	}
}

func TestSendStreamBlockedWriteShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const streamID protocol.StreamID = 42
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		str := newSendStream(context.Background(), streamID, sender, newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount), false)
		sender.EXPECT().onHasStreamData(streamID, str).Times(2)
		_, err := str.Write([]byte("prefix"))
		require.NoError(t, err)
		done := make(chan struct{})
		go func() {
			defer close(done)
			n, err := str.Write(make([]byte, protocol.MaxPacketBufferSize))
			assert.Zero(t, n)
			assert.Same(t, assert.AnError, err)
		}()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("write returned before shutdown")
		default:
		}
		str.closeForShutdown(assert.AnError)
		synctest.Wait()
		<-done
		require.Nil(t, str.dataForWriting)
		require.Nil(t, str.nextFrame)
		frame, _, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Nil(t, frame.Frame)
		require.False(t, more)
	})
}

func TestSendStreamBlockedWriteTerminalAccounting(t *testing.T) {
	const streamID protocol.StreamID = 42
	for _, terminal := range []string{"local", "remote", "shutdown"} {
		for _, mode := range []string{"ordinary", "limiter", "limiter-short", "fully-accepted"} {
			t.Run(terminal+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctrl := gomock.NewController(t)
					sender := NewMockStreamSender(ctrl)
					str := newSendStream(context.Background(), streamID, sender, newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount), false)
					resume := make(chan struct{})
					sender.EXPECT().onHasStreamData(streamID, str).Do(func(protocol.StreamID, *SendStream) { <-resume })
					var limiter func(int) int
					switch mode {
					case "limiter":
						limiter = func(n int) int { return n }
					case "limiter-short":
						limiter = func(int) int { return 7 }
					}
					data := bytes.Repeat([]byte("x"), int(protocol.MaxPacketBufferSize)+7)
					type result struct {
						n   int
						err error
					}
					results := make(chan result, 1)
					go func() {
						n, err := str.WriteWithLimit(data, limiter)
						results <- result{n, err}
					}()
					synctest.Wait()
					require.Empty(t, results)
					maxBytes := expectedFrameHeaderLen(streamID, 0) + 7
					if mode == "limiter-short" || mode == "fully-accepted" {
						maxBytes = protocol.MaxByteCount
					}
					frame, _, _ := str.popStreamFrame(maxBytes, protocol.Version1)
					require.NotNil(t, frame.Frame)
					wantN := 7
					if mode == "fully-accepted" {
						wantN = len(data)
					}
					require.Equal(t, data[:wantN], frame.Frame.Data)
					frame.Handler.OnAcked(frame.Frame)
					var wantErr error
					if terminal == "shutdown" {
						wantErr = assert.AnError
						str.closeForShutdown(wantErr)
					} else {
						sender.EXPECT().onHasStreamControlFrame(streamID, str)
						if terminal == "local" {
							str.CancelWrite(123)
						} else {
							str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 123})
						}
						wantErr = context.Cause(str.Context())
					}
					close(resume)
					synctest.Wait()
					r := <-results
					require.Equal(t, wantN, r.n)
					if mode == "fully-accepted" {
						require.NoError(t, r.err)
					} else {
						require.Same(t, wantErr, r.err)
					}
					require.Nil(t, str.dataForWriting)
					require.Nil(t, str.nextFrame)
					frame, _, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
					require.Nil(t, frame.Frame)
					require.False(t, more)
					if terminal != "shutdown" {
						_, err := str.Write([]byte("later"))
						require.Same(t, wantErr, err)
						reset, ok, _ := str.getControlFrame(monotime.Now())
						require.True(t, ok)
						require.Equal(t, protocol.ByteCount(wantN), reset.Frame.(*wire.ResetStreamFrame).FinalSize)
						sender.EXPECT().onStreamCompleted(streamID)
						reset.Handler.OnAcked(reset.Frame)
					}
				})
			})
		}
	}
}

func TestSendStreamBlockedWriteReliableReset(t *testing.T) {
	for _, reserved := range []bool{false, true} {
		t.Run(fmt.Sprintf("reserved=%t", reserved), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const streamID protocol.StreamID = 42
				ctrl := gomock.NewController(t)
				sender := NewMockStreamSender(ctrl)
				str := newSendStream(context.Background(), streamID, sender, newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount), true)
				sender.EXPECT().onHasStreamData(streamID, str).Times(3)
				write := func(data string) {
					t.Helper()
					if reserved {
						require.NoError(t, str.TryWriteAll([]byte(data)))
					} else {
						_, err := str.Write([]byte(data))
						require.NoError(t, err)
					}
				}
				write("prefix")
				str.SetReliableBoundary()
				write("discarded")
				done := make(chan struct{})
				go func() {
					defer close(done)
					n, err := str.Write(make([]byte, protocol.MaxPacketBufferSize-6))
					assert.Zero(t, n)
					assert.Same(t, context.Cause(str.Context()), err)
				}()
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("write returned before cancellation")
				default:
				}
				sender.EXPECT().onHasStreamControlFrame(streamID, str)
				str.CancelWrite(123)
				synctest.Wait()
				<-done
				require.Nil(t, str.dataForWriting)
				reset, ok, _ := str.getControlFrame(monotime.Now())
				require.True(t, ok)
				finalSize := protocol.ByteCount(6)
				if reserved {
					finalSize = 15
				}
				require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, ErrorCode: 123, FinalSize: finalSize, ReliableSize: 6}, reset.Frame)
				reset.Handler.OnAcked(reset.Frame)
				frame, _, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
				require.NotNil(t, frame.Frame)
				require.Equal(t, []byte("prefix"), frame.Frame.Data)
				require.False(t, more)
				sender.EXPECT().onStreamCompleted(streamID)
				frame.Handler.OnAcked(frame.Frame)
				frame, _, more = str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
				require.Nil(t, frame.Frame)
				require.False(t, more)
				str.CancelWrite(456)
			})
		})
	}
}

func TestSendStreamBlockedWriteResetBeforeShutdown(t *testing.T) {
	const (
		streamID          protocol.StreamID  = 2 // client-initiated unidirectional stream
		initialStreamWin  protocol.ByteCount = 100
		initialConnWin    protocol.ByteCount = 200
		acceptedPrefixLen                    = 7
	)
	for _, tc := range []struct {
		name   string
		remote bool
	}{
		{name: "local_CancelWrite", remote: false},
		{name: "peer_STOP_SENDING", remote: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				sender := NewMockStreamSender(ctrl)
				connFC := newConnectionFlowController(protocol.MaxByteCount, protocol.MaxByteCount, nil, utils.NewRTTStats(), utils.DefaultLogger)
				connFC.UpdateSendWindow(initialConnWin)
				streamFC := newStreamFlowController(streamID, connFC, protocol.MaxByteCount, protocol.MaxByteCount, initialStreamWin, utils.NewRTTStats(), utils.DefaultLogger)

				streams := newOutgoingStreamsMap(
					protocol.StreamTypeUni,
					func(id protocol.StreamID) *SendStream {
						return newSendStream(context.Background(), id, sender, streamFC, false)
					},
					func(*blockedReport) {},
					protocol.PerspectiveClient,
				)
				streams.SetMaxStream(streamID)
				str, err := streams.OpenStream()
				require.NoError(t, err)

				// Hold onHasStreamData so reset and shutdown deterministically occur
				// after partial progress and before the writer resumes.
				resume := make(chan struct{})
				sender.EXPECT().onHasStreamData(streamID, str).Do(func(protocol.StreamID, *SendStream) { <-resume })

				data := bytes.Repeat([]byte("x"), int(protocol.MaxPacketBufferSize)+acceptedPrefixLen)
				type result struct {
					n   int
					err error
				}
				results := make(chan result, 1)
				go func() {
					n, err := str.Write(data)
					results <- result{n, err}
				}()
				synctest.Wait()
				require.Empty(t, results)

				maxBytes := expectedFrameHeaderLen(streamID, 0) + acceptedPrefixLen
				frame, _, _ := str.popStreamFrame(maxBytes, protocol.Version1)
				require.NotNil(t, frame.Frame)
				require.Equal(t, data[:acceptedPrefixLen], frame.Frame.Data)
				frame.Handler.OnAcked(frame.Frame)

				sender.EXPECT().onHasStreamControlFrame(streamID, str)
				if tc.remote {
					str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 123})
				} else {
					str.CancelWrite(123)
				}
				wantErr := &StreamError{StreamID: streamID, ErrorCode: 123, Remote: tc.remote}
				require.ErrorIs(t, context.Cause(str.Context()), wantErr)

				streams.CloseWithError(&ApplicationError{ErrorCode: 456})
				require.True(t, str.completed)
				gotStream, err := streams.GetStream(streamID)
				require.NoError(t, err)
				require.Nil(t, gotStream, "shutdown must clear the outgoing stream-map entry")

				close(resume)
				synctest.Wait()

				r := <-results
				require.Equal(t, acceptedPrefixLen, r.n)
				require.ErrorIs(t, r.err, wantErr)
				require.Same(t, context.Cause(str.Context()), r.err)
				require.Nil(t, str.dataForWriting)
				require.Nil(t, str.nextFrame)
				require.Equal(t, initialStreamWin-acceptedPrefixLen, streamFC.SendWindowSize())
				require.Equal(t, initialConnWin-acceptedPrefixLen, connFC.SendWindowSize())
				// mockSender expects zero onStreamCompleted calls: closeForShutdown owns shutdown completion.
				require.True(t, ctrl.Satisfied())
			})
		})
	}
}

func TestSendStreamResetStreamAtStopSendingPreservesFinalSize(t *testing.T) {
	t.Run("discarded TryWriteAll suffix before send", func(t *testing.T) {
		const (
			streamID   protocol.StreamID = 1337
			suffixSize                   = 32 << 10
		)
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		fc := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
		str := newSendStream(context.Background(), streamID, sender, fc, true)

		sender.EXPECT().onHasStreamData(streamID, str).Times(2)
		require.NoError(t, str.TryWriteAll([]byte("foobar")))
		str.SetReliableBoundary()
		require.NoError(t, str.TryWriteAll(bytes.Repeat([]byte("x"), suffixSize)))
		pending := str.nextFrame.Data

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelWrite(42)
		require.NotNil(t, str.nextFrame)
		require.LessOrEqual(t, cap(str.nextFrame.Data), int(protocol.MaxPacketBufferSize))
		require.NotSame(t, &pending[0], &str.nextFrame.Data[0], "discarded suffix storage must be released")

		cf1, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		wantFinalSize := protocol.ByteCount(6 + suffixSize)
		require.Equal(t, &wire.ResetStreamFrame{
			StreamID:     streamID,
			FinalSize:    wantFinalSize,
			ErrorCode:    42,
			ReliableSize: 6,
		}, cf1.Frame)

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 1234})
		cf2, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.ResetStreamFrame{
			StreamID:     streamID,
			FinalSize:    wantFinalSize,
			ErrorCode:    42,
			ReliableSize: 0,
		}, cf2.Frame)

		sender.EXPECT().onStreamCompleted(streamID)
		cf2.Handler.OnAcked(cf2.Frame)
		require.True(t, ctrl.Satisfied())
	})

	t.Run("discarded TryWriteAll suffix after send", func(t *testing.T) {
		const streamID protocol.StreamID = 1337
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		fc := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
		str := newSendStream(context.Background(), streamID, sender, fc, true)

		sender.EXPECT().onHasStreamData(streamID, str).Times(3)
		_, err := str.Write([]byte("foobar"))
		require.NoError(t, err)
		str.SetReliableBoundary()
		_, err = str.Write([]byte("baz"))
		require.NoError(t, err)
		f, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Equal(t, protocol.ByteCount(9), f.Frame.DataLen())
		require.False(t, hasMore)
		// Reserves flow-control credit beyond the reliable boundary, then gets discarded on CancelWrite.
		require.NoError(t, str.TryWriteAll([]byte("qux")))

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelWrite(42)
		require.Nil(t, str.nextFrame, "suffix beyond reliable offset must be discarded immediately")

		cf1, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.ResetStreamFrame{
			StreamID:     streamID,
			FinalSize:    12,
			ErrorCode:    42,
			ReliableSize: 6,
		}, cf1.Frame)

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 1234})
		cf2, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.ResetStreamFrame{
			StreamID:     streamID,
			FinalSize:    12,
			ErrorCode:    42,
			ReliableSize: 0,
		}, cf2.Frame)

		sender.EXPECT().onStreamCompleted(streamID)
		cf2.Handler.OnAcked(cf2.Frame)
		require.True(t, ctrl.Satisfied())
	})

	t.Run("completed reliable reset stays terminal after late STOP_SENDING", func(t *testing.T) {
		const streamID protocol.StreamID = 1337
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		fc := newTestStreamFlowControllerWithSendWindow(streamID, 100)
		str := newSendStream(context.Background(), streamID, sender, fc, true)

		sender.EXPECT().onHasStreamData(streamID, str).Times(2)
		_, err := str.Write([]byte("foobar"))
		require.NoError(t, err)
		str.SetReliableBoundary()
		require.NoError(t, str.TryWriteAll([]byte("baz")))

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelWrite(42)
		cf, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.ResetStreamFrame{
			StreamID:     streamID,
			FinalSize:    9,
			ErrorCode:    42,
			ReliableSize: 6,
		}, cf.Frame)

		f, _, hasMore := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Equal(t, []byte("foobar"), f.Frame.Data)
		require.False(t, hasMore)
		require.Nil(t, str.nextFrame)

		cf.Handler.OnAcked(cf.Frame)
		sender.EXPECT().onStreamCompleted(streamID)
		f.Handler.OnAcked(f.Frame)
		require.True(t, str.completed)

		// Discarded suffix is gone: window update does not re-schedule stream data.
		str.updateSendWindow(200)
		// Completed reliable reset must stay terminal on a late STOP_SENDING.
		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 999})
		_, ok, hasMore = str.getControlFrame(monotime.Now())
		require.False(t, ok)
		require.False(t, hasMore)
		require.True(t, ctrl.Satisfied())
	})
}

func TestSendStreamResetStreamAtFlowControlAccounting(t *testing.T) {
	t.Run("stream window limited then updated", func(t *testing.T) {
		const (
			streamID protocol.StreamID  = 1337
			connWin  protocol.ByteCount = 100
		)
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		connFC := newConnectionFlowController(protocol.MaxByteCount, protocol.MaxByteCount, nil, utils.NewRTTStats(), utils.DefaultLogger)
		connFC.UpdateSendWindow(connWin)
		streamFC := newStreamFlowController(streamID, connFC, protocol.MaxByteCount, protocol.MaxByteCount, 3, utils.NewRTTStats(), utils.DefaultLogger)
		str := newSendStream(context.Background(), streamID, sender, streamFC, true)

		sender.EXPECT().onHasStreamData(streamID, str)
		_, err := str.Write([]byte("foobar"))
		require.NoError(t, err)
		str.SetReliableBoundary()

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelWrite(42)

		// Blocked on stream window (3 < 6).
		_, ok, hasMore := str.getControlFrame(monotime.Now())
		require.False(t, ok)
		require.True(t, hasMore)
		require.Equal(t, protocol.ByteCount(3), streamFC.SendWindowSize())
		require.Equal(t, connWin, connFC.SendWindowSize())

		// Partial reliable prefix can still be popped within the 3-byte window.
		f1, blocked, hasMoreData := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f1.Frame)
		require.Equal(t, []byte("foo"), f1.Frame.Data)
		require.False(t, hasMoreData)
		require.Zero(t, streamFC.SendWindowSize())
		require.Equal(t, connWin-3, connFC.SendWindowSize())

		require.NotNil(t, blocked)
		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.blockedHandler().OnLost(blocked)
		retry, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.Equal(t, blocked, retry.Frame)
		require.True(t, hasMore, "the reliable reset must remain scheduled")

		// Still blocked until the remaining 3 bytes have credit.
		_, ok, hasMore = str.getControlFrame(monotime.Now())
		require.False(t, ok)
		require.True(t, hasMore)

		sender.EXPECT().onHasStreamData(streamID, str)
		str.updateSendWindow(6)
		cf, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 6, ErrorCode: 42, ReliableSize: 6}, cf.Frame)
		require.Zero(t, streamFC.SendWindowSize())
		require.Equal(t, connWin-6, connFC.SendWindowSize())

		// Losing and retransmitting the reset must not charge flow control again.
		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		cf.Handler.OnLost(cf.Frame)
		cf2, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, cf.Frame, cf2.Frame)
		require.Zero(t, streamFC.SendWindowSize())
		require.Equal(t, connWin-6, connFC.SendWindowSize())

		// Packetizing and retransmitting the remaining reliable prefix must not charge again.
		f2, _, hasMoreData := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f2.Frame)
		require.Equal(t, []byte("bar"), f2.Frame.Data)
		require.False(t, hasMoreData)
		require.Zero(t, streamFC.SendWindowSize())
		require.Equal(t, connWin-6, connFC.SendWindowSize())

		sender.EXPECT().onHasStreamRetransmission(streamID, str)
		f2.Handler.OnLost(f2.Frame)
		r2, hasMoreRetrans := str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, r2.Frame)
		require.False(t, hasMoreRetrans)
		require.Equal(t, []byte("bar"), r2.Frame.Data)
		require.Zero(t, streamFC.SendWindowSize())
		require.Equal(t, connWin-6, connFC.SendWindowSize())

		f1.Handler.OnAcked(f1.Frame)
		r2.Handler.OnAcked(r2.Frame)
		sender.EXPECT().onStreamCompleted(streamID)
		cf2.Handler.OnAcked(cf2.Frame)
		require.True(t, ctrl.Satisfied())
	})

	t.Run("connection window limited then updated", func(t *testing.T) {
		const (
			streamID  protocol.StreamID  = 1337
			streamWin protocol.ByteCount = 100
		)
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		connFC := newConnectionFlowController(protocol.MaxByteCount, protocol.MaxByteCount, nil, utils.NewRTTStats(), utils.DefaultLogger)
		connFC.UpdateSendWindow(3)
		streamFC := newStreamFlowController(streamID, connFC, protocol.MaxByteCount, protocol.MaxByteCount, streamWin, utils.NewRTTStats(), utils.DefaultLogger)
		str := newSendStream(context.Background(), streamID, sender, streamFC, true)

		sender.EXPECT().onHasStreamData(streamID, str)
		_, err := str.Write([]byte("foobar"))
		require.NoError(t, err)
		str.SetReliableBoundary()

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelWrite(42)

		// Blocked on connection window (3 < 6) even though stream window is 100.
		_, ok, hasMore := str.getControlFrame(monotime.Now())
		require.False(t, ok)
		require.True(t, hasMore)
		require.Equal(t, protocol.ByteCount(3), connFC.SendWindowSize())
		require.Zero(t, streamFC.BytesSent())

		require.True(t, connFC.UpdateSendWindow(6))
		cf, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 6, ErrorCode: 42, ReliableSize: 6}, cf.Frame)
		require.Equal(t, protocol.ByteCount(6), streamFC.BytesSent())
		require.Zero(t, connFC.SendWindowSize())

		f, _, hasMoreData := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		require.Equal(t, []byte("foobar"), f.Frame.Data)
		require.False(t, hasMoreData)
		require.Equal(t, protocol.ByteCount(6), streamFC.BytesSent())
		require.Zero(t, connFC.SendWindowSize())

		f.Handler.OnAcked(f.Frame)
		sender.EXPECT().onStreamCompleted(streamID)
		cf.Handler.OnAcked(cf.Frame)
		require.True(t, ctrl.Satisfied())
	})

	t.Run("previously reserved TryWriteAll bytes and lost reset", func(t *testing.T) {
		const streamID protocol.StreamID = 1337
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		connFC := newConnectionFlowController(protocol.MaxByteCount, protocol.MaxByteCount, nil, utils.NewRTTStats(), utils.DefaultLogger)
		connFC.UpdateSendWindow(9)
		streamFC := newStreamFlowController(streamID, connFC, protocol.MaxByteCount, protocol.MaxByteCount, 9, utils.NewRTTStats(), utils.DefaultLogger)
		str := newSendStream(context.Background(), streamID, sender, streamFC, true)

		sender.EXPECT().onHasStreamData(streamID, str).Times(2)
		require.NoError(t, str.TryWriteAll([]byte("foobar")))
		str.SetReliableBoundary()
		require.NoError(t, str.TryWriteAll([]byte("baz")))
		require.Zero(t, streamFC.SendWindowSize())
		require.Zero(t, connFC.SendWindowSize())

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelWrite(42)

		// All 9 bytes were already reserved by TryWriteAll, so emission succeeds with 0 remaining window.
		cf, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 9, ErrorCode: 42, ReliableSize: 6}, cf.Frame)
		require.Equal(t, protocol.ByteCount(9), streamFC.BytesSent())

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		cf.Handler.OnLost(cf.Frame)
		cf2, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, cf.Frame, cf2.Frame)
		require.Equal(t, protocol.ByteCount(9), streamFC.BytesSent())

		f, _, hasMoreData := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		require.Equal(t, []byte("foobar"), f.Frame.Data)
		require.False(t, hasMoreData)
		require.Equal(t, protocol.ByteCount(9), streamFC.BytesSent())

		f.Handler.OnAcked(f.Frame)
		sender.EXPECT().onStreamCompleted(streamID)
		cf2.Handler.OnAcked(cf2.Frame)
		require.True(t, ctrl.Satisfied())
	})

	t.Run("STOP_SENDING while reset is blocked on flow control", func(t *testing.T) {
		const streamID protocol.StreamID = 1337
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		fc := newTestStreamFlowControllerWithSendWindow(streamID, 3)
		str := newSendStream(context.Background(), streamID, sender, fc, true)

		sender.EXPECT().onHasStreamData(streamID, str)
		_, err := str.Write([]byte("foobar"))
		require.NoError(t, err)
		str.SetReliableBoundary()

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelWrite(42)
		_, ok, hasMore := str.getControlFrame(monotime.Now())
		require.False(t, ok)
		require.True(t, hasMore)

		// Peer sends STOP_SENDING before RESET_STREAM_AT was ever emitted:
		// follow-up RESET_STREAM advertises FinalSize 0 (within window 3) and emits immediately.
		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 999})
		cf, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 0, ErrorCode: 42, ReliableSize: 0}, cf.Frame)
		require.Zero(t, fc.BytesSent())

		sender.EXPECT().onStreamCompleted(streamID)
		cf.Handler.OnAcked(cf.Frame)
		require.True(t, ctrl.Satisfied())
	})

	t.Run("shutdown clears pending reset and stops polling without charging credit", func(t *testing.T) {
		for _, limitLevel := range []string{"stream", "connection"} {
			t.Run(limitLevel, func(t *testing.T) {
				const streamID protocol.StreamID = 1337
				ctrl := gomock.NewController(t)
				sender := NewMockStreamSender(ctrl)
				connWin := protocol.ByteCount(100)
				streamWin := protocol.ByteCount(100)
				if limitLevel == "stream" {
					streamWin = 3
				} else {
					connWin = 3
				}
				connFC := newConnectionFlowController(protocol.MaxByteCount, protocol.MaxByteCount, nil, utils.NewRTTStats(), utils.DefaultLogger)
				connFC.UpdateSendWindow(connWin)
				streamFC := newStreamFlowController(streamID, connFC, protocol.MaxByteCount, protocol.MaxByteCount, streamWin, utils.NewRTTStats(), utils.DefaultLogger)
				str := newSendStream(context.Background(), streamID, sender, streamFC, true)

				sender.EXPECT().onHasStreamData(streamID, str)
				_, err := str.Write([]byte("foobar"))
				require.NoError(t, err)
				str.SetReliableBoundary()

				sender.EXPECT().onHasStreamControlFrame(streamID, str)
				str.CancelWrite(42)
				_, ok, hasMore := str.getControlFrame(monotime.Now())
				require.False(t, ok)
				require.True(t, hasMore)

				str.closeForShutdown(assert.AnError)
				if limitLevel == "stream" {
					str.updateSendWindow(6)
				} else {
					require.True(t, connFC.UpdateSendWindow(6))
				}
				_, ok, hasMore = str.getControlFrame(monotime.Now())
				require.False(t, ok)
				require.False(t, hasMore)
				require.Zero(t, streamFC.BytesSent())
				if limitLevel == "stream" {
					require.Equal(t, protocol.ByteCount(6), streamFC.SendWindowSize())
					require.Equal(t, connWin, connFC.SendWindowSize())
				} else {
					require.Equal(t, protocol.ByteCount(6), connFC.SendWindowSize())
				}
				require.True(t, ctrl.Satisfied())
			})
		}
	})

	t.Run("stale reset notification after 0-RTT rejection evicts without charging credit", func(t *testing.T) {
		const streamID protocol.StreamID = 2
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		connFC := newConnectionFlowController(protocol.MaxByteCount, protocol.MaxByteCount, nil, utils.NewRTTStats(), utils.DefaultLogger)
		connFC.UpdateSendWindow(100)
		fr := newFramer(connFC, nil)

		oldFC := newStreamFlowController(streamID, connFC, protocol.MaxByteCount, protocol.MaxByteCount, 3, utils.NewRTTStats(), utils.DefaultLogger)
		oldStr := newSendStream(context.Background(), streamID, sender, oldFC, true)
		sender.EXPECT().onHasStreamData(streamID, oldStr)
		_, err := oldStr.Write([]byte("foobar"))
		require.NoError(t, err)
		oldStr.SetReliableBoundary()

		// Capture the stale CancelWrite notification and deliver it only after 0-RTT rejection.
		var staleNotify func()
		sender.EXPECT().onHasStreamControlFrame(streamID, oldStr).Do(func(_ protocol.StreamID, g streamControlFrameGetter) {
			staleNotify = func() { fr.AddStreamWithControlFrames(g) }
		})
		oldStr.CancelWrite(42)
		require.NotNil(t, staleNotify)

		// 0-RTT rejection shuts down old streams and resets framer + connection flow controller.
		oldStr.closeForShutdown(Err0RTTRejected)
		fr.Handle0RTTRejection()
		connFC.Reset()
		connFC.UpdateSendWindow(100)

		// Deliver stale notification after 0-RTT rejection; first poll evicts it cleanly.
		staleNotify()
		require.True(t, fr.HasData())
		frames, _ := fr.AppendControlFrames(nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
		require.Empty(t, frames)
		require.False(t, fr.HasData())
		require.Zero(t, oldFC.BytesSent())
		require.Equal(t, protocol.ByteCount(100), connFC.SendWindowSize())

		// Replacement stream with the same ID can now emit its control frame.
		newFC := newStreamFlowController(streamID, connFC, protocol.MaxByteCount, protocol.MaxByteCount, 100, utils.NewRTTStats(), utils.DefaultLogger)
		newStr := newSendStream(context.Background(), streamID, sender, newFC, true)
		sender.EXPECT().onHasStreamControlFrame(streamID, newStr).Do(func(_ protocol.StreamID, g streamControlFrameGetter) {
			fr.AddStreamWithControlFrames(g)
		})
		newStr.CancelWrite(77)
		frames, _ = fr.AppendControlFrames(nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
		require.Len(t, frames, 1)
		require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 0, ErrorCode: 77}, frames[0].Frame)
		require.False(t, fr.HasData())
		require.True(t, ctrl.Satisfied())
	})

	t.Run("reset OnLost after shutdown does not requeue", func(t *testing.T) {
		const streamID protocol.StreamID = 1337
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		fc := newTestStreamFlowControllerWithSendWindow(streamID, 100)
		str := newSendStream(context.Background(), streamID, sender, fc, true)

		sender.EXPECT().onHasStreamData(streamID, str)
		_, err := str.Write([]byte("foobar"))
		require.NoError(t, err)
		str.SetReliableBoundary()

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelWrite(42)
		cf, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)

		str.closeForShutdown(assert.AnError)
		// OnLost after shutdown must not requeue or notify sender.
		cf.Handler.OnLost(cf.Frame)
		_, ok, hasMore = str.getControlFrame(monotime.Now())
		require.False(t, ok)
		require.False(t, hasMore)
		require.True(t, ctrl.Satisfied())
	})
}

func TestSendStreamReliableResetAfterCloseSuppressesConflictingFin(t *testing.T) {
	t.Run("fresh packetization after Close then CancelWrite", func(t *testing.T) {
		for _, split := range []bool{false, true} {
			name := "single frame"
			if split {
				name = "multi-frame prefix"
			}
			t.Run(name, func(t *testing.T) {
				const streamID protocol.StreamID = 1337
				ctrl := gomock.NewController(t)
				sender := NewMockStreamSender(ctrl)
				fc := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
				str := newSendStream(context.Background(), streamID, sender, fc, true)

				sender.EXPECT().onHasStreamData(streamID, str).Times(3)
				require.NoError(t, str.TryWriteAll([]byte("foobar")))
				str.SetReliableBoundary()
				require.NoError(t, str.TryWriteAll([]byte("baz")))
				require.NoError(t, str.Close())

				sender.EXPECT().onHasStreamControlFrame(streamID, str)
				str.CancelWrite(42)

				cf, ok, hasMore := str.getControlFrame(monotime.Now())
				require.True(t, ok)
				require.False(t, hasMore)
				require.Equal(t, &wire.ResetStreamFrame{
					StreamID:     streamID,
					FinalSize:    9,
					ErrorCode:    42,
					ReliableSize: 6,
				}, cf.Frame)

				var sent []ackhandler.StreamFrame
				if split {
					f1, blocked, more := str.popStreamFrame(3+expectedFrameHeaderLen(streamID, 0), protocol.Version1)
					require.Nil(t, blocked)
					require.True(t, more)
					require.EqualExportedValues(t,
						&wire.StreamFrame{StreamID: streamID, Offset: 0, Data: []byte("foo"), DataLenPresent: true, Fin: false},
						f1.Frame,
					)
					f2, blocked, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
					require.Nil(t, blocked)
					require.False(t, more)
					require.EqualExportedValues(t,
						&wire.StreamFrame{StreamID: streamID, Offset: 3, Data: []byte("bar"), DataLenPresent: true, Fin: false},
						f2.Frame,
					)
					sent = append(sent, f1, f2)
				} else {
					f, blocked, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
					require.Nil(t, blocked)
					require.False(t, more)
					require.EqualExportedValues(t,
						&wire.StreamFrame{StreamID: streamID, Offset: 0, Data: []byte("foobar"), DataLenPresent: true, Fin: false},
						f.Frame,
					)
					sent = append(sent, f)
				}

				// No bare FIN or extra data after the reliable prefix.
				empty, blocked, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
				require.Nil(t, empty.Frame)
				require.Nil(t, blocked)
				require.False(t, more)

				cf.Handler.OnAcked(cf.Frame)
				for i, f := range sent {
					if i == len(sent)-1 {
						sender.EXPECT().onStreamCompleted(streamID)
					}
					f.Handler.OnAcked(f.Frame)
				}
				require.True(t, ctrl.Satisfied())
			})
		}
	})

	t.Run("fresh packetization after CancelWrite then Close", func(t *testing.T) {
		const streamID protocol.StreamID = 1337
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		fc := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
		str := newSendStream(context.Background(), streamID, sender, fc, true)

		sender.EXPECT().onHasStreamData(streamID, str).Times(2)
		require.NoError(t, str.TryWriteAll([]byte("foobar")))
		str.SetReliableBoundary()
		require.NoError(t, str.TryWriteAll([]byte("baz")))

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelWrite(42)
		require.ErrorContains(t, str.Close(), "close called for canceled stream")

		cf, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.ResetStreamFrame{
			StreamID:     streamID,
			FinalSize:    9,
			ErrorCode:    42,
			ReliableSize: 6,
		}, cf.Frame)

		f, blocked, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Nil(t, blocked)
		require.False(t, more)
		require.EqualExportedValues(t,
			&wire.StreamFrame{StreamID: streamID, Offset: 0, Data: []byte("foobar"), DataLenPresent: true, Fin: false},
			f.Frame,
		)

		cf.Handler.OnAcked(cf.Frame)
		sender.EXPECT().onStreamCompleted(streamID)
		f.Handler.OnAcked(f.Frame)
		require.True(t, ctrl.Satisfied())
	})

	t.Run("fresh packetization after buffered Write Close CancelWrite suppresses Fin", func(t *testing.T) {
		const streamID protocol.StreamID = 1337
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		fc := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
		str := newSendStream(context.Background(), streamID, sender, fc, true)

		sender.EXPECT().onHasStreamData(streamID, str).Times(3)
		_, err := str.Write([]byte("foobar"))
		require.NoError(t, err)
		str.SetReliableBoundary()
		_, err = str.Write([]byte("baz"))
		require.NoError(t, err)
		require.NoError(t, str.Close())

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelWrite(42)

		cf, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.ResetStreamFrame{
			StreamID:     streamID,
			FinalSize:    6,
			ErrorCode:    42,
			ReliableSize: 6,
		}, cf.Frame)

		f, blocked, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Nil(t, blocked)
		require.False(t, more)
		require.EqualExportedValues(t,
			&wire.StreamFrame{StreamID: streamID, Offset: 0, Data: []byte("foobar"), DataLenPresent: true, Fin: false},
			f.Frame,
		)

		cf.Handler.OnAcked(cf.Frame)
		sender.EXPECT().onStreamCompleted(streamID)
		f.Handler.OnAcked(f.Frame)
		require.True(t, ctrl.Satisfied())
	})

	t.Run("lost FIN frame queued before CancelWrite", func(t *testing.T) {
		const streamID protocol.StreamID = 1337
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		fc := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
		str := newSendStream(context.Background(), streamID, sender, fc, true)

		sender.EXPECT().onHasStreamData(streamID, str).Times(3)
		_, err := str.Write([]byte("foobar"))
		require.NoError(t, err)
		str.SetReliableBoundary()
		_, err = str.Write([]byte("baz"))
		require.NoError(t, err)
		require.NoError(t, str.Close())

		orig, blocked, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Nil(t, blocked)
		require.False(t, more)
		require.EqualExportedValues(t,
			&wire.StreamFrame{StreamID: streamID, Offset: 0, Data: []byte("foobarbaz"), DataLenPresent: true, Fin: true},
			orig.Frame,
		)

		sender.EXPECT().onHasStreamRetransmission(streamID, str)
		orig.Handler.OnLost(orig.Frame)

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelWrite(42)

		cf, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.ResetStreamFrame{
			StreamID:     streamID,
			FinalSize:    9,
			ErrorCode:    42,
			ReliableSize: 6,
		}, cf.Frame)

		retrans, hasMoreRetrans := str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
		require.False(t, hasMoreRetrans)
		require.EqualExportedValues(t,
			&wire.StreamFrame{StreamID: streamID, Offset: 0, Data: []byte("foobar"), DataLenPresent: true, Fin: false},
			retrans.Frame,
		)

		cf.Handler.OnAcked(cf.Frame)
		sender.EXPECT().onStreamCompleted(streamID)
		retrans.Handler.OnAcked(retrans.Frame)
		require.True(t, ctrl.Satisfied())
	})

	t.Run("lost FIN frame after CancelWrite", func(t *testing.T) {
		const streamID protocol.StreamID = 1337
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		fc := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
		str := newSendStream(context.Background(), streamID, sender, fc, true)

		sender.EXPECT().onHasStreamData(streamID, str).Times(3)
		_, err := str.Write([]byte("foobar"))
		require.NoError(t, err)
		str.SetReliableBoundary()
		_, err = str.Write([]byte("baz"))
		require.NoError(t, err)
		require.NoError(t, str.Close())

		orig, blocked, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.Nil(t, blocked)
		require.False(t, more)
		require.EqualExportedValues(t,
			&wire.StreamFrame{StreamID: streamID, Offset: 0, Data: []byte("foobarbaz"), DataLenPresent: true, Fin: true},
			orig.Frame,
		)

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelWrite(42)

		cf, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.ResetStreamFrame{
			StreamID:     streamID,
			FinalSize:    9,
			ErrorCode:    42,
			ReliableSize: 6,
		}, cf.Frame)

		sender.EXPECT().onHasStreamRetransmission(streamID, str)
		orig.Handler.OnLost(orig.Frame)

		retrans, hasMoreRetrans := str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
		require.False(t, hasMoreRetrans)
		require.EqualExportedValues(t,
			&wire.StreamFrame{StreamID: streamID, Offset: 0, Data: []byte("foobar"), DataLenPresent: true, Fin: false},
			retrans.Frame,
		)

		cf.Handler.OnAcked(cf.Frame)
		sender.EXPECT().onStreamCompleted(streamID)
		retrans.Handler.OnAcked(retrans.Frame)
		require.True(t, ctrl.Satisfied())
	})

	t.Run("non-truncated lost FIN frame at established FinalSize retains Fin", func(t *testing.T) {
		for _, cancelFirst := range []bool{false, true} {
			name := "loss before cancel"
			if cancelFirst {
				name = "cancel before loss"
			}
			t.Run(name, func(t *testing.T) {
				const streamID protocol.StreamID = 1337
				ctrl := gomock.NewController(t)
				sender := NewMockStreamSender(ctrl)
				fc := newTestStreamFlowControllerWithSendWindow(streamID, protocol.MaxByteCount)
				str := newSendStream(context.Background(), streamID, sender, fc, true)

				sender.EXPECT().onHasStreamData(streamID, str).Times(2)
				_, err := str.Write([]byte("foobar"))
				require.NoError(t, err)
				str.SetReliableBoundary()
				require.NoError(t, str.Close())

				orig, blocked, more := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
				require.Nil(t, blocked)
				require.False(t, more)
				require.EqualExportedValues(t,
					&wire.StreamFrame{StreamID: streamID, Offset: 0, Data: []byte("foobar"), DataLenPresent: true, Fin: true},
					orig.Frame,
				)

				sender.EXPECT().onHasStreamControlFrame(streamID, str)
				sender.EXPECT().onHasStreamRetransmission(streamID, str)
				if cancelFirst {
					str.CancelWrite(42)
					orig.Handler.OnLost(orig.Frame)
				} else {
					orig.Handler.OnLost(orig.Frame)
					str.CancelWrite(42)
				}

				cf, ok, hasMore := str.getControlFrame(monotime.Now())
				require.True(t, ok)
				require.False(t, hasMore)
				require.Equal(t, &wire.ResetStreamFrame{
					StreamID:     streamID,
					FinalSize:    6,
					ErrorCode:    42,
					ReliableSize: 6,
				}, cf.Frame)

				retrans, hasMoreRetrans := str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
				require.False(t, hasMoreRetrans)
				require.EqualExportedValues(t,
					&wire.StreamFrame{StreamID: streamID, Offset: 0, Data: []byte("foobar"), DataLenPresent: true, Fin: true},
					retrans.Frame,
				)

				cf.Handler.OnAcked(cf.Frame)
				sender.EXPECT().onStreamCompleted(streamID)
				retrans.Handler.OnAcked(retrans.Frame)
				require.True(t, ctrl.Satisfied())
			})
		}
	})
}

func TestSendStreamReplacementResetAfter0RTTRejection(t *testing.T) {
	for _, tc := range []struct {
		name              string
		retiredBeforeLive bool
	}{
		{name: "retired notification arrives before replacement reset", retiredBeforeLive: true},
		{name: "retired notification arrives after replacement reset", retiredBeforeLive: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const streamID protocol.StreamID = 2
			ctrl := gomock.NewController(t)
			sender := NewMockStreamSender(ctrl)
			connFC := newConnectionFlowController(protocol.MaxByteCount, protocol.MaxByteCount, nil, utils.NewRTTStats(), utils.DefaultLogger)
			connFC.UpdateSendWindow(100)
			fr := newFramer(connFC, nil)

			oldFC := newStreamFlowController(streamID, connFC, protocol.MaxByteCount, protocol.MaxByteCount, 3, utils.NewRTTStats(), utils.DefaultLogger)
			oldStr := newSendStream(context.Background(), streamID, sender, oldFC, true)
			sender.EXPECT().onHasStreamData(streamID, oldStr)
			_, err := oldStr.Write([]byte("foobar"))
			require.NoError(t, err)
			oldStr.SetReliableBoundary()

			var retiredNotify func()
			sender.EXPECT().onHasStreamControlFrame(streamID, oldStr).Do(func(_ protocol.StreamID, g streamControlFrameGetter) {
				retiredNotify = func() { fr.AddStreamWithControlFrames(g) }
			})
			oldStr.CancelWrite(42)
			require.NotNil(t, retiredNotify)

			oldStr.closeForShutdown(Err0RTTRejected)
			fr.Handle0RTTRejection()
			connFC.Reset()
			connFC.UpdateSendWindow(100)

			newFC := newStreamFlowController(streamID, connFC, protocol.MaxByteCount, protocol.MaxByteCount, 100, utils.NewRTTStats(), utils.DefaultLogger)
			newStr := newSendStream(context.Background(), streamID, sender, newFC, true)
			sender.EXPECT().onHasStreamControlFrame(streamID, newStr).Do(func(_ protocol.StreamID, g streamControlFrameGetter) {
				fr.AddStreamWithControlFrames(g)
			})

			if tc.retiredBeforeLive {
				retiredNotify()
				newStr.CancelWrite(77)
			} else {
				newStr.CancelWrite(77)
				retiredNotify()
			}

			frames, _ := fr.AppendControlFrames(nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
			require.Len(t, frames, 1)
			require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 0, ErrorCode: 77}, frames[0].Frame)
			require.False(t, fr.HasData())
			require.Zero(t, oldFC.BytesSent())
			require.Equal(t, protocol.ByteCount(100), connFC.SendWindowSize())

			sender.EXPECT().onStreamCompleted(streamID)
			frames[0].Handler.OnAcked(frames[0].Frame)
			require.True(t, ctrl.Satisfied())
		})
	}
}
