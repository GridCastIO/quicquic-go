package quic

import (
	"errors"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// interruptAfter bounds an operation without moving its buffer access to a worker.
// The returned function also joins a timeout callback that has already started.
func interruptAfter(timeout time.Duration, interrupt func()) func() {
	done := make(chan struct{})
	timer := time.AfterFunc(timeout, func() {
		defer close(done)
		interrupt()
	})
	return func() {
		if !timer.Stop() {
			<-done
		}
	}
}

type readerWithTimeout struct {
	Reader interface {
		io.Reader
		SetReadDeadline(time.Time) error
	}
	Timeout time.Duration
}

func (r *readerWithTimeout) Read(p []byte) (int, error) {
	stop := interruptAfter(r.Timeout, func() { _ = r.Reader.SetReadDeadline(time.Now()) })
	defer stop()
	return r.Reader.Read(p)
}

type peeker interface {
	Peek([]byte) (int, error)
	SetReadDeadline(time.Time) error
}

type peekerWithTimeout struct {
	Peeker  peeker
	Timeout time.Duration
}

func (p *peekerWithTimeout) Peek(b []byte) (int, error) {
	stop := interruptAfter(p.Timeout, func() { _ = p.Peeker.SetReadDeadline(time.Now()) })
	defer stop()
	return p.Peeker.Peek(b)
}

func TestReceiveStreamReadData(t *testing.T) {
	mockFC := newTestStreamFlowController(42)
	str := newReceiveStream(42, nil, mockFC)

	// read an entire frame
	now := monotime.Now()
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte{0xde, 0xad, 0xbe, 0xef}}, now))
	b := make([]byte, 4)
	n, err := (&readerWithTimeout{Reader: str, Timeout: time.Second}).Read(b)
	require.NoError(t, err)
	require.Equal(t, 4, n)
	require.Equal(t, []byte{0xde, 0xad, 0xbe, 0xef}, b)

	// split a frame across multiple reads
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 4, Data: []byte{0xca, 0xfe, 0xba, 0xbe}}, now))
	b = make([]byte, 2)
	n, err = (&readerWithTimeout{Reader: str, Timeout: time.Second}).Read(b)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, []byte{0xca, 0xfe}, b)
	n, err = (&readerWithTimeout{Reader: str, Timeout: time.Second}).Read(b)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, []byte{0xba, 0xbe}, b)

	// combine two frames
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 8, Data: []byte{'f', 'o', 'o'}}, now))
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 11, Data: []byte{'b', 'a', 'r'}}, now))
	b = make([]byte, 6)
	n, err = (&readerWithTimeout{Reader: str, Timeout: time.Second}).Read(b)
	require.NoError(t, err)
	require.Equal(t, 6, n)
	require.Equal(t, []byte{'f', 'o', 'o', 'b', 'a', 'r'}, b)

	// reordered frames
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 17, Data: []byte{'b', 'a', 'z'}}, now))
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 14, Data: []byte{'f', 'o', 'o'}}, now))
	b = make([]byte, 6)
	n, err = (&readerWithTimeout{Reader: str, Timeout: time.Second}).Read(b)
	require.NoError(t, err)
	require.Equal(t, 6, n)
	require.Equal(t, []byte{'f', 'o', 'o', 'b', 'a', 'z'}, b)
}

func TestReceiveStreamPeekData(t *testing.T) {
	mockFC := newTestStreamFlowController(42)
	str := newReceiveStream(42, nil, mockFC)
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foo")}, monotime.Now()))
	b := make([]byte, 2)
	n, err := (&peekerWithTimeout{Peeker: str, Timeout: time.Second}).Peek(b)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, []byte("fo"), b)

	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("bar"), Offset: 3}, monotime.Now()))
	b = make([]byte, 6)
	n, err = (&peekerWithTimeout{Peeker: str, Timeout: time.Second}).Peek(b)
	require.NoError(t, err)
	require.Equal(t, 6, n)
	require.Equal(t, []byte("foobar"), b)

	_, err = str.Read([]byte{0, 0})
	require.NoError(t, err)

	b = make([]byte, 2)
	n, err = (&peekerWithTimeout{Peeker: str, Timeout: time.Second}).Peek(b)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, []byte("ob"), b)
	b = make([]byte, 4)
	n, err = (&peekerWithTimeout{Peeker: str, Timeout: time.Second}).Peek(b)
	require.NoError(t, err)
	require.Equal(t, 4, n)
	require.Equal(t, []byte("obar"), b)
}

func TestReceiveStreamBlockRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowController(42)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newReceiveStream(42, mockSender, mockFC)

		errChan := make(chan error, 1)
		start := monotime.Now()
		go func() {
			frame := &wire.StreamFrame{Data: []byte{0xde, 0xad}}
			time.Sleep(time.Hour)
			errChan <- str.handleStreamFrame(frame, monotime.Now())
		}()

		n, err := (&readerWithTimeout{Reader: str, Timeout: 2 * time.Hour}).Read(make([]byte, 2))
		require.NoError(t, err)
		require.Equal(t, 2, n)
		require.Equal(t, time.Hour, monotime.Since(start))
		require.NoError(t, <-errChan)
	})
}

func TestReceiveStreamBlockPeek(t *testing.T) {
	t.Run("single STREAM frame", func(t *testing.T) {
		testReceiveStreamBlockPeek(t, false)
	})

	t.Run("multiple STREAM frames", func(t *testing.T) {
		testReceiveStreamBlockPeek(t, true)
	})
}

func testReceiveStreamBlockPeek(t *testing.T, smallWrites bool) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowController(42)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newReceiveStream(42, mockSender, mockFC)

		errChan := make(chan error, 2)
		start := monotime.Now()
		go func() {
			if smallWrites {
				time.Sleep(30 * time.Minute)
				errChan <- str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foo")}, monotime.Now())
				time.Sleep(30 * time.Minute)
				errChan <- str.handleStreamFrame(&wire.StreamFrame{Offset: 3, Data: []byte("bar")}, monotime.Now())
			} else {
				time.Sleep(time.Hour)
				errChan <- str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar")}, monotime.Now())
			}
		}()

		b := make([]byte, 6)
		n, err := (&peekerWithTimeout{Peeker: str, Timeout: 2 * time.Hour}).Peek(b)
		require.NoError(t, err)
		require.Equal(t, 6, n)
		require.Equal(t, []byte("foobar"), b)
		require.Equal(t, time.Hour, monotime.Since(start))
		require.NoError(t, <-errChan)
		if smallWrites {
			require.NoError(t, <-errChan)
		}
	})
}

func TestReceiveStreamReadOverlappingData(t *testing.T) {
	mockFC := newTestStreamFlowController(42)
	str := newReceiveStream(42, nil, mockFC)

	// receive the same frame multiple times
	now := monotime.Now()
	for range 3 {
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte{0xde, 0xad, 0xbe, 0xef}}, now))
	}
	b := make([]byte, 4)
	n, err := (&readerWithTimeout{Reader: str, Timeout: time.Second}).Read(b)
	require.NoError(t, err)
	require.Equal(t, 4, n)
	require.Equal(t, []byte{0xde, 0xad, 0xbe, 0xef}, b)

	// receive overlapping data
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 4, Data: []byte("foob")}, now))
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 6, Data: []byte("obar")}, now))
	b = make([]byte, 6)
	n, err = (&readerWithTimeout{Reader: str, Timeout: time.Second}).Read(b)
	require.NoError(t, err)
	require.Equal(t, 6, n)
	require.Equal(t, []byte("foobar"), b)
}

func TestReceiveStreamFlowControlUpdates(t *testing.T) {
	t.Run("stream", func(t *testing.T) {
		testReceiveStreamFlowControlUpdates(t, true, false)
	})

	t.Run("connection", func(t *testing.T) {
		testReceiveStreamFlowControlUpdates(t, false, true)
	})
}

func testReceiveStreamFlowControlUpdates(t *testing.T, hasStreamWindowUpdate, hasConnWindowUpdate bool) {
	const streamID protocol.StreamID = 42
	mockCtrl := gomock.NewController(t)
	streamReceiveWindow := protocol.MaxByteCount
	connReceiveWindow := protocol.MaxByteCount
	if hasStreamWindowUpdate {
		streamReceiveWindow = 4
	}
	if hasConnWindowUpdate {
		connReceiveWindow = 4
	}
	mockFC := newTestStreamFlowControllerWithWindows(42, 0, streamReceiveWindow, connReceiveWindow)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(streamID, mockSender, mockFC)

	now := monotime.Now()
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte{0xde, 0xad, 0xbe, 0xef}}, now))

	if hasStreamWindowUpdate {
		mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	}
	if hasConnWindowUpdate {
		mockSender.EXPECT().onHasConnectionData()
	}
	n, err := (&readerWithTimeout{Reader: str, Timeout: time.Second}).Read(make([]byte, 3))
	require.NoError(t, err)
	require.Equal(t, 3, n)
	require.True(t, mockCtrl.Satisfied())

	if hasStreamWindowUpdate {
		now = now.Add(time.Second)
		f, ok, hasMore := str.getControlFrame(now)
		require.True(t, ok)
		require.Equal(t, &wire.MaxStreamDataFrame{StreamID: streamID, MaximumStreamData: protocol.ByteCount(n) + streamReceiveWindow}, f.Frame)
		require.NotNil(t, f.Handler)
		require.False(t, hasMore)

		// A lost frame superseded by a newer limit is not sent again.
		f.Handler.OnLost(&wire.MaxStreamDataFrame{StreamID: streamID, MaximumStreamData: streamReceiveWindow})
		_, ok, _ = str.getControlFrame(now)
		require.False(t, ok)

		// A lost frame carrying the latest limit is retransmitted.
		mockSender.EXPECT().onHasStreamControlFrame(streamID, str).Times(2)
		f.Handler.OnLost(f.Frame)
		retransmitted, ok, hasMore := str.getControlFrame(now)
		require.True(t, ok)
		require.Equal(t, f.Frame, retransmitted.Frame)
		require.False(t, hasMore)

		// A queued retransmission is suppressed once the final size is known.
		f.Handler.OnLost(f.Frame)
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 4, Fin: true}, now))
		_, ok, _ = str.getControlFrame(now)
		require.False(t, ok)

		// Late loss after the final size is known does not re-notify the sender.
		f.Handler.OnLost(f.Frame)
		_, ok, _ = str.getControlFrame(now)
		require.False(t, ok)
		require.True(t, mockCtrl.Satisfied())
	}
	if hasConnWindowUpdate {
		_, ok, hasMore := str.getControlFrame(now)
		require.False(t, ok)
		require.False(t, hasMore)
	}
}

func TestReceiveStreamDeadlineInThePast(t *testing.T) {
	t.Run("read", func(t *testing.T) {
		testReceiveStreamDeadlineInThePast(t, true, func(str *ReceiveStream, b []byte) (int, error) {
			return str.Read(b)
		})
	})
	t.Run("peek", func(t *testing.T) {
		testReceiveStreamDeadlineInThePast(t, false, func(str *ReceiveStream, b []byte) (int, error) {
			return str.Peek(b)
		})
	})
}

func testReceiveStreamDeadlineInThePast(t *testing.T, consumesBytes bool, op func(*ReceiveStream, []byte) (int, error)) {
	mockFC := newTestStreamFlowController(42)
	str := newReceiveStream(42, nil, mockFC)

	// no data is read when the deadline is in the past
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar")}, monotime.Now()))
	require.NoError(t, str.SetReadDeadline(time.Now().Add(-time.Second)))
	b := make([]byte, 6)
	n, err := op(str, b)
	require.Error(t, err)
	require.Zero(t, n)
	require.ErrorIs(t, err, errDeadline)

	// data is read when the deadline is in the future
	require.NoError(t, str.SetReadDeadline(time.Now().Add(time.Second)))
	n, err = op(str, b)
	require.NoError(t, err)
	require.Equal(t, 6, n)
}

func TestReceiveStreamDeadlineRemoval(t *testing.T) {
	t.Run("read", func(t *testing.T) {
		testReceiveStreamDeadlineRemoval(t, func(str *ReceiveStream) error {
			_, err := str.Read([]byte{0})
			return err
		})
	})
	t.Run("peek", func(t *testing.T) {
		testReceiveStreamDeadlineRemoval(t, func(str *ReceiveStream) error {
			_, err := str.Peek([]byte{0})
			return err
		})
	})
}

func testReceiveStreamDeadlineRemoval(t *testing.T, op func(*ReceiveStream) error) {
	synctest.Test(t, func(t *testing.T) {
		mockFC := newTestStreamFlowController(42)
		str := newReceiveStream(42, nil, mockFC)

		const deadline = time.Minute
		require.NoError(t, str.SetReadDeadline(time.Now().Add(deadline)))
		errChan := make(chan error, 1)
		go func() {
			errChan <- op(str)
		}()
		select {
		case err := <-errChan:
			t.Fatalf("should not have returned yet: %v", err)
		case <-time.After(deadline / 2):
		}

		// remove the deadline after a while (but before it expires)
		require.NoError(t, str.SetReadDeadline(time.Time{}))

		// no deadline set: should not return at all
		select {
		case err := <-errChan:
			t.Fatalf("should not have returned yet: %v", err)
		case <-time.After(2 * deadline):
		}

		// now set the deadline to the past to make it return immediately
		require.NoError(t, str.SetReadDeadline(time.Now().Add(-time.Second)))
		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		default:
			t.Fatal("timeout")
		}
	})
}

func TestReceiveStreamDeadlineExtension(t *testing.T) {
	t.Run("read", func(t *testing.T) {
		testReceiveStreamDeadlineExtension(t, func(str *ReceiveStream) error {
			_, err := str.Read([]byte{0})
			return err
		})
	})
	t.Run("peek", func(t *testing.T) {
		testReceiveStreamDeadlineExtension(t, func(str *ReceiveStream) error {
			_, err := str.Peek([]byte{0})
			return err
		})
	})
}

func testReceiveStreamDeadlineExtension(t *testing.T, op func(*ReceiveStream) error) {
	synctest.Test(t, func(t *testing.T) {
		mockFC := newTestStreamFlowController(42)
		str := newReceiveStream(42, nil, mockFC)

		start := monotime.Now()
		deadline := 5 * time.Second
		require.NoError(t, str.SetReadDeadline(time.Now().Add(deadline)))
		errChan := make(chan error, 1)
		go func() {
			errChan <- op(str)
		}()
		select {
		case err := <-errChan:
			t.Fatalf("should not have returned yet: %v", err)
		case <-time.After(deadline / 2):
		}

		// extend the deadline
		require.NoError(t, str.SetReadDeadline(time.Now().Add(deadline)))
		select {
		case err := <-errChan:
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			require.Equal(t, start.Add(deadline*3/2), monotime.Now())
		case <-time.After(deadline + time.Nanosecond):
			t.Fatal("timeout")
		}
	})
}

func TestReceiveStreamEOFWithData(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowController(42)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(42, mockSender, mockFC)

	now := monotime.Now()
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 2, Data: []byte{0xbe, 0xef}, Fin: true}, now))
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte{0xde, 0xad}}, now))
	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(42))

	// peeking doesn't return an EOF
	b := make([]byte, 4)
	n, err := (&peekerWithTimeout{Peeker: str, Timeout: time.Second}).Peek(b)
	require.NoError(t, err)
	require.Equal(t, 4, n)
	require.Equal(t, []byte{0xde, 0xad, 0xbe, 0xef}, b)

	// peeking returns the EOF, if more data is being peeked
	b = make([]byte, 6)
	n, err = (&peekerWithTimeout{Peeker: str, Timeout: time.Second}).Peek(b)
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, 4, n)
	require.Equal(t, []byte{0xde, 0xad, 0xbe, 0xef}, b[:n])

	// reading returns the EOF
	strWithTimeout := &readerWithTimeout{Reader: str, Timeout: time.Second}
	b = make([]byte, 6)
	n, err = strWithTimeout.Read(b)
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, 4, n)
	require.Equal(t, []byte{0xde, 0xad, 0xbe, 0xef}, b[:n])
	n, err = strWithTimeout.Read(b)
	require.Zero(t, n)
	require.ErrorIs(t, err, io.EOF)
}

func TestReceiveStreamPeekEOF(t *testing.T) {
	t.Run("long peek", func(t *testing.T) {
		testReceiveStreamPeekEOF(t, true)
	})
	t.Run("exact peek", func(t *testing.T) {
		testReceiveStreamPeekEOF(t, false)
	})
}

func testReceiveStreamPeekEOF(t *testing.T, longPeek bool) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowController(42)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newReceiveStream(42, mockSender, mockFC)

		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 3, Data: []byte("bar"), Fin: true}, monotime.Now()))

		type result struct {
			err  error
			data []byte
		}
		resultChan := make(chan result, 1)
		go func() {
			b := make([]byte, 6)
			if longPeek {
				b = make([]byte, 8)
			}
			n, err := (&peekerWithTimeout{Peeker: str, Timeout: time.Hour}).Peek(b)
			resultChan <- result{err: err, data: b[:n]}
		}()

		synctest.Wait()

		select {
		case result := <-resultChan:
			t.Fatalf("peek should not have returned yet: %v", result.err)
		default:
		}

		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("f")}, monotime.Now()))

		synctest.Wait()

		select {
		case result := <-resultChan:
			t.Fatalf("peek should not have returned yet: %v", result.err)
		default:
		}

		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("oo"), Offset: 1}, monotime.Now()))

		synctest.Wait()

		select {
		case result := <-resultChan:
			if longPeek {
				assert.ErrorIs(t, result.err, io.EOF)
			} else {
				assert.NoError(t, result.err)
			}
			require.Equal(t, []byte("foobar"), result.data)
		default:
			t.Fatal("peek should have returned")
		}
	})
}

func TestReceiveStreamImmediateFINs(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowController(42)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(42, mockSender, mockFC)
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Fin: true}, monotime.Now()))
	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(42))

	// peeking returns the EOF
	n, err := (&peekerWithTimeout{Peeker: str, Timeout: time.Second}).Peek(make([]byte, 4))
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, 0, n)

	// and so does reading
	n, err = (&readerWithTimeout{Reader: str, Timeout: time.Second}).Read(make([]byte, 4))
	require.Zero(t, n)
	require.ErrorIs(t, err, io.EOF)
}

func TestReceiveStreamFinalSizeCallbackAfterFIN(t *testing.T) {
	fc := newTestStreamFlowController(42)
	str := newReceiveStream(42, nil, fc)

	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar"), Fin: true}, monotime.Now()))

	var size int64
	str.SetReceiveFinalSizeCallback(func(s int64) { size = s })
	require.EqualValues(t, 6, size)

	str.closeForShutdown(assert.AnError)
	str.SetReceiveFinalSizeCallback(func(s int64) { size = s })
	require.EqualValues(t, 6, size)
}

func TestReceiveStreamFinalSizeCallbackAfterCancelRead(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	fc := newTestStreamFlowController(42)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(42, mockSender, fc)

	var size int64
	var called bool
	str.SetReceiveFinalSizeCallback(func(s int64) {
		size, called = s, true
	})
	require.False(t, called)

	mockSender.EXPECT().onHasStreamControlFrame(str.StreamID(), str)
	str.CancelRead(1234)
	require.False(t, called)

	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(42))
	require.NoError(t, str.handleResetStreamFrame(
		&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 4321, FinalSize: 42},
		monotime.Now(),
	))

	require.True(t, called)
	require.EqualValues(t, 42, size)
}

func TestReceiveStreamFinalSizeCallbackRemoved(t *testing.T) {
	str := newReceiveStream(42, nil, newTestStreamFlowController(42))
	str.SetReceiveFinalSizeCallback(func(int64) { t.Fatal("callback called") })
	str.SetReceiveFinalSizeCallback(nil)
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Fin: true}, monotime.Now()))
}

func TestReceiveStreamCloseForShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowController(42)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newReceiveStream(42, mockSender, mockFC)
		strWithTimeout := &readerWithTimeout{Reader: str, Timeout: time.Minute}

		// Test immediate return of reads
		readErrChan := make(chan error, 1)
		peekErrChan := make(chan error, 1)
		go func() {
			_, err := strWithTimeout.Read([]byte{0})
			readErrChan <- err
		}()
		go func() {
			_, err := (&peekerWithTimeout{Peeker: str, Timeout: time.Minute}).Peek([]byte{0})
			peekErrChan <- err
		}()

		synctest.Wait()

		select {
		case err := <-readErrChan:
			t.Fatalf("read returned before closeForShutdown: %v", err)
		case err := <-peekErrChan:
			t.Fatalf("peek returned before closeForShutdown: %v", err)
		default:
		}

		str.closeForShutdown(assert.AnError)
		synctest.Wait()

		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Fin: true}, monotime.Now()))
		str.SetReceiveFinalSizeCallback(func(int64) { t.Fatal("callback called") })

		select {
		case err := <-readErrChan:
			require.ErrorIs(t, err, assert.AnError)
		default:
			t.Fatal("read should have returned")
		}
		select {
		case err := <-peekErrChan:
			require.ErrorIs(t, err, assert.AnError)
		default:
			t.Fatal("peek should have returned")
		}

		// following calls to Peek should return the error
		n, err := (&peekerWithTimeout{Peeker: str, Timeout: time.Minute}).Peek([]byte{0})
		require.Zero(t, n)
		require.ErrorIs(t, err, assert.AnError)

		// following calls to Read should return the error
		n, err = strWithTimeout.Read([]byte{0})
		require.Zero(t, n)
		require.ErrorIs(t, err, assert.AnError)

		// receiving a RESET_STREAM frame after closeForShutdown does nothing
		require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1234, FinalSize: 42}, monotime.Now()))
		n, err = strWithTimeout.Read([]byte{0})
		require.Zero(t, n)
		require.ErrorIs(t, err, assert.AnError)

		// calling CancelRead after closeForShutdown does nothing
		str.CancelRead(1234)
		n, err = strWithTimeout.Read([]byte{0})
		require.Zero(t, n)
		require.ErrorIs(t, err, assert.AnError)
	})
}

func TestReceiveStreamCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowController(42)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newReceiveStream(42, mockSender, mockFC)
		strWithTimeout := &readerWithTimeout{Reader: str, Timeout: 2 * time.Second}

		mockSender.EXPECT().onHasStreamControlFrame(str.StreamID(), gomock.Any())
		readErrChan := make(chan error, 1)
		peekErrChan := make(chan error, 1)
		go func() {
			_, err := strWithTimeout.Read([]byte{0})
			readErrChan <- err
		}()
		go func() {
			_, err := (&peekerWithTimeout{Peeker: str, Timeout: 2 * time.Second}).Peek([]byte{0})
			peekErrChan <- err
		}()

		synctest.Wait()

		str.CancelRead(1234)
		// this queues a STOP_SENDING frame
		f, ok, hasMore := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.Equal(t, &wire.StopSendingFrame{StreamID: 42, ErrorCode: 1234}, f.Frame)
		require.False(t, hasMore)
		require.True(t, mockCtrl.Satisfied())

		synctest.Wait()

		select {
		case err := <-readErrChan:
			require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1234, Remote: false})
		default:
			t.Fatal("Read was not unblocked")
		}
		select {
		case err := <-peekErrChan:
			require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1234, Remote: false})
		default:
			t.Fatal("Peek was not unblocked")
		}

		// further calls to Peek return the error
		n, err := (&peekerWithTimeout{Peeker: str, Timeout: 2 * time.Second}).Peek([]byte{0})
		require.Zero(t, n)
		require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1234, Remote: false})

		// further Read calls return the error
		n, err = strWithTimeout.Read([]byte{0})
		require.Zero(t, n)
		require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1234, Remote: false})

		// calling CancelRead again does nothing
		// especially:
		// 1. no more calls to onHasStreamControlFrame
		// 2. no changes of the error code returned by Read
		str.CancelRead(1234)
		str.CancelRead(4321)
		n, err = strWithTimeout.Read([]byte{0})
		require.Zero(t, n)
		// error code unchanged
		require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1234, Remote: false})
		require.True(t, mockCtrl.Satisfied())

		// receiving the FIN bit has no effect
		mockSender.EXPECT().onStreamCompleted(protocol.StreamID(42))
		// receive two of them, to make sure onStreamCompleted is not called twice
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar"), Fin: true}, monotime.Now()))
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar"), Fin: true}, monotime.Now()))
		require.True(t, mockCtrl.Satisfied())

		// a lost STOP_SENDING frame is retransmitted after the FIN and a RESET_STREAM_AT frame:
		// the peer still has to deliver the reliable data
		require.NotNil(t, f.Handler)
		require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 4321, FinalSize: 6, ReliableSize: 3}, monotime.Now()))
		mockSender.EXPECT().onHasStreamControlFrame(str.StreamID(), str).Times(2)
		f.Handler.OnLost(f.Frame)
		f, ok, _ = str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.Equal(t, &wire.StopSendingFrame{StreamID: 42, ErrorCode: 1234}, f.Frame)
		f.Handler.OnLost(f.Frame)

		// receiving a RESET_STREAM frame after CancelRead has no effect on Read...
		require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 4321, FinalSize: 6}, monotime.Now()))
		n, err = strWithTimeout.Read([]byte{0})
		require.Zero(t, n)
		require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1234, Remote: false})

		// ... but the queued STOP_SENDING frame is not sent anymore, and late loss does not re-queue it
		_, ok, _ = str.getControlFrame(monotime.Now())
		require.False(t, ok)
		f.Handler.OnLost(f.Frame)
		_, ok, _ = str.getControlFrame(monotime.Now())
		require.False(t, ok)
		require.True(t, mockCtrl.Satisfied())
	})
}

func TestReceiveStreamMaxStreamDataAndStopSendingSuppression(t *testing.T) {
	t.Run("MAX_STREAM_DATA suppressed after CancelRead and coalesced with newer update", func(t *testing.T) {
		const streamID = protocol.StreamID(12)
		mockCtrl := gomock.NewController(t)
		mockSender := NewMockStreamSender(mockCtrl)
		connFC := newConnectionFlowController(100, 100, nil, &utils.RTTStats{}, utils.DefaultLogger)
		streamFC := newStreamFlowController(streamID, connFC, 4, 4, 0, &utils.RTTStats{}, utils.DefaultLogger)
		str := newReceiveStream(streamID, mockSender, streamFC)

		now := monotime.Now()
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("abcd")}, now))
		mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
		n, err := str.Read(make([]byte, 3))
		require.NoError(t, err)
		require.Equal(t, 3, n)

		first, ok, hasMore := str.getControlFrame(now)
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.MaxStreamDataFrame{StreamID: streamID, MaximumStreamData: 7}, first.Frame)
		require.NotNil(t, first.Handler)

		// Loss of first followed by more reads coalesces into the newer window update.
		mockSender.EXPECT().onHasStreamControlFrame(streamID, str).Times(2)
		first.Handler.OnLost(first.Frame)
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 4, Data: []byte("efg")}, now))
		n, err = str.Read(make([]byte, 4))
		require.NoError(t, err)
		require.Equal(t, 4, n)
		second, ok, hasMore := str.getControlFrame(now)
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.MaxStreamDataFrame{StreamID: streamID, MaximumStreamData: 11}, second.Frame)

		// Earlier frame loss is now superseded.
		first.Handler.OnLost(first.Frame)
		_, ok, _ = str.getControlFrame(now)
		require.False(t, ok)

		// CancelRead suppresses queued MAX_STREAM_DATA (leaving only STOP_SENDING with hasMore=false)
		// and suppresses late MAX_STREAM_DATA loss callbacks.
		mockSender.EXPECT().onHasStreamControlFrame(streamID, str).Times(2)
		second.Handler.OnLost(second.Frame)
		str.CancelRead(77)
		stopFrame, ok, hasMore := str.getControlFrame(now)
		require.True(t, ok)
		require.False(t, hasMore)
		require.Equal(t, &wire.StopSendingFrame{StreamID: streamID, ErrorCode: 77}, stopFrame.Frame)
		require.NotNil(t, stopFrame.Handler)

		second.Handler.OnLost(second.Frame)
		_, ok, _ = str.getControlFrame(now)
		require.False(t, ok)

		// Shutdown suppresses late STOP_SENDING loss callbacks without notifying the sender.
		str.closeForShutdown(errors.New("closed"))
		stopFrame.Handler.OnLost(stopFrame.Frame)
		_, ok, _ = str.getControlFrame(now)
		require.False(t, ok)
		require.True(t, mockCtrl.Satisfied())
	})

	t.Run("MAX_STREAM_DATA suppressed on RESET_STREAM and shutdown", func(t *testing.T) {
		const streamID = protocol.StreamID(16)
		mockCtrl := gomock.NewController(t)
		mockSender := NewMockStreamSender(mockCtrl)
		connFC := newConnectionFlowController(100, 100, nil, &utils.RTTStats{}, utils.DefaultLogger)
		streamFC := newStreamFlowController(streamID, connFC, 4, 4, 0, &utils.RTTStats{}, utils.DefaultLogger)
		str := newReceiveStream(streamID, mockSender, streamFC)

		now := monotime.Now()
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("abcd")}, now))
		mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
		_, err := str.Read(make([]byte, 3))
		require.NoError(t, err)

		f, ok, _ := str.getControlFrame(now)
		require.True(t, ok)
		require.NotNil(t, f.Handler)

		// Queued loss is suppressed by RESET_STREAM, and late loss after RESET_STREAM is ignored.
		mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
		f.Handler.OnLost(f.Frame)
		require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: streamID, FinalSize: 4, ErrorCode: 9}, now))
		_, ok, _ = str.getControlFrame(now)
		require.False(t, ok)
		f.Handler.OnLost(f.Frame)
		_, ok, _ = str.getControlFrame(now)
		require.False(t, ok)

		// Late loss after closeForShutdown on a separate open stream is also ignored.
		streamFC2 := newStreamFlowController(streamID+4, connFC, 4, 4, 0, &utils.RTTStats{}, utils.DefaultLogger)
		str2 := newReceiveStream(streamID+4, mockSender, streamFC2)
		require.NoError(t, str2.handleStreamFrame(&wire.StreamFrame{Data: []byte("abcd")}, now))
		mockSender.EXPECT().onHasStreamControlFrame(streamID+4, str2)
		_, err = str2.Read(make([]byte, 3))
		require.NoError(t, err)
		f2, ok, _ := str2.getControlFrame(now)
		require.True(t, ok)
		str2.closeForShutdown(errors.New("shutdown"))
		f2.Handler.OnLost(f2.Frame)
		_, ok, _ = str2.getControlFrame(now)
		require.False(t, ok)
		require.True(t, mockCtrl.Satisfied())
	})
}

func TestReceiveStreamCancelReadAfterPartialReset(t *testing.T) {
	for _, tc := range []struct {
		name string
		read func(*ReceiveStream, []byte) (int, error)
	}{
		{name: "Read", read: (*ReceiveStream).Read},
		{name: "Peek", read: (*ReceiveStream).Peek},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				mockCtrl := gomock.NewController(t)
				mockSender := NewMockStreamSender(mockCtrl)
				str := newReceiveStream(42, mockSender, newTestStreamFlowController(42))
				require.NoError(t, str.handleResetStreamFrame(
					&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 7, FinalSize: 10, ReliableSize: 6},
					monotime.Now(),
				))
				remoteErr := str.cancelErr

				type readResult struct {
					n   int
					err error
				}
				done := make(chan readResult, 1)
				defer func() {
					// Join the reader even when an assertion fails while it is blocked.
					str.closeForShutdown(assert.AnError)
					synctest.Wait()
				}()
				go func() {
					n, err := tc.read(str, make([]byte, 1))
					done <- readResult{n: n, err: err}
				}()
				synctest.Wait() // Consume the reset notification and wait for the missing reliable bytes.
				select {
				case result := <-done:
					t.Fatalf("returned before local cancellation: %+v", result)
				default:
				}

				mockSender.EXPECT().onStreamCompleted(protocol.StreamID(42))
				str.CancelRead(9)
				synctest.Wait()
				select {
				case result := <-done:
					require.Zero(t, result.n)
					require.Same(t, remoteErr, result.err)
					require.ErrorIs(t, result.err, &StreamError{StreamID: 42, ErrorCode: 7, Remote: true})
				default:
					t.Fatal("local cancellation did not unblock the reader")
				}

				str.CancelRead(9)
				str.CancelRead(10)
				n, err := tc.read(str, make([]byte, 1))
				require.Zero(t, n)
				require.Same(t, remoteErr, err)
				_, ok, hasMore := str.getControlFrame(monotime.Now())
				require.False(t, ok)
				require.False(t, hasMore)
				require.True(t, mockCtrl.Satisfied())
			})
		})
	}
}

func TestReceiveStreamCancelReadAbandonsUnreadData(t *testing.T) {
	const streamID protocol.StreamID = 42
	mockCtrl := gomock.NewController(t)
	connFC := newConnectionFlowController(6, protocol.MaxByteCount, nil, utils.NewRTTStats(), utils.DefaultLogger)
	fc := newStreamFlowController(
		streamID,
		connFC,
		protocol.MaxByteCount,
		protocol.MaxByteCount,
		0,
		utils.NewRTTStats(),
		utils.DefaultLogger,
	)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(streamID, mockSender, fc)

	now := monotime.Now()
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar"), Fin: true}, now))
	require.Zero(t, connFC.GetWindowUpdate(now))

	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	mockSender.EXPECT().onStreamCompleted(streamID)
	str.CancelRead(1337)
	require.True(t, mockCtrl.Satisfied())

	// CancelRead completes the receive side once the final offset is known.
	// Completion abandons the unread stream data, which returns connection-level
	// flow-control credit and makes a connection window update available.
	require.NotZero(t, connFC.GetWindowUpdate(now))
}

func TestReceiveStreamCancelReadAfterFIN(t *testing.T) {
	t.Run("FIN not read", func(t *testing.T) {
		testReceiveStreamCancelReadAfterFIN(t, false)
	})
	t.Run("FIN read", func(t *testing.T) {
		testReceiveStreamCancelReadAfterFIN(t, true)
	})
}

func testReceiveStreamCancelReadAfterFIN(t *testing.T, finRead bool) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowController(42)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(42, mockSender, mockFC)

	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(42))
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar"), Fin: true}, monotime.Now()))
	if finRead {
		n, err := str.Read(make([]byte, 10))
		require.ErrorIs(t, err, io.EOF)
		require.Equal(t, 6, n)
	}

	// if the FIN was received, but not read yet, a STOP_SENDING frame is queued
	if !finRead {
		mockSender.EXPECT().onHasStreamControlFrame(str.StreamID(), str)
	}
	str.CancelRead(1337)
	f, ok, hasMore := str.getControlFrame(monotime.Now())
	// if the EOF was already read, no STOP_SENDING frame is queued
	if finRead {
		require.False(t, ok)
		require.False(t, hasMore)
	} else {
		require.True(t, ok)
		require.Equal(t, &wire.StopSendingFrame{StreamID: 42, ErrorCode: 1337}, f.Frame)
		require.False(t, hasMore)
	}

	// Read returns the error...
	n, err := str.Read([]byte{0})
	require.Zero(t, n)
	// ... and Peek returns the same error
	n, peekErr := (&peekerWithTimeout{Peeker: str, Timeout: time.Second}).Peek([]byte{0})
	require.Zero(t, n)
	if finRead {
		assert.ErrorIs(t, err, io.EOF)
		assert.ErrorIs(t, peekErr, io.EOF)
	} else {
		assert.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1337, Remote: false})
		assert.ErrorIs(t, peekErr, &StreamError{StreamID: 42, ErrorCode: 1337, Remote: false})
	}
}

func TestReceiveStreamResetAbandonsUnreadData(t *testing.T) {
	const streamID protocol.StreamID = 42
	mockCtrl := gomock.NewController(t)
	connFC := newConnectionFlowController(6, protocol.MaxByteCount, nil, utils.NewRTTStats(), utils.DefaultLogger)
	fc := newStreamFlowController(
		streamID,
		connFC,
		protocol.MaxByteCount,
		protocol.MaxByteCount,
		0,
		utils.NewRTTStats(),
		utils.DefaultLogger,
	)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(streamID, mockSender, fc)

	now := monotime.Now()
	require.Zero(t, connFC.GetWindowUpdate(now))
	require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: streamID, ErrorCode: 1234, FinalSize: 6}, now))

	// A RESET_STREAM with no reliable data abandons the unread final size.
	// That returns connection-level flow-control credit and makes a connection
	// window update available.
	require.NotZero(t, connFC.GetWindowUpdate(now))
}

func TestReceiveStreamReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowController(42)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newReceiveStream(42, mockSender, mockFC)
		strWithTimeout := &readerWithTimeout{Reader: str, Timeout: 2 * time.Second}

		readErrChan := make(chan error, 1)
		peekErrChan := make(chan error, 1)
		go func() {
			_, err := strWithTimeout.Read([]byte{0})
			readErrChan <- err
		}()
		go func() {
			_, err := (&peekerWithTimeout{Peeker: str, Timeout: 2 * time.Second}).Peek([]byte{0})
			peekErrChan <- err
		}()

		synctest.Wait()

		mockSender.EXPECT().onStreamCompleted(protocol.StreamID(42))
		require.NoError(t, str.handleResetStreamFrame(
			&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1234, FinalSize: 42},
			monotime.Now(),
		))

		synctest.Wait()

		select {
		case err := <-readErrChan:
			require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1234, Remote: true})
		default:
			t.Fatal("Read was not unblocked")
		}
		select {
		case err := <-peekErrChan:
			require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1234, Remote: true})
		default:
			t.Fatal("Peek was not unblocked")
		}

		// further calls to Peek return the error
		n, err := (&peekerWithTimeout{Peeker: str, Timeout: 2 * time.Second}).Peek([]byte{0})
		require.Zero(t, n)
		require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1234, Remote: true})

		// further calls to Read return the error
		_, err = strWithTimeout.Read([]byte{0})
		require.Equal(t, &StreamError{StreamID: 42, ErrorCode: 1234, Remote: true}, err)

		// further RESET_STREAM frames have no effect
		require.NoError(t, str.handleResetStreamFrame(
			&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 4321, FinalSize: 42},
			monotime.Now(),
		))

		n, err = str.Read([]byte{0})
		require.Zero(t, n)
		// error code unchanged
		require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1234, Remote: true})

		// CancelRead after a RESET_STREAM frame has no effect
		str.CancelRead(100)
		n, err = str.Read([]byte{0})
		require.Zero(t, n)
		// error code and remote flag unchanged
		require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1234, Remote: true})
	})
}

func TestReceiveStreamResetAfterFINRead(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowController(42)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(42, mockSender, mockFC)
	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(42))
	require.NoError(t, str.handleStreamFrame(
		&wire.StreamFrame{StreamID: 42, Data: []byte("foobar"), Fin: true},
		monotime.Now(),
	))
	n, err := str.Read(make([]byte, 6))
	require.Equal(t, 6, n)
	require.ErrorIs(t, err, io.EOF)
	// make sure that onStreamCompleted was called due to the EOF
	require.True(t, mockCtrl.Satisfied())

	// Now receive a RESET_STREAM frame.
	// We don't expect any more calls to onStreamCompleted.
	require.NoError(t, str.handleResetStreamFrame(
		&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1234, FinalSize: 6},
		monotime.Now(),
	))
	// now read the error
	n, err = str.Read([]byte{0})
	require.Error(t, err)
	require.Zero(t, n)
}

// Calling Read concurrently doesn't make any sense (and is forbidden),
// but we still want to make sure that we don't complete the stream more than once
// if the user misuses our API.
// This would lead to an INTERNAL_ERROR ("tried to delete unknown outgoing stream"),
// which can be hard to debug.
// Note that even without the protection built into the receiveStream, this test
// is very timing-dependent, and would need to run a few hundred times to trigger the failure.
func TestReceiveStreamConcurrentReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockFC := newTestStreamFlowController(42)
		mockSender := NewMockStreamSender(mockCtrl)
		str := newReceiveStream(42, mockSender, mockFC)

		var numCompleted atomic.Int32
		mockSender.EXPECT().onStreamCompleted(protocol.StreamID(42)).Do(func(protocol.StreamID) {
			numCompleted.Add(1)
		}).AnyTimes()

		const num = 3
		resultChan := make(chan struct {
			n   int
			err error
		}, num)
		for range num {
			go func() {
				n, err := str.Read(make([]byte, 8))
				resultChan <- struct {
					n   int
					err error
				}{n: n, err: err}
			}()
		}
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar"), Fin: true}, monotime.Now()))
		synctest.Wait()

		var bytesRead int
		for range num {
			select {
			case res := <-resultChan:
				bytesRead += res.n
				require.ErrorIs(t, res.err, io.EOF)
			default:
				t.Fatal("read should have returned")
			}
		}
		require.Equal(t, 6, bytesRead)
		require.Equal(t, int32(1), numCompleted.Load())
	})
}

func TestReceiveStreamResetStreamAtBeforeReadOffset(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowController(42)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(42, mockSender, mockFC)

	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar")}, monotime.Now()))
	b := make([]byte, 3)
	n, err := str.Read(b)
	require.NoError(t, err)
	require.Equal(t, 3, n)
	require.Equal(t, []byte("foo"), b)

	str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1337, FinalSize: 10, ReliableSize: 3}, monotime.Now())
	require.True(t, mockCtrl.Satisfied())

	// Peek returns the error
	n, err = str.Peek([]byte{0})
	require.Zero(t, n)
	require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1337, Remote: true})

	// Read returns the error
	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(42))
	n, err = str.Read([]byte{0})
	require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1337, Remote: true})
	require.Zero(t, n)
}

func TestReceiveStreamResetStreamAtAfterReadOffset(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowController(42)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(42, mockSender, mockFC)

	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar")}, monotime.Now()))
	b := make([]byte, 2)
	n, err := str.Read(b)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, []byte("fo"), b)

	str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1337, FinalSize: 10, ReliableSize: 6}, monotime.Now())
	require.True(t, mockCtrl.Satisfied())

	// Peek returns no error when peeking up to the reliable size...
	b = make([]byte, 4)
	n, err = (&peekerWithTimeout{Peeker: str, Timeout: time.Second}).Peek(b)
	require.NoError(t, err)
	require.Equal(t, 4, n)
	require.Equal(t, []byte("obar"), b)

	// ... but returns the error when peeking beyond the reliable size
	b = make([]byte, 5)
	n, err = (&peekerWithTimeout{Peeker: str, Timeout: time.Second}).Peek(b)
	require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1337, Remote: true})
	require.Equal(t, 4, n)
	require.Equal(t, []byte("obar"), b[:n])

	// Read returns the error after reading up to the reliable size
	b = make([]byte, 2)
	n, err = str.Read(b)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, []byte("ob"), b)
	require.True(t, mockCtrl.Satisfied())
	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(42))
	n, err = str.Read(b)
	require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1337, Remote: true})
	require.Equal(t, 2, n)
	require.Equal(t, []byte("ar"), b)
}

func TestReceiveStreamMultipleResetStreamAt(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowController(42)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(42, mockSender, mockFC)

	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar")}, monotime.Now()))

	b := make([]byte, 3)
	n, err := str.Read(b)
	require.NoError(t, err)
	require.Equal(t, 3, n)
	require.Equal(t, []byte("foo"), b)
	require.True(t, mockCtrl.Satisfied())

	str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1337, FinalSize: 10, ReliableSize: 6}, monotime.Now())
	require.True(t, mockCtrl.Satisfied())

	// receiving a reordered RESET_STREAM_AT frame has no effect
	str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1337, FinalSize: 10, ReliableSize: 8}, monotime.Now())
	require.True(t, mockCtrl.Satisfied())

	// receiving a RESET_STREAM_AT frame with a smaller reliable size is valid
	str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1337, FinalSize: 10, ReliableSize: 3}, monotime.Now())

	// Read returns the error
	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(42))
	n, err = str.Read(b)
	require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1337, Remote: true})
	require.Zero(t, n)
}

func TestReceiveStreamResetStreamAtAfterResetStream(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowController(42)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(42, mockSender, mockFC)

	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte("foobar")}, monotime.Now()))

	b := make([]byte, 3)
	n, err := str.Read(b)
	require.NoError(t, err)
	require.Equal(t, 3, n)
	require.Equal(t, []byte("foo"), b)
	require.True(t, mockCtrl.Satisfied())

	str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1337, FinalSize: 10}, monotime.Now())
	require.True(t, mockCtrl.Satisfied())

	// receiving a reordered RESET_STREAM_AT frame has no effect
	str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1337, FinalSize: 10, ReliableSize: 8}, monotime.Now())
	require.True(t, mockCtrl.Satisfied())

	// Read returns the error
	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(42))
	n, err = str.Read(b)
	require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 1337, Remote: true})
	require.Zero(t, n)
}

func TestReceiveStreamRejectedStreamFrame(t *testing.T) {
	for _, state := range []string{"shutdown", "local cancel", "flow control", "final size"} {
		t.Run(state, func(t *testing.T) {
			fc := newTestStreamFlowControllerWithWindows(42, 0, 1024, 2048)
			sender := NewMockStreamSender(gomock.NewController(t))
			str := newReceiveStream(42, sender, fc)
			f := wire.GetStreamFrame()
			f.StreamID, f.Offset, f.Fin = 42, 0, false
			f.Data = f.Data[:protocol.MinStreamFrameBufferSize]
			switch state {
			case "shutdown":
				str.closeForShutdown(assert.AnError)
			case "local cancel":
				sender.EXPECT().onHasStreamControlFrame(protocol.StreamID(42), str)
				str.CancelRead(9)
			case "flow control":
				f.Offset = 1024
			case "final size":
				require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 64, Fin: true}, monotime.Now()))
			}
			err := str.handleStreamFrame(f, monotime.Now())
			switch state {
			case "flow control":
				require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.FlowControlError})
			case "final size":
				require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.FinalSizeError})
			default:
				require.NoError(t, err)
			}
			require.False(t, str.frameQueue.HasMoreData())
		})
	}
}

func TestReceiveStreamReleasesConsumedStorage(t *testing.T) {
	sender := NewMockStreamSender(gomock.NewController(t))
	str := newReceiveStream(42, sender, newTestStreamFlowController(42))
	var released int
	require.NoError(t, str.frameQueue.Push([]byte("foo"), 0, func() { released++ }))
	require.NoError(t, str.frameQueue.Push([]byte("bar"), 3, func() { released++ }))
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 6, Fin: true}, monotime.Now()))
	buf := make([]byte, 3)
	n, err := str.Read(buf)
	require.NoError(t, err)
	require.Equal(t, 3, n)
	require.Equal(t, "foo", string(buf))
	require.Equal(t, 1, released)
	sender.EXPECT().onStreamCompleted(protocol.StreamID(42))
	n, err = str.Read(buf)
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, 3, n)
	require.Equal(t, "bar", string(buf))
	require.Equal(t, 2, released)
	require.Nil(t, str.currentFrameDone)
	str.CancelRead(9)
	str.closeForShutdown(assert.AnError)
	_, err = str.Read(buf)
	require.ErrorIs(t, err, io.EOF)
	_, err = str.Peek(buf)
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, 2, released)
}

func TestReceiveStreamRetiresCancelledStorage(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		for _, fin := range []bool{false, true} {
			name := "cancel"
			if shutdown {
				name = "shutdown"
			}
			if fin {
				name += "/unread FIN"
			} else {
				name += "/gapped queue"
			}
			t.Run(name, func(t *testing.T) {
				sender := NewMockStreamSender(gomock.NewController(t))
				str := newReceiveStream(42, sender, newTestStreamFlowController(42))
				var currentReleased, queuedReleased int
				require.NoError(t, str.frameQueue.Push([]byte("foo"), 0, func() { currentReleased++ }))
				if fin {
					require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 3, Fin: true}, monotime.Now()))
				} else {
					require.NoError(t, str.frameQueue.Push([]byte("bar"), 6, func() { queuedReleased++ }))
				}
				_, err := str.Read(make([]byte, 1))
				require.NoError(t, err)
				require.Zero(t, currentReleased)
				var expected error = &StreamError{StreamID: 42, ErrorCode: 9}
				if shutdown {
					expected = assert.AnError
					str.closeForShutdown(expected)
					str.closeForShutdown(expected)
				} else {
					sender.EXPECT().onHasStreamControlFrame(protocol.StreamID(42), str)
					if fin {
						sender.EXPECT().onStreamCompleted(protocol.StreamID(42))
					}
					str.CancelRead(9)
					str.CancelRead(10)
				}
				require.Nil(t, str.currentFrame)
				require.Nil(t, str.currentFrameDone)
				require.False(t, str.frameQueue.HasMoreData())
				require.Equal(t, 1, currentReleased)
				if !fin {
					require.Equal(t, 1, queuedReleased)
				}
				_, err = str.Read(make([]byte, 1))
				require.ErrorIs(t, err, expected)
				_, err = str.Peek(make([]byte, 1))
				require.ErrorIs(t, err, expected)
				require.Equal(t, 1, currentReleased)
			})
		}
	}
}

func TestReceiveStreamRetiresReliablePrefixStorage(t *testing.T) {
	for _, reduce := range []bool{false, true} {
		name := "consume past reliable size"
		if reduce {
			name = "reduce reliable size"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sender := NewMockStreamSender(gomock.NewController(t))
				str := newReceiveStream(42, sender, newTestStreamFlowController(42))
				var released int
				require.NoError(t, str.frameQueue.Push([]byte("foobar"), 0, func() { released++ }))
				require.NoError(t, str.frameQueue.Push([]byte("zz"), 8, func() { released++ }))
				_, err := str.Read(make([]byte, 2))
				require.NoError(t, err)
				require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 7, FinalSize: 10, ReliableSize: 8}, monotime.Now()))
				buf := make([]byte, 2)
				n, err := str.Peek(buf)
				require.NoError(t, err)
				require.Equal(t, 2, n)
				require.Equal(t, "ob", string(buf))
				require.Zero(t, released)
				if reduce {
					result := make(chan error, 1)
					defer func() {
						str.closeForShutdown(assert.AnError)
						synctest.Wait()
					}()
					go func() {
						_, err := str.Peek(make([]byte, 5))
						result <- err
					}()
					synctest.Wait()
					select {
					case err := <-result:
						t.Fatalf("Peek returned before prefix reduction: %v", err)
					default:
					}
					require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 9, FinalSize: 10, ReliableSize: 2}, monotime.Now()))
					require.Equal(t, 2, released)
					synctest.Wait()
					select {
					case err := <-result:
						require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 7, Remote: true})
					default:
						t.Fatal("Peek remained blocked after prefix reduction")
					}
				} else {
					require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 9, FinalSize: 10, ReliableSize: 4}, monotime.Now()))
				}
				sender.EXPECT().onStreamCompleted(protocol.StreamID(42))
				buf = make([]byte, 4)
				n, err = str.Read(buf)
				require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 7, Remote: true})
				if reduce {
					require.Zero(t, n)
				} else {
					// Preserve existing whole-frame copying beyond reliableSize.
					require.Equal(t, 4, n)
					require.Equal(t, "obar", string(buf))
				}
				require.Equal(t, 2, released)
				require.Nil(t, str.currentFrameDone)
				require.False(t, str.frameQueue.HasMoreData())
				str.CancelRead(10)
				str.closeForShutdown(assert.AnError)
				require.Equal(t, 2, released)
			})
		})
	}
}

func TestReceiveStreamRetiredStorageRejectsLateData(t *testing.T) {
	sender := NewMockStreamSender(gomock.NewController(t))
	str := newReceiveStream(42, sender, newTestStreamFlowController(42))
	require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 7, FinalSize: 10}, monotime.Now()))
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 5, Data: []byte("late")}, monotime.Now()))
	require.False(t, str.frameQueue.HasMoreData())
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 10, Fin: true}, monotime.Now()))
	err := str.handleStreamFrame(&wire.StreamFrame{Offset: 11, Fin: true}, monotime.Now())
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.FinalSizeError})
	require.False(t, str.frameQueue.HasMoreData())
	sender.EXPECT().onStreamCompleted(protocol.StreamID(42))
	_, err = str.Read(make([]byte, 1))
	require.ErrorIs(t, err, &StreamError{StreamID: 42, ErrorCode: 7, Remote: true})
}

func TestReceiveStreamRetiredStorageResumesWaiter(t *testing.T) {
	for _, peek := range []bool{false, true} {
		name := "Read"
		if peek {
			name = "Peek"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sender := NewMockStreamSender(gomock.NewController(t))
				str := newReceiveStream(42, sender, newTestStreamFlowController(42))
				var released int
				require.NoError(t, str.frameQueue.Push([]byte("gap"), 6, func() { released++ }))
				result := make(chan error, 1)
				go func() {
					var err error
					if peek {
						_, err = str.Peek(make([]byte, 1))
					} else {
						_, err = str.Read(make([]byte, 1))
					}
					result <- err
				}()
				synctest.Wait()
				str.closeForShutdown(assert.AnError)
				synctest.Wait()
				require.ErrorIs(t, <-result, assert.AnError)
				require.Equal(t, 1, released)
				require.False(t, str.frameQueue.HasMoreData())
				_, data, done := str.frameQueue.Pop()
				require.Nil(t, data)
				require.Nil(t, done)
				str.closeForShutdown(assert.AnError)
				require.Equal(t, 1, released)
			})
		})
	}
}

func TestReceiveStreamLayoutSize(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		require.Equal(t, uintptr(192), unsafe.Sizeof(ReceiveStream{}))
	}
}

func TestReceiveStreamDrainsCompleteDataOnQualifyingRemoteClose(t *testing.T) {
	qualifyingCloses := []struct {
		name string
		err  error
	}{
		{"remote app error 0", &qerr.ApplicationError{ErrorCode: 0, Remote: true}},
		{"remote app error H3_NO_ERROR", &qerr.ApplicationError{ErrorCode: 0x100, Remote: true}},
		{"remote app error non-zero", &qerr.ApplicationError{ErrorCode: 42, Remote: true}},
		{"remote transport NO_ERROR", &qerr.TransportError{ErrorCode: qerr.NoError, Remote: true}},
	}

	for _, tc := range qualifyingCloses {
		t.Run(tc.name+"/multi-frame partial read and peek", func(t *testing.T) {
			// MockStreamSender expects zero calls once closed for shutdown.
			sender := NewMockStreamSender(gomock.NewController(t))
			// Small receive window would trigger window updates if AddBytesRead ran post-shutdown.
			fc := newTestStreamFlowControllerWithWindows(42, 0, 16, 16)
			str := newReceiveStream(42, sender, fc)

			var released1, released2 int
			require.NoError(t, str.frameQueue.Push([]byte("hello"), 0, func() { released1++ }))
			require.NoError(t, str.frameQueue.Push([]byte("world"), 5, func() { released2++ }))
			require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 10, Fin: true}, monotime.Now()))

			var receiveDoneCalls int
			var receiveDoneErr error
			var receiveDoneAbrupt bool
			str.notifyReceiveDone(func(err error, abrupt bool) {
				receiveDoneCalls++
				receiveDoneErr = err
				receiveDoneAbrupt = abrupt
			})

			// Read 2 bytes before remote close.
			first := make([]byte, 2)
			n, err := str.Read(first)
			require.NoError(t, err)
			require.Equal(t, 2, n)
			require.Equal(t, "he", string(first))
			require.Zero(t, released1)
			require.Zero(t, released2)

			str.closeForShutdown(tc.err)
			// Repeat closeForShutdown must remain idempotent.
			str.closeForShutdown(tc.err)

			// Takeover callback fires immediately on shutdown.
			require.Equal(t, 1, receiveDoneCalls)
			require.ErrorIs(t, receiveDoneErr, tc.err)
			require.True(t, receiveDoneAbrupt)

			// Storage is retained until consumed.
			require.Zero(t, released1)
			require.Zero(t, released2)

			// SetReceiveFinalSizeCallback still returns known final size synchronously.
			var finalSize int64 = -1
			str.SetReceiveFinalSizeCallback(func(sz int64) { finalSize = sz })
			require.EqualValues(t, 10, finalSize)

			// Expired deadline is still respected during drain.
			require.NoError(t, str.SetReadDeadline(time.Now().Add(-time.Second)))
			n, err = str.Read(make([]byte, 1))
			require.Zero(t, n)
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			n, err = str.Peek(make([]byte, 1))
			require.Zero(t, n)
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			require.NoError(t, str.SetReadDeadline(time.Time{}))

			// Peek across remaining frames (including past EOF).
			peekBuf := make([]byte, 16)
			n, err = str.Peek(peekBuf)
			require.ErrorIs(t, err, io.EOF)
			require.Equal(t, 8, n)
			require.Equal(t, "lloworld", string(peekBuf[:n]))

			// Drain remaining bytes across both frames.
			rest := make([]byte, 3)
			n, err = str.Read(rest)
			require.NoError(t, err)
			require.Equal(t, 3, n)
			require.Equal(t, "llo", string(rest))
			require.Equal(t, 1, released1)
			require.Zero(t, released2)

			tail := make([]byte, 10)
			n, err = str.Read(tail)
			require.ErrorIs(t, err, io.EOF)
			require.Equal(t, 5, n)
			require.Equal(t, "world", string(tail[:n]))
			require.Equal(t, 1, released2)

			// Sticky EOF afterwards; callback was not invoked again.
			n, err = str.Read(make([]byte, 4))
			require.Zero(t, n)
			require.ErrorIs(t, err, io.EOF)
			n, err = str.Peek(make([]byte, 4))
			require.Zero(t, n)
			require.ErrorIs(t, err, io.EOF)
			require.Equal(t, 1, receiveDoneCalls)
		})
	}

	t.Run("separate empty FIN after current frame popped", func(t *testing.T) {
		sender := NewMockStreamSender(gomock.NewController(t))
		str := newReceiveStream(42, sender, newTestStreamFlowController(42))
		var released int
		require.NoError(t, str.frameQueue.Push([]byte("abc"), 0, func() { released++ }))

		// Pop "abc" before FIN arrives so currentFrameIsLast is false.
		buf := make([]byte, 1)
		n, err := str.Read(buf)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.Equal(t, "a", string(buf))

		// Separate empty FIN frame completes the stream.
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 3, Fin: true}, monotime.Now()))
		str.closeForShutdown(&qerr.ApplicationError{ErrorCode: 0x100, Remote: true})

		// Read with buffer larger than remaining 2 bytes must NOT surface closeForShutdownErr.
		all, err := io.ReadAll(str)
		require.NoError(t, err)
		require.Equal(t, "bc", string(all))
		require.Equal(t, 1, released)

		n, err = str.Read(make([]byte, 4))
		require.Zero(t, n)
		require.ErrorIs(t, err, io.EOF)
	})

	t.Run("empty FIN at offset 0", func(t *testing.T) {
		sender := NewMockStreamSender(gomock.NewController(t))
		str := newReceiveStream(42, sender, newTestStreamFlowController(42))
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 0, Fin: true}, monotime.Now()))
		str.closeForShutdown(&qerr.ApplicationError{ErrorCode: 0x100, Remote: true})

		n, err := str.Peek(make([]byte, 4))
		require.Zero(t, n)
		require.ErrorIs(t, err, io.EOF)

		n, err = str.Read(make([]byte, 4))
		require.Zero(t, n)
		require.ErrorIs(t, err, io.EOF)
	})

	t.Run("ReadReceivePhaseV1 preserves phase boundaries", func(t *testing.T) {
		sender := NewMockStreamSender(gomock.NewController(t))
		str := newReceiveStream(42, sender, newTestStreamFlowController(42))
		phase := newReceivePhase()
		str.gateReceivePhase(phase)

		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 0, Data: []byte("pre")}, monotime.Now()))
		req, err := phase.request(t.Context())
		require.NoError(t, err)
		phase.apply(func() {})
		<-req.done
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 3, Data: []byte("post"), Fin: true}, monotime.Now()))
		str.closeForShutdown(&qerr.ApplicationError{ErrorCode: 0x100, Remote: true})

		buf := make([]byte, 16)
		n, p, err := str.ReadReceivePhaseV1(buf)
		require.NoError(t, err)
		require.Equal(t, closedReceivePhaseNumber, p)
		require.Equal(t, "pre", string(buf[:n]))

		n, p, err = str.ReadReceivePhaseV1(buf)
		require.ErrorIs(t, err, io.EOF)
		require.Equal(t, openReceivePhaseNumber, p)
		require.Equal(t, "post", string(buf[:n]))
	})
}

func TestReceiveStreamMaxByteCountFINOnQualifyingRemoteClose(t *testing.T) {
	remoteClose := &qerr.ApplicationError{ErrorCode: 0x100, Remote: true}
	const tailLen = 3
	const tailStart = protocol.MaxByteCount - tailLen

	for _, withFIN := range []bool{true, false} {
		name := "with FIN"
		if !withFIN {
			name = "without FIN"
		}
		t.Run(name, func(t *testing.T) {
			sender := NewMockStreamSender(gomock.NewController(t))
			fc := newTestStreamFlowControllerWithWindows(42, protocol.MaxByteCount, protocol.MaxByteCount, protocol.MaxByteCount)
			str := newReceiveStream(42, sender, fc)

			// Model a consumed prefix up to MaxByteCount-3 without allocating 4 EiB.
			require.NoError(t, fc.UpdateHighestReceived(tailStart, false, monotime.Now()))
			str.readPos = tailStart
			str.frameQueue.readPos = tailStart
			str.frameQueue.gaps[0][0].Start = tailStart

			var released int
			require.NoError(t, str.frameQueue.Push([]byte("end"), tailStart, func() { released++ }))
			if withFIN {
				require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: protocol.MaxByteCount, Fin: true}, monotime.Now()))
			} else {
				require.NoError(t, fc.UpdateHighestReceived(protocol.MaxByteCount, false, monotime.Now()))
			}

			str.closeForShutdown(remoteClose)

			if withFIN {
				require.Zero(t, released)
				got, err := io.ReadAll(str)
				require.NoError(t, err)
				require.Equal(t, "end", string(got))
				require.Equal(t, 1, released)

				n, err := str.Read(make([]byte, 4))
				require.Zero(t, n)
				require.ErrorIs(t, err, io.EOF)
			} else {
				require.Equal(t, 1, released)
				n, err := str.Read(make([]byte, 4))
				require.Zero(t, n)
				require.ErrorIs(t, err, remoteClose)
			}
		})
	}

	t.Run("rejected FIN or reset does not publish sentinel final size", func(t *testing.T) {
		for _, kind := range []string{"FIN", "RESET_STREAM"} {
			t.Run(kind, func(t *testing.T) {
				sender := NewMockStreamSender(gomock.NewController(t))
				fc := newTestStreamFlowControllerWithWindows(42, 0, 10, 10)
				str := newReceiveStream(42, sender, fc)

				var pendingCalled, laterCalled bool
				str.SetReceiveFinalSizeCallback(func(int64) { pendingCalled = true })

				var err error
				if kind == "FIN" {
					err = str.handleStreamFrame(&wire.StreamFrame{Offset: 20, Fin: true}, monotime.Now())
				} else {
					err = str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 7, FinalSize: 20}, monotime.Now())
				}
				require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.FlowControlError})
				require.False(t, pendingCalled)

				str.SetReceiveFinalSizeCallback(func(int64) { laterCalled = true })
				require.False(t, laterCalled)
			})
		}
	})
}

func TestReceiveStreamDrainsBlockedWaiterOnQualifyingRemoteClose(t *testing.T) {
	remoteClose := &qerr.ApplicationError{ErrorCode: 0x100, Remote: true}

	for _, peek := range []bool{false, true} {
		name := "Read"
		if peek {
			name = "Peek"
		}
		t.Run(name+"/drain to EOF", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Zero sender callbacks are permitted because shutdown is installed before resume.
				sender := NewMockStreamSender(gomock.NewController(t))
				str := newReceiveStream(42, sender, newTestStreamFlowController(42))

				type result struct {
					data string
					err  error
				}
				resChan := make(chan result, 1)
				go func() {
					buf := make([]byte, 16)
					var n int
					var err error
					if peek {
						n, err = str.Peek(buf)
					} else {
						n, err = str.Read(buf)
					}
					resChan <- result{data: string(buf[:n]), err: err}
				}()
				synctest.Wait()

				// Install both FIN and qualifying remote close atomically under str.mutex
				// so the blocked waiter cannot resume between them.
				str.mutex.Lock()
				require.NoError(t, str.handleStreamFrameImpl(&wire.StreamFrame{Offset: 0, Data: []byte("done"), Fin: true}, monotime.Now()))
				_, changed := str.closeForShutdownLocked(remoteClose, true)
				require.True(t, changed)
				str.mutex.Unlock()
				str.signalRead()
				synctest.Wait()

				select {
				case res := <-resChan:
					require.Equal(t, "done", res.data)
					require.ErrorIs(t, res.err, io.EOF)
				default:
					t.Fatal("blocked waiter did not resume after FIN and qualifying close")
				}
			})
		})

		t.Run(name+"/CancelRead before resume returns local StreamError", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sender := NewMockStreamSender(gomock.NewController(t))
				str := newReceiveStream(42, sender, newTestStreamFlowController(42))

				type result struct {
					n   int
					err error
				}
				resChan := make(chan result, 1)
				go func() {
					buf := make([]byte, 16)
					var n int
					var err error
					if peek {
						n, err = str.Peek(buf)
					} else {
						n, err = str.Read(buf)
					}
					resChan <- result{n: n, err: err}
				}()
				synctest.Wait()

				var released int
				str.mutex.Lock()
				require.NoError(t, str.frameQueue.Push([]byte("done"), 0, func() { released++ }))
				require.NoError(t, str.handleStreamFrameImpl(&wire.StreamFrame{Offset: 4, Fin: true}, monotime.Now()))
				_, changed := str.closeForShutdownLocked(remoteClose, true)
				require.True(t, changed)
				require.False(t, str.cancelReadImpl(9))
				str.mutex.Unlock()
				str.signalRead()
				synctest.Wait()

				wantErr := &StreamError{StreamID: 42, ErrorCode: 9, Remote: false}
				select {
				case res := <-resChan:
					require.Zero(t, res.n)
					require.ErrorIs(t, res.err, wantErr)
				default:
					t.Fatal("blocked waiter did not resume after post-shutdown CancelRead")
				}
				require.Equal(t, 1, released)

				// Subsequent read/peek returns the same local cancellation error.
				var n int
				var err error
				if peek {
					n, err = str.Peek(make([]byte, 4))
				} else {
					n, err = str.Read(make([]byte, 4))
				}
				require.Zero(t, n)
				require.ErrorIs(t, err, wantErr)
				require.Equal(t, 1, released)
			})
		})
	}
}

func TestReceiveStreamDoesNotDrainOnNonQualifyingCloseOrIncompleteStream(t *testing.T) {
	nonQualifyingCloses := []struct {
		name string
		err  error
	}{
		{"local app error", &qerr.ApplicationError{ErrorCode: 0, Remote: false}},
		{"local transport NO_ERROR", &qerr.TransportError{ErrorCode: qerr.NoError, Remote: false}},
		{"remote transport error", &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, Remote: true}},
		{"idle timeout", qerr.ErrIdleTimeout},
		{"handshake timeout", qerr.ErrHandshakeTimeout},
		{"stateless reset", &qerr.StatelessResetError{}},
		{"0-RTT rejected", Err0RTTRejected},
		{"generic error", assert.AnError},
	}

	for _, tc := range nonQualifyingCloses {
		t.Run("non-qualifying close/"+tc.name, func(t *testing.T) {
			sender := NewMockStreamSender(gomock.NewController(t))
			str := newReceiveStream(42, sender, newTestStreamFlowController(42))
			str.gateReceivePhase(newReceivePhase())
			var released int
			require.NoError(t, str.frameQueue.Push([]byte("abc"), 0, func() { released++ }))
			require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 3, Fin: true}, monotime.Now()))

			str.closeForShutdown(tc.err)
			require.Equal(t, 1, released)
			require.False(t, str.frameQueue.HasMoreData())

			n, err := str.Read(make([]byte, 4))
			require.Zero(t, n)
			require.ErrorIs(t, err, tc.err)
			n, err = str.Peek(make([]byte, 4))
			require.Zero(t, n)
			require.ErrorIs(t, err, tc.err)
			n, _, err = str.ReadReceivePhaseV1(make([]byte, 4))
			require.Zero(t, n)
			require.ErrorIs(t, err, tc.err)
		})
	}

	remoteClose := &qerr.ApplicationError{ErrorCode: 0x100, Remote: true}

	t.Run("incomplete/missing FIN", func(t *testing.T) {
		sender := NewMockStreamSender(gomock.NewController(t))
		str := newReceiveStream(42, sender, newTestStreamFlowController(42))
		var released int
		require.NoError(t, str.frameQueue.Push([]byte("abc"), 0, func() { released++ }))
		str.closeForShutdown(remoteClose)
		require.Equal(t, 1, released)
		require.False(t, str.frameQueue.HasMoreData())
		_, err := str.Read(make([]byte, 4))
		require.ErrorIs(t, err, remoteClose)
		_, err = str.Peek(make([]byte, 4))
		require.ErrorIs(t, err, remoteClose)
	})

	t.Run("incomplete/gapped queue with FIN", func(t *testing.T) {
		sender := NewMockStreamSender(gomock.NewController(t))
		str := newReceiveStream(42, sender, newTestStreamFlowController(42))
		var released int
		require.NoError(t, str.frameQueue.Push([]byte("def"), 3, func() { released++ }))
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 6, Fin: true}, monotime.Now()))
		str.closeForShutdown(remoteClose)
		require.Equal(t, 1, released)
		require.False(t, str.frameQueue.HasMoreData())
		_, err := str.Read(make([]byte, 4))
		require.ErrorIs(t, err, remoteClose)
	})

	t.Run("remotely reset with complete reliable prefix", func(t *testing.T) {
		sender := NewMockStreamSender(gomock.NewController(t))
		str := newReceiveStream(42, sender, newTestStreamFlowController(42))
		var released int
		require.NoError(t, str.frameQueue.Push([]byte("prefix"), 0, func() { released++ }))
		require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 7, FinalSize: 10, ReliableSize: 6}, monotime.Now()))
		str.closeForShutdown(remoteClose)
		require.Equal(t, 1, released)
		require.False(t, str.frameQueue.HasMoreData())
		_, err := str.Read(make([]byte, 4))
		require.ErrorIs(t, err, remoteClose)
	})

	t.Run("unaccepted complete stream", func(t *testing.T) {
		sender := NewMockStreamSender(gomock.NewController(t))
		str := newReceiveStream(42, sender, newTestStreamFlowController(42))
		var released int
		require.NoError(t, str.frameQueue.Push([]byte("abc"), 0, func() { released++ }))
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 3, Fin: true}, monotime.Now()))
		str.closeUnacceptedForShutdown(remoteClose)
		require.Equal(t, 1, released)
		require.False(t, str.frameQueue.HasMoreData())
		_, err := str.Read(make([]byte, 4))
		require.ErrorIs(t, err, remoteClose)
	})
}

func TestReceiveStreamCancelReadDuringPostShutdownDrain(t *testing.T) {
	remoteClose := &qerr.ApplicationError{ErrorCode: 0x100, Remote: true}

	t.Run("before EOF retires storage without STOP_SENDING", func(t *testing.T) {
		// MockStreamSender expects zero calls (no STOP_SENDING, no onStreamCompleted).
		sender := NewMockStreamSender(gomock.NewController(t))
		str := newReceiveStream(42, sender, newTestStreamFlowController(42))
		var released1, released2 int
		require.NoError(t, str.frameQueue.Push([]byte("foo"), 0, func() { released1++ }))
		require.NoError(t, str.frameQueue.Push([]byte("bar"), 3, func() { released2++ }))
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 6, Fin: true}, monotime.Now()))

		// Pop first frame partially so both currentFrame and frameQueue hold storage.
		n, err := str.Read(make([]byte, 1))
		require.NoError(t, err)
		require.Equal(t, 1, n)

		str.closeForShutdown(remoteClose)
		require.Zero(t, released1)
		require.Zero(t, released2)

		str.CancelRead(9)
		str.CancelRead(10) // duplicate is a no-op
		require.Equal(t, 1, released1)
		require.Equal(t, 1, released2)
		require.False(t, str.frameQueue.HasMoreData())

		expectedErr := &StreamError{StreamID: 42, ErrorCode: 9, Remote: false}
		n, err = str.Read(make([]byte, 4))
		require.Zero(t, n)
		require.ErrorIs(t, err, expectedErr)
		n, err = str.Peek(make([]byte, 4))
		require.Zero(t, n)
		require.ErrorIs(t, err, expectedErr)
	})

	t.Run("after EOF is a no-op", func(t *testing.T) {
		sender := NewMockStreamSender(gomock.NewController(t))
		str := newReceiveStream(42, sender, newTestStreamFlowController(42))
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Offset: 0, Data: []byte("ok"), Fin: true}, monotime.Now()))
		str.closeForShutdown(remoteClose)

		all, err := io.ReadAll(str)
		require.NoError(t, err)
		require.Equal(t, "ok", string(all))

		str.CancelRead(9)
		n, err := str.Read(make([]byte, 4))
		require.Zero(t, n)
		require.ErrorIs(t, err, io.EOF)
		n, err = str.Peek(make([]byte, 4))
		require.Zero(t, n)
		require.ErrorIs(t, err, io.EOF)
	})
}

func TestReceiveStreamShutdownClearsControlFrames(t *testing.T) {
	t.Run("STOP_SENDING", func(t *testing.T) {
		const streamID protocol.StreamID = 42
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		str := newReceiveStream(streamID, sender, newTestStreamFlowController(streamID))

		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		str.CancelRead(99)
		str.closeForShutdown(Err0RTTRejected)

		_, ok, hasMore := str.getControlFrame(monotime.Now())
		require.False(t, ok)
		require.False(t, hasMore)
		require.True(t, ctrl.Satisfied())
	})

	t.Run("MAX_STREAM_DATA", func(t *testing.T) {
		const streamID protocol.StreamID = 42
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		connFC := newConnectionFlowController(protocol.MaxByteCount, protocol.MaxByteCount, nil, utils.NewRTTStats(), utils.DefaultLogger)
		fc := newStreamFlowController(streamID, connFC, 10, 100, 0, utils.NewRTTStats(), utils.DefaultLogger)
		str := newReceiveStream(streamID, sender, fc)

		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{StreamID: streamID, Offset: 0, Data: []byte("123456")}, monotime.Now()))
		sender.EXPECT().onHasStreamControlFrame(streamID, str)
		n, err := str.Read(make([]byte, 6))
		require.NoError(t, err)
		require.Equal(t, 6, n)

		str.closeForShutdown(Err0RTTRejected)
		_, ok, hasMore := str.getControlFrame(monotime.Now())
		require.False(t, ok)
		require.False(t, hasMore)
		require.True(t, ctrl.Satisfied())
	})
}
