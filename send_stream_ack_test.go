package quic

import (
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/streamack"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

type noopAckStreamSender struct{}

func (noopAckStreamSender) onHasConnectionData()                                     {}
func (noopAckStreamSender) onHasStreamData(protocol.StreamID, *SendStream)           {}
func (noopAckStreamSender) onHasStreamRetransmission(protocol.StreamID, *SendStream) {}
func (noopAckStreamSender) onHasStreamControlFrame(protocol.StreamID, streamControlFrameGetter) {
}
func (noopAckStreamSender) updateStreamPriority(protocol.StreamID)                    {}
func (noopAckStreamSender) recordStreamPriorityUpdated(protocol.StreamID, int8, bool) {}
func (noopAckStreamSender) onStreamCompleted(protocol.StreamID)                       {}

type fakeBridgeStream struct{}

func (fakeBridgeStream) Read([]byte) (int, error)  { return 0, nil }
func (fakeBridgeStream) Write([]byte) (int, error) { return 0, nil }
func (fakeBridgeStream) Context() context.Context  { return context.Background() }

type countingAckStreamSender struct {
	noopAckStreamSender
	completed    int
	controlCalls int
}

func (s *countingAckStreamSender) onStreamCompleted(protocol.StreamID) {
	s.completed++
}

func (s *countingAckStreamSender) onHasStreamControlFrame(protocol.StreamID, streamControlFrameGetter) {
	s.controlCalls++
}

type deletingAckStreamSender struct {
	noopAckStreamSender
	onCompleted func(protocol.StreamID)
}

func (s *deletingAckStreamSender) onStreamCompleted(id protocol.StreamID) {
	if s.onCompleted != nil {
		s.onCompleted(id)
	}
}

func newTestAckSendStream(window protocol.ByteCount, resetStreamAt bool) *SendStream {
	fc := newTestStreamFlowControllerWithSendWindow(4, window)
	return newSendStream(context.Background(), 4, noopAckStreamSender{}, fc, resetStreamAt)
}

func newTestAckBidiStream(window protocol.ByteCount, resetStreamAt bool) *Stream {
	fc := newTestStreamFlowControllerWithSendWindow(4, window)
	return newStream(context.Background(), 4, noopAckStreamSender{}, fc, resetStreamAt)
}

func TestSendStreamLayoutSize(t *testing.T) {
	// Baseline before adding closedForShutdown + ackFlags (in existing padding) + ackState pointer
	// was 152 B on 32-bit and 232 B (240 B with ackState) on 64-bit.
	switch unsafe.Sizeof(uintptr(0)) {
	case 4:
		require.Equal(t, uintptr(152), unsafe.Sizeof(SendStream{}))
	case 8:
		require.Equal(t, uintptr(240), unsafe.Sizeof(SendStream{}))
	}
}

func TestStreamAckBridgeRejectsWrongTypes(t *testing.T) {
	require.Panics(t, func() {
		_ = streamack.WaitWrittenAcked(context.Background(), fakeBridgeStream{})
	})
	require.Panics(t, func() {
		streamack.NotifyTerminalAck(fakeBridgeStream{}, func(error) {})
	})
	require.Panics(t, func() {
		streamack.NotifyReceiveDone(fakeBridgeStream{}, func(error, bool) {})
	})
}

func TestSendStreamWaitWrittenAcked(t *testing.T) {
	t.Run("already acked returns immediately", func(t *testing.T) {
		s := newTestAckSendStream(protocol.MaxByteCount, false)
		_, err := s.Write([]byte("settings+goaway"))
		require.NoError(t, err)
		f, _, _ := s.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		f.Handler.OnAcked(f.Frame)

		require.NoError(t, streamack.WaitWrittenAcked(context.Background(), s))
	})

	t.Run("buffered then popped then acked", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newTestAckSendStream(protocol.MaxByteCount, false)
			_, err := s.Write([]byte("goaway"))
			require.NoError(t, err)

			done := make(chan error, 1)
			go func() { done <- streamack.WaitWrittenAcked(context.Background(), s) }()
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("unblocked before frame was popped: %v", err)
			default:
			}

			f, _, _ := s.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, f.Frame)
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("unblocked while frame was in flight: %v", err)
			default:
			}

			f.Handler.OnAcked(f.Frame)
			require.NoError(t, <-done)
		})
	})

	t.Run("lost and retransmitted", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newTestAckSendStream(protocol.MaxByteCount, false)
			_, err := s.Write([]byte("goaway"))
			require.NoError(t, err)
			f, _, _ := s.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, f.Frame)

			done := make(chan error, 1)
			go func() { done <- streamack.WaitWrittenAcked(context.Background(), s) }()
			synctest.Wait()

			f.Handler.OnLost(f.Frame)
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("unblocked while frame was in retransmission queue: %v", err)
			default:
			}

			rf, _ := s.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, rf.Frame)
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("unblocked while retransmission was in flight: %v", err)
			default:
			}

			rf.Handler.OnAcked(rf.Frame)
			require.NoError(t, <-done)
		})
	})

	t.Run("out-of-order ack waits for earlier frame", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newTestAckSendStream(protocol.MaxByteCount, false)
			_, err := s.Write([]byte("settings"))
			require.NoError(t, err)
			f1, _, _ := s.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, f1.Frame)

			_, err = s.Write([]byte("goaway"))
			require.NoError(t, err)
			f2, _, _ := s.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, f2.Frame)

			done := make(chan error, 1)
			go func() { done <- streamack.WaitWrittenAcked(context.Background(), s) }()
			synctest.Wait()

			// Ack later frame first; earlier SETTINGS frame is still unacked.
			f2.Handler.OnAcked(f2.Frame)
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("unblocked before earlier frame was acked: %v", err)
			default:
			}

			f1.Handler.OnAcked(f1.Frame)
			require.NoError(t, <-done)
		})
	})

	t.Run("reset and shutdown unblock with error", func(t *testing.T) {
		for _, mode := range []string{"cancel_write", "stop_sending", "shutdown"} {
			t.Run(mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					s := newTestAckSendStream(protocol.MaxByteCount, false)
					_, err := s.Write([]byte("goaway"))
					require.NoError(t, err)

					done := make(chan error, 1)
					go func() { done <- streamack.WaitWrittenAcked(context.Background(), s) }()
					synctest.Wait()

					connErr := errors.New("conn closed")
					switch mode {
					case "cancel_write":
						s.CancelWrite(42)
						var se *StreamError
						require.ErrorAs(t, <-done, &se)
						require.Equal(t, StreamErrorCode(42), se.ErrorCode)
					case "stop_sending":
						s.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 4, ErrorCode: 99})
						var se *StreamError
						require.ErrorAs(t, <-done, &se)
						require.Equal(t, StreamErrorCode(99), se.ErrorCode)
					case "shutdown":
						s.closeForShutdown(connErr)
						require.ErrorIs(t, <-done, connErr)
					}
				})
			})
		}
	})

	t.Run("context cancel unblocks and cleans up waiter", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newTestAckSendStream(protocol.MaxByteCount, false)
			_, err := s.Write([]byte("goaway"))
			require.NoError(t, err)

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- streamack.WaitWrittenAcked(ctx, s) }()
			synctest.Wait()

			cancel()
			require.ErrorIs(t, <-done, context.Canceled)
			s.mutex.Lock()
			require.Nil(t, s.ackState)
			s.mutex.Unlock()
		})
	})

	t.Run("post-shutdown call fails closed", func(t *testing.T) {
		s1 := newTestAckSendStream(protocol.MaxByteCount, false)
		connErr := errors.New("abrupt close")
		s1.closeForShutdown(connErr)
		require.ErrorIs(t, streamack.WaitWrittenAcked(context.Background(), s1), connErr)

		// Dropping unsent bytes must not make the shortened offset look acknowledged.
		s2 := newTestAckSendStream(protocol.MaxByteCount, false)
		require.NoError(t, s2.TryWriteAll([]byte("pending")))
		require.NoError(t, s2.Close())
		s2.closeForShutdown(connErr)
		require.ErrorIs(t, streamack.WaitWrittenAcked(context.Background(), s2), connErr)
	})
}

func TestSendStreamNotifyTerminalAck(t *testing.T) {
	t.Run("normal response through FIN", func(t *testing.T) {
		str := newTestAckBidiStream(protocol.MaxByteCount, false)
		done := make(chan error, 1)
		streamack.NotifyTerminalAck(str, func(err error) { done <- err })

		_, err := str.Write([]byte("hello"))
		require.NoError(t, err)
		require.NoError(t, str.Close())

		select {
		case err := <-done:
			t.Fatalf("fired before FIN was sent: %v", err)
		default:
		}

		f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		require.True(t, f.Frame.Fin)

		select {
		case err := <-done:
			t.Fatalf("fired while FIN was in flight: %v", err)
		default:
		}

		f.Handler.OnAcked(f.Frame)
		require.NoError(t, <-done)
	})

	t.Run("zero-byte FIN", func(t *testing.T) {
		str := newTestAckBidiStream(protocol.MaxByteCount, false)
		done := make(chan error, 1)
		streamack.NotifyTerminalAck(str, func(err error) { done <- err })

		require.NoError(t, str.Close())
		select {
		case err := <-done:
			t.Fatalf("fired before empty FIN was popped: %v", err)
		default:
		}

		f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		require.True(t, f.Frame.Fin)
		f.Handler.OnAcked(f.Frame)
		require.NoError(t, <-done)
	})

	t.Run("CancelWrite after finSent waits for RESET_STREAM ACK", func(t *testing.T) {
		str := newTestAckBidiStream(protocol.MaxByteCount, false)
		done := make(chan error, 1)
		streamack.NotifyTerminalAck(str, func(err error) { done <- err })

		_, err := str.Write([]byte("hello"))
		require.NoError(t, err)
		require.NoError(t, str.Close())
		f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		require.True(t, f.Frame.Fin)

		str.CancelWrite(77)
		// Stale FIN ACK must not fire terminal ACK while RESET_STREAM is still queued.
		f.Handler.OnAcked(f.Frame)
		select {
		case err := <-done:
			t.Fatalf("fired while RESET_STREAM was still queued: %v", err)
		default:
		}

		rf, ok, _ := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		select {
		case err := <-done:
			t.Fatalf("fired while RESET_STREAM was in flight: %v", err)
		default:
		}

		rf.Handler.OnAcked(rf.Frame)
		require.NoError(t, <-done)
	})

	t.Run("RESET_STREAM_AT waits for reliable prefix and reset ACK", func(t *testing.T) {
		str := newTestAckBidiStream(protocol.MaxByteCount, true)
		done := make(chan error, 1)
		streamack.NotifyTerminalAck(str, func(err error) { done <- err })

		_, err := str.Write([]byte("reliable"))
		require.NoError(t, err)
		str.SetReliableBoundary()
		_, err = str.Write([]byte("discard"))
		require.NoError(t, err)
		str.CancelWrite(55)

		rf, ok, _ := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		rf.Handler.OnAcked(rf.Frame)
		// RESET_STREAM_AT is acked, but the reliable prefix is still unsent in nextFrame.
		select {
		case err := <-done:
			t.Fatalf("fired before reliable prefix was sent and acked: %v", err)
		default:
		}

		f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		require.Equal(t, []byte("reliable"), f.Frame.Data)
		f.Handler.OnAcked(f.Frame)
		require.NoError(t, <-done)
	})

	t.Run("remote STOP_SENDING without app Close or Write", func(t *testing.T) {
		sender := &countingAckStreamSender{}
		fc := newTestStreamFlowControllerWithSendWindow(4, protocol.MaxByteCount)
		str := newStream(context.Background(), 4, sender, fc, false)
		done := make(chan error, 2)
		streamack.NotifyTerminalAck(str, func(err error) { done <- err })

		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 4, ErrorCode: 12})
		rf, ok, _ := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		select {
		case err := <-done:
			t.Fatalf("fired before RESET_STREAM was acked: %v", err)
		default:
		}

		rf.Handler.OnAcked(rf.Frame)
		require.NoError(t, <-done)

		// Finish the receive half, then consume the peer-initiated cancellation
		// via CancelWrite: transport completion must fire exactly once to return
		// stream credit, without queueing a second RESET_STREAM or re-firing done.
		require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 4, FinalSize: 0, ErrorCode: 0}, monotime.Now()))
		str.CancelRead(0)
		require.Zero(t, sender.completed)
		str.CancelWrite(99)
		require.Equal(t, 1, sender.completed)
		str.CancelWrite(100)
		require.Equal(t, 1, sender.completed)
		_, ok, _ = str.getControlFrame(monotime.Now())
		require.False(t, ok)
		select {
		case err := <-done:
			t.Fatalf("terminal ACK callback fired a second time: %v", err)
		default:
		}
	})

	t.Run("reset ACK arrives before blocked Write resumes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// Small send window forces Write to block while holding dataForWriting.
			str := newTestAckBidiStream(16, false)
			done := make(chan error, 1)
			streamack.NotifyTerminalAck(str, func(err error) { done <- err })

			large := make([]byte, protocol.MaxPacketBufferSize*4)
			writeBlocked := make(chan struct{})
			writeDone := make(chan error, 1)

			go func() {
				close(writeBlocked)
				_, err := str.Write(large)
				writeDone <- err
			}()
			<-writeBlocked
			synctest.Wait()

			// Confirm dataForWriting is populated while Write is blocked on flow control.
			str.sendStr.mutex.Lock()
			require.NotEmpty(t, str.sendStr.dataForWriting)
			str.sendStr.mutex.Unlock()

			// Hold writeOnce / deliver STOP_SENDING and ACK RESET_STREAM immediately.
			// Even while dataForWriting has not yet been cleared by Write resuming,
			// terminal ACK must fire once RESET_STREAM is acknowledged.
			str.sendStr.mutex.Lock()
			str.sendStr.resetErr = &StreamError{StreamID: 4, ErrorCode: 33, Remote: true}
			str.sendStr.reliableSize = 0
			str.sendStr.numOutstandingFrames = 0
			str.sendStr.returnFramesToPool()
			str.sendStr.queuedResetStreamFrame = &wire.ResetStreamFrame{
				StreamID:  4,
				FinalSize: str.sendStr.writeOffset,
				ErrorCode: 33,
			}
			str.sendStr.mutex.Unlock()

			rf, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			// Note: signalWrite has NOT been called yet, so dataForWriting is guaranteed non-empty.
			str.sendStr.mutex.Lock()
			require.NotEmpty(t, str.sendStr.dataForWriting)
			str.sendStr.mutex.Unlock()

			rf.Handler.OnAcked(rf.Frame)
			select {
			case err := <-done:
				require.NoError(t, err)
			default:
				t.Fatal("terminal ACK did not fire while blocked Write still held dataForWriting")
			}

			// Now unblock Write so the bubble exits cleanly.
			str.sendStr.ctxCancel(str.sendStr.resetErr)
			str.sendStr.signalWrite()
			var se *StreamError
			require.ErrorAs(t, <-writeDone, &se)
			require.Equal(t, StreamErrorCode(33), se.ErrorCode)
		})
	})

	t.Run("abrupt closeForShutdown unblocks with non-nil error", func(t *testing.T) {
		connErr := errors.New("abrupt shutdown")
		str1 := newTestAckBidiStream(protocol.MaxByteCount, false)
		done1 := make(chan error, 1)
		streamack.NotifyTerminalAck(str1, func(err error) { done1 <- err })
		str1.closeForShutdown(connErr)
		require.ErrorIs(t, <-done1, connErr)

		// Discarding a lost FIN must not signal terminal acknowledgment to a late waiter.
		str2 := newTestAckBidiStream(protocol.MaxByteCount, false)
		require.NoError(t, str2.Close())
		fin, _, _ := str2.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, fin.Frame)
		require.True(t, fin.Frame.Fin)
		fin.Handler.OnLost(fin.Frame)
		str2.closeForShutdown(connErr)
		done2 := make(chan error, 1)
		streamack.NotifyTerminalAck(str2, func(err error) { done2 <- err })
		require.ErrorIs(t, <-done2, connErr)
	})

	t.Run("FIN ACK is irreversible against later CancelWrite or STOP_SENDING", func(t *testing.T) {
		for _, mode := range []string{"cancel_write", "stop_sending"} {
			t.Run(mode, func(t *testing.T) {
				str := newTestAckBidiStream(protocol.MaxByteCount, false)
				callbacks := 0
				var gotErr error
				streamack.NotifyTerminalAck(str, func(err error) {
					callbacks++
					gotErr = err
				})

				_, err := str.Write([]byte("final"))
				require.NoError(t, err)
				require.NoError(t, str.Close())
				f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
				require.NotNil(t, f.Frame)
				require.True(t, f.Frame.Fin)
				f.Handler.OnAcked(f.Frame)
				require.Equal(t, 1, callbacks)
				require.NoError(t, gotErr)

				// Receive half is still open; late reset entry points must not queue fresh RESET_STREAM work.
				switch mode {
				case "cancel_write":
					str.CancelWrite(88)
				case "stop_sending":
					str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 4, ErrorCode: 99})
				}
				_, ok, _ := str.sendStr.getControlFrame(monotime.Now())
				require.False(t, ok, "must not queue RESET_STREAM after FIN was already acknowledged")
				require.Equal(t, 1, callbacks)
			})
		}
	})

	t.Run("RESET_STREAM_AT terminal ACK is irreversible against later STOP_SENDING", func(t *testing.T) {
		str := newTestAckBidiStream(protocol.MaxByteCount, true)
		callbacks := 0
		streamack.NotifyTerminalAck(str, func(err error) {
			require.NoError(t, err)
			callbacks++
		})

		_, err := str.Write([]byte("reliable"))
		require.NoError(t, err)
		str.SetReliableBoundary()
		str.CancelWrite(55)

		rf, ok, _ := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		rf.Handler.OnAcked(rf.Frame)
		f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		f.Handler.OnAcked(f.Frame)
		require.Equal(t, 1, callbacks)

		// Receive half is still open; late STOP_SENDING must not queue a fresh RESET_STREAM.
		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 4, ErrorCode: 99})
		_, ok, _ = str.sendStr.getControlFrame(monotime.Now())
		require.False(t, ok, "must not queue RESET_STREAM after RESET_STREAM_AT disposition was acknowledged")
		require.Equal(t, 1, callbacks)
	})

	t.Run("RESET_STREAM_AT with discarded TryWriteAll suffix completes and notifies terminal ACK", func(t *testing.T) {
		sender := &countingAckStreamSender{}
		fc := newTestStreamFlowControllerWithSendWindow(4, protocol.MaxByteCount)
		str := newStream(context.Background(), 4, sender, fc, true)
		callbacks := 0
		streamack.NotifyTerminalAck(str, func(err error) {
			require.NoError(t, err)
			callbacks++
		})

		require.NoError(t, str.TryWriteAll([]byte("reliable")))
		str.SetReliableBoundary()
		require.NoError(t, str.TryWriteAll([]byte("discard")))
		str.CancelWrite(55)

		rf, ok, _ := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.Equal(t, &wire.ResetStreamFrame{StreamID: 4, FinalSize: 15, ErrorCode: 55, ReliableSize: 8}, rf.Frame)
		rf.Handler.OnAcked(rf.Frame)
		require.Zero(t, callbacks)

		f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		require.Equal(t, []byte("reliable"), f.Frame.Data)
		f.Handler.OnAcked(f.Frame)
		require.Equal(t, 1, callbacks)
		require.True(t, str.sendStr.completed)

		// Finish receive half to verify stream credit release fires once.
		require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 4, FinalSize: 0, ErrorCode: 0}, monotime.Now()))
		str.CancelRead(0)
		require.Equal(t, 1, sender.completed)

		// Late STOP_SENDING must stay ignored.
		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 4, ErrorCode: 99})
		_, ok, _ = str.sendStr.getControlFrame(monotime.Now())
		require.False(t, ok)
		require.Equal(t, 1, callbacks)
		require.Equal(t, 1, sender.completed)
	})
}

func TestReceiveStreamNotifyDone(t *testing.T) {
	type recvDoneEvent struct {
		err    error
		abrupt bool
	}

	t.Run("unread buffered data with FIN stays active until EOF is read", func(t *testing.T) {
		str := newTestAckBidiStream(protocol.MaxByteCount, false)
		done := make(chan recvDoneEvent, 2)
		streamack.NotifyReceiveDone(str, func(err error, abrupt bool) { done <- recvDoneEvent{err: err, abrupt: abrupt} })

		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{
			StreamID: 4,
			Offset:   0,
			Data:     []byte("buffered"),
			Fin:      true,
		}, monotime.Now()))

		select {
		case ev := <-done:
			t.Fatalf("receive-done fired while data was still unread: %+v", ev)
		default:
		}

		buf := make([]byte, 4)
		n, err := str.Read(buf)
		require.NoError(t, err)
		require.Equal(t, 4, n)
		select {
		case ev := <-done:
			t.Fatalf("receive-done fired before EOF was consumed: %+v", ev)
		default:
		}

		rest, err := io.ReadAll(str)
		require.NoError(t, err)
		require.Equal(t, []byte("ered"), rest)
		ev := <-done
		require.ErrorIs(t, ev.err, io.EOF)
		require.False(t, ev.abrupt)
		select {
		case ev := <-done:
			t.Fatalf("receive-done fired more than once: %+v", ev)
		default:
		}
	})

	t.Run("CancelRead fires once", func(t *testing.T) {
		str := newTestAckBidiStream(protocol.MaxByteCount, false)
		done := make(chan recvDoneEvent, 2)
		streamack.NotifyReceiveDone(str, func(err error, abrupt bool) { done <- recvDoneEvent{err: err, abrupt: abrupt} })

		str.CancelRead(42)
		str.CancelRead(42)
		ev := <-done
		var se *StreamError
		require.ErrorAs(t, ev.err, &se)
		require.Equal(t, StreamErrorCode(42), se.ErrorCode)
		require.False(t, ev.abrupt)
		select {
		case ev := <-done:
			t.Fatalf("receive-done fired more than once: %+v", ev)
		default:
		}
	})

	t.Run("already completed fires immediately", func(t *testing.T) {
		str := newTestAckBidiStream(protocol.MaxByteCount, false)
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{StreamID: 4, Fin: true}, monotime.Now()))
		_, err := str.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)

		done := make(chan recvDoneEvent, 1)
		streamack.NotifyReceiveDone(str, func(err error, abrupt bool) { done <- recvDoneEvent{err: err, abrupt: abrupt} })
		ev := <-done
		require.ErrorIs(t, ev.err, io.EOF)
		require.False(t, ev.abrupt)
	})

	t.Run("closeForShutdown fires with abrupt shutdown error", func(t *testing.T) {
		str := newTestAckBidiStream(protocol.MaxByteCount, false)
		done := make(chan recvDoneEvent, 1)
		streamack.NotifyReceiveDone(str, func(err error, abrupt bool) { done <- recvDoneEvent{err: err, abrupt: abrupt} })

		connErr := errors.New("conn closed")
		str.closeForShutdown(connErr)
		ev := <-done
		require.ErrorIs(t, ev.err, connErr)
		require.True(t, ev.abrupt)
	})
}

// Hold a registered waiter at its select until the test has delivered the ACK
// and a late STOP_SENDING. The buffered result must already be protected.
type pausedFINWaitContext struct {
	context.Context
	resume <-chan struct{}
}

func (c pausedFINWaitContext) Done() <-chan struct{} {
	<-c.resume
	return c.Context.Done()
}

// Run in a synctest bubble with a required ACK still outstanding. Virtual
// time advances to the deadline only once the registered waiter blocks.
func expireFINWait(t *testing.T, str *Stream) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	state, err := str.WaitFINAckedV1(ctx)
	require.Equal(t, StreamFINExpiredV1, state)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestSendStreamWaitFINAckedV1(t *testing.T) {
	t.Run("state labels", func(t *testing.T) {
		require.Equal(t, "fin_acked", StreamFINAckedV1.String())
		require.Equal(t, "reset_acked", StreamFINResetAckedV1.String())
		require.Equal(t, "connection_closed", StreamFINConnectionClosedV1.String())
		require.Equal(t, "expired", StreamFINExpiredV1.String())
		require.Equal(t, "StreamFINAckStateV1(0)", StreamFINAckStateV1(0).String())
	})

	t.Run("coalesced FIN acked", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			str := newTestAckBidiStream(protocol.MaxByteCount, false)
			_, err := str.Write([]byte("terminal"))
			require.NoError(t, err)
			require.NoError(t, str.Close())

			type res struct {
				state StreamFINAckStateV1
				err   error
			}
			done := make(chan res, 1)
			go func() {
				st, werr := str.WaitFINAckedV1(context.Background())
				done <- res{state: st, err: werr}
			}()
			synctest.Wait()

			f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, f.Frame)
			require.True(t, f.Frame.Fin)
			synctest.Wait()
			select {
			case got := <-done:
				t.Fatalf("unblocked while FIN was in flight: %+v", got)
			default:
			}

			f.Handler.OnAcked(f.Frame)
			got := <-done
			require.Equal(t, StreamFINAckedV1, got.state)
			require.NoError(t, got.err)
		})
	})

	t.Run("separate FIN acked out of order waits for earlier data frame", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			str := newTestAckBidiStream(protocol.MaxByteCount, false)
			_, err := str.Write([]byte("terminal-data"))
			require.NoError(t, err)
			fData, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, fData.Frame)
			require.False(t, fData.Frame.Fin)

			require.NoError(t, str.Close())
			fFin, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, fFin.Frame)
			require.True(t, fFin.Frame.Fin)

			type res struct {
				state StreamFINAckStateV1
				err   error
			}
			done := make(chan res, 1)
			go func() {
				st, werr := str.WaitFINAckedV1(context.Background())
				done <- res{state: st, err: werr}
			}()
			synctest.Wait()

			// FIN acknowledged before earlier data frame must stay pending.
			fFin.Handler.OnAcked(fFin.Frame)
			synctest.Wait()
			select {
			case got := <-done:
				t.Fatalf("unblocked before earlier data frame was acked: %+v", got)
			default:
			}

			fData.Handler.OnAcked(fData.Frame)
			got := <-done
			require.Equal(t, StreamFINAckedV1, got.state)
			require.NoError(t, got.err)
		})
	})

	t.Run("lost and retransmitted FIN", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			str := newTestAckBidiStream(protocol.MaxByteCount, false)
			_, err := str.Write([]byte("terminal"))
			require.NoError(t, err)
			require.NoError(t, str.Close())
			f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, f.Frame)
			require.True(t, f.Frame.Fin)

			type res struct {
				state StreamFINAckStateV1
				err   error
			}
			done := make(chan res, 1)
			go func() {
				st, werr := str.WaitFINAckedV1(context.Background())
				done <- res{state: st, err: werr}
			}()
			synctest.Wait()

			f.Handler.OnLost(f.Frame)
			synctest.Wait()
			select {
			case got := <-done:
				t.Fatalf("unblocked while FIN was queued for retransmission: %+v", got)
			default:
			}

			rf, _ := str.sendStr.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, rf.Frame)
			require.True(t, rf.Frame.Fin)
			rf.Handler.OnAcked(rf.Frame)
			got := <-done
			require.Equal(t, StreamFINAckedV1, got.state)
			require.NoError(t, got.err)
		})
	})

	t.Run("already acked FIN before WaitFINAckedV1 including after shutdown", func(t *testing.T) {
		str := newTestAckBidiStream(protocol.MaxByteCount, false)
		_, err := str.Write([]byte("done"))
		require.NoError(t, err)
		require.NoError(t, str.Close())
		f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		f.Handler.OnAcked(f.Frame)

		state, err := str.WaitFINAckedV1(context.Background())
		require.Equal(t, StreamFINAckedV1, state)
		require.NoError(t, err)

		// Even if peer subsequently closes the connection before a second caller checks,
		// all bytes + FIN were already acknowledged.
		str.closeForShutdown(errors.New("peer closed after FIN"))
		state, err = str.WaitFINAckedV1(context.Background())
		require.Equal(t, StreamFINAckedV1, state)
		require.NoError(t, err)
	})

	t.Run("peer STOP_SENDING and RESET_STREAM ACK classified distinctly from clean FIN", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			str := newTestAckBidiStream(protocol.MaxByteCount, false)
			_, err := str.Write([]byte("terminal"))
			require.NoError(t, err)
			require.NoError(t, str.Close())
			f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, f.Frame)

			type res struct {
				state StreamFINAckStateV1
				err   error
			}
			done := make(chan res, 1)
			go func() {
				st, werr := str.WaitFINAckedV1(context.Background())
				done <- res{state: st, err: werr}
			}()
			synctest.Wait()

			str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 4, ErrorCode: 19})
			synctest.Wait()
			select {
			case got := <-done:
				t.Fatalf("unblocked before RESET_STREAM was acknowledged: %+v", got)
			default:
			}

			rf, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			rf.Handler.OnAcked(rf.Frame)

			got := <-done
			require.Equal(t, StreamFINResetAckedV1, got.state)
			var se *StreamError
			require.ErrorAs(t, got.err, &se)
			require.True(t, se.Remote)
			require.Equal(t, StreamErrorCode(19), se.ErrorCode)
		})
	})

	t.Run("local CancelWrite with RESET_STREAM_AT waits for reliable prefix and classifies reset", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			str := newTestAckBidiStream(protocol.MaxByteCount, true)
			_, err := str.Write([]byte("reliable"))
			require.NoError(t, err)
			str.SetReliableBoundary()
			_, err = str.Write([]byte("discard"))
			require.NoError(t, err)

			type res struct {
				state StreamFINAckStateV1
				err   error
			}
			done := make(chan res, 1)
			go func() {
				st, werr := str.WaitFINAckedV1(context.Background())
				done <- res{state: st, err: werr}
			}()
			synctest.Wait()

			str.CancelWrite(55)
			rf, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			rf.Handler.OnAcked(rf.Frame)
			synctest.Wait()
			select {
			case got := <-done:
				t.Fatalf("unblocked before reliable prefix was acknowledged: %+v", got)
			default:
			}

			pf, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, pf.Frame)
			pf.Handler.OnAcked(pf.Frame)

			got := <-done
			require.Equal(t, StreamFINResetAckedV1, got.state)
			var se *StreamError
			require.ErrorAs(t, got.err, &se)
			require.False(t, se.Remote)
			require.Equal(t, StreamErrorCode(55), se.ErrorCode)
		})
	})

	t.Run("connection shutdown while FIN is unacknowledged", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			str := newTestAckBidiStream(protocol.MaxByteCount, false)
			_, err := str.Write([]byte("terminal"))
			require.NoError(t, err)
			require.NoError(t, str.Close())
			f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, f.Frame)

			type res struct {
				state StreamFINAckStateV1
				err   error
			}
			done := make(chan res, 1)
			go func() {
				st, werr := str.WaitFINAckedV1(context.Background())
				done <- res{state: st, err: werr}
			}()
			synctest.Wait()

			connErr := errors.New("connection lost")
			str.closeForShutdown(connErr)
			got := <-done
			require.Equal(t, StreamFINConnectionClosedV1, got.state)
			require.ErrorIs(t, got.err, connErr)

			// Post-shutdown call with unacked FIN also preserves connErr (C-006).
			state, err := str.WaitFINAckedV1(context.Background())
			require.Equal(t, StreamFINConnectionClosedV1, state)
			require.ErrorIs(t, err, connErr)

			// Write-after-Close still reports closed stream rather than shutdownErr.
			_, werr := str.Write([]byte("more"))
			require.ErrorContains(t, werr, "write on closed stream")
		})
	})

	t.Run("RESET_STREAM_AT completes on reset and reliable prefix before suffix ACK or loss", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			sender := &countingAckStreamSender{}
			fc := newTestStreamFlowControllerWithSendWindow(4, protocol.MaxByteCount)
			str := newStream(context.Background(), 4, sender, fc, true)
			callbacks := 0
			streamack.NotifyTerminalAck(str, func(err error) {
				require.NoError(t, err)
				require.True(t, str.sendStr.mutex.TryLock(), "terminal callback must run after unlock")
				str.sendStr.mutex.Unlock()
				require.Zero(t, sender.completed)
				callbacks++
			})

			_, err := str.Write([]byte("prefix"))
			require.NoError(t, err)
			fPrefix, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, fPrefix.Frame)
			require.Equal(t, []byte("prefix"), fPrefix.Frame.Data)

			str.SetReliableBoundary()
			_, err = str.Write([]byte("suffix"))
			require.NoError(t, err)
			fSuffix, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, fSuffix.Frame)
			require.Equal(t, []byte("suffix"), fSuffix.Frame.Data)

			type res struct {
				state StreamFINAckStateV1
				err   error
			}
			done := make(chan res, 1)
			go func() {
				st, werr := str.WaitFINAckedV1(context.Background())
				done <- res{state: st, err: werr}
			}()
			synctest.Wait()

			str.CancelWrite(55)
			rf, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			rf.Handler.OnAcked(rf.Frame)
			synctest.Wait()
			select {
			case got := <-done:
				t.Fatalf("unblocked before reliable prefix was acknowledged: %+v", got)
			default:
			}

			// Ack the reliable prefix while fSuffix is still in flight (neither ACKed nor lost).
			fPrefix.Handler.OnAcked(fPrefix.Frame)
			got := <-done
			require.Equal(t, StreamFINResetAckedV1, got.state)
			var se *StreamError
			require.ErrorAs(t, got.err, &se)
			require.False(t, se.Remote)
			require.Equal(t, StreamErrorCode(55), se.ErrorCode)

			// The reset is confirmed, but the suffix still prevents terminal drain.
			require.Zero(t, callbacks)
			require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{StreamID: 4, Fin: true}, monotime.Now()))
			_, err = str.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
			require.Zero(t, sender.completed)
			require.Zero(t, callbacks)

			fSuffix.Handler.OnLost(fSuffix.Frame)
			require.Equal(t, 1, callbacks)
			require.Equal(t, 1, sender.completed)
		})
	})

	t.Run("RESET_STREAM_AT completes when standalone FIN precedes SetReliableBoundary", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			str := newTestAckBidiStream(protocol.MaxByteCount, true)
			_, err := str.Write([]byte("prefix"))
			require.NoError(t, err)
			fPrefix, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, fPrefix.Frame)
			fPrefix.Handler.OnAcked(fPrefix.Frame)

			// Packetize a standalone zero-byte FIN before setting the reliable boundary.
			require.NoError(t, str.Close())
			fFin, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, fFin.Frame)
			require.True(t, fFin.Frame.Fin)
			require.Zero(t, fFin.Frame.DataLen())

			str.SetReliableBoundary()

			type res struct {
				state StreamFINAckStateV1
				err   error
			}
			done := make(chan res, 1)
			go func() {
				st, werr := str.WaitFINAckedV1(context.Background())
				done <- res{state: st, err: werr}
			}()
			synctest.Wait()

			str.CancelWrite(77)
			rf, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			rf.Handler.OnAcked(rf.Frame)

			// Must complete immediately without waiting for the standalone FIN frame.
			got := <-done
			require.Equal(t, StreamFINResetAckedV1, got.state)
			var se *StreamError
			require.ErrorAs(t, got.err, &se)
			require.Equal(t, StreamErrorCode(77), se.ErrorCode)

			// Late standalone FIN loss retires cleanly.
			fFin.Handler.OnLost(fFin.Frame)
		})
	})

	t.Run("SetReliableBoundary allocates no ackState on negotiated or unsupported streams and stays nil after terminal states", func(t *testing.T) {
		for _, supported := range []bool{false, true} {
			str := newTestAckBidiStream(protocol.MaxByteCount, supported)
			_, err := str.Write([]byte("prefix"))
			require.NoError(t, err)
			str.SetReliableBoundary()
			f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, f.Frame)
			f.Handler.OnAcked(f.Frame)
			str.sendStr.mutex.Lock()
			require.Nil(t, str.sendStr.ackState)
			str.sendStr.mutex.Unlock()

			// Clean FIN with receive half still open retains no ackState, and later SetReliableBoundary is a no-op.
			require.NoError(t, str.Close())
			fFin, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, fFin.Frame)
			fFin.Handler.OnAcked(fFin.Frame)
			str.SetReliableBoundary()
			str.sendStr.mutex.Lock()
			require.Nil(t, str.sendStr.ackState)
			str.sendStr.mutex.Unlock()

			// Shutdown followed by SetReliableBoundary also leaves ackState nil.
			str.closeForShutdown(errors.New("done"))
			str.SetReliableBoundary()
			str.sendStr.mutex.Lock()
			require.Nil(t, str.sendStr.ackState)
			str.sendStr.mutex.Unlock()
		}
	})

	t.Run("accepted 0-RTT plain reset stays confirmable across late enableResetStreamAt", func(t *testing.T) {
		for _, mode := range []string{"queued", "in_flight_lost_retransmitted"} {
			t.Run(mode, func(t *testing.T) {
				str := newTestAckBidiStream(protocol.MaxByteCount, false)
				_, err := str.Write([]byte("early"))
				require.NoError(t, err)
				str.SetReliableBoundary()
				str.CancelWrite(51)

				var rf ackhandler.Frame
				var ok bool
				if mode == "queued" {
					str.enableResetStreamAt()
					rf, ok, _ = str.getControlFrame(monotime.Now())
					require.True(t, ok)
				} else {
					rf, ok, _ = str.getControlFrame(monotime.Now())
					require.True(t, ok)
					str.enableResetStreamAt()
					// Lose and retransmit the plain RESET_STREAM after enableResetStreamAt.
					rf.Handler.OnLost(rf.Frame)
					rf, ok, _ = str.getControlFrame(monotime.Now())
					require.True(t, ok)
				}
				rf.Handler.OnAcked(rf.Frame)

				st, werr := str.WaitFINAckedV1(context.Background())
				require.Equal(t, StreamFINResetAckedV1, st)
				var se *StreamError
				require.ErrorAs(t, werr, &se)
				require.False(t, se.Remote)
				require.Equal(t, StreamErrorCode(51), se.ErrorCode)
			})
		}
	})

	t.Run("accepted 0-RTT reliable reset confirms before pre-negotiation suffix finishes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// Start with RESET_STREAM_AT disabled (0-RTT), send distinct prefix and suffix frames.
			str := newTestAckBidiStream(protocol.MaxByteCount, false)
			_, err := str.Write([]byte("prefix"))
			require.NoError(t, err)
			fPrefix, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, fPrefix.Frame)

			str.SetReliableBoundary()
			_, err = str.Write([]byte("suffix"))
			require.NoError(t, err)
			fSuffix, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, fSuffix.Frame)

			// 1-RTT transport parameters enable RESET_STREAM_AT after both frames are in flight.
			str.enableResetStreamAt()

			type res struct {
				state StreamFINAckStateV1
				err   error
			}
			done := make(chan res, 1)
			go func() {
				st, werr := str.WaitFINAckedV1(context.Background())
				done <- res{state: st, err: werr}
			}()
			synctest.Wait()

			str.CancelWrite(84)
			rf, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			rf.Handler.OnAcked(rf.Frame)
			fPrefix.Handler.OnAcked(fPrefix.Frame)

			got := <-done
			require.Equal(t, StreamFINResetAckedV1, got.state)
			var se *StreamError
			require.ErrorAs(t, got.err, &se)
			require.Equal(t, StreamErrorCode(84), se.ErrorCode)
			str.sendStr.mutex.Lock()
			require.Nil(t, str.sendStr.ackState)
			str.sendStr.mutex.Unlock()

			fSuffix.Handler.OnLost(fSuffix.Frame)
		})
	})

	t.Run("WaitFINAckedV1 releases incoming bidirectional stream credit on remote STOP_SENDING", func(t *testing.T) {
		for _, timing := range []string{"immediate", "registered", "expired_then_immediate"} {
			t.Run(timing, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var maxStreamsFrames []*wire.MaxStreamsFrame
					var m *streamsMap
					sender := &deletingAckStreamSender{
						onCompleted: func(id protocol.StreamID) {
							require.NoError(t, m.DeleteStream(id))
						},
					}
					m = newStreamsMap(
						context.Background(),
						sender,
						func(*blockedReport) {},
						func(typ protocol.StreamType, num protocol.StreamNum) {
							maxStreamsFrames = append(maxStreamsFrames, &wire.MaxStreamsFrame{Type: typ, MaxStreamNum: num})
						},
						func(id protocol.StreamID) *streamFlowController {
							return newTestStreamFlowControllerWithSendWindow(id, protocol.MaxByteCount)
						},
						1,
						1,
						protocol.PerspectiveServer,
					)

					// Client opens bidirectional stream 0 and closes its send half.
					require.NoError(t, m.HandleStreamFrame(&wire.StreamFrame{StreamID: 0, Fin: true}, monotime.Now()))
					str, err := m.AcceptStream(context.Background())
					require.NoError(t, err)
					_, err = str.Read(make([]byte, 1))
					require.ErrorIs(t, err, io.EOF)

					type res struct {
						state StreamFINAckStateV1
						err   error
					}
					if timing == "registered" {
						done := make(chan res, 1)
						go func() {
							st, werr := str.WaitFINAckedV1(context.Background())
							done <- res{state: st, err: werr}
						}()
						synctest.Wait()

						str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 0, ErrorCode: 31})
						rf, ok, _ := str.getControlFrame(monotime.Now())
						require.True(t, ok)
						rf.Handler.OnAcked(rf.Frame)

						got := <-done
						require.Equal(t, StreamFINResetAckedV1, got.state)
						var se *StreamError
						require.ErrorAs(t, got.err, &se)
						require.True(t, se.Remote)
						require.Equal(t, StreamErrorCode(31), se.ErrorCode)
					} else {
						str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 0, ErrorCode: 31})
						rf, ok, _ := str.getControlFrame(monotime.Now())
						require.True(t, ok)
						if timing == "expired_then_immediate" {
							expireFINWait(t, str)
						}
						rf.Handler.OnAcked(rf.Frame)
						require.Empty(t, maxStreamsFrames)

						st, werr := str.WaitFINAckedV1(context.Background())
						require.Equal(t, StreamFINResetAckedV1, st)
						var se *StreamError
						require.ErrorAs(t, werr, &se)
						require.True(t, se.Remote)
						require.Equal(t, StreamErrorCode(31), se.ErrorCode)
					}

					require.Len(t, maxStreamsFrames, 1)
					require.Equal(t, protocol.StreamTypeBidi, maxStreamsFrames[0].Type)
					require.Equal(t, protocol.StreamNum(2), maxStreamsFrames[0].MaxStreamNum)
				})
			})
		}
	})

	t.Run("legacy CancelWrite after clean FIN without drain tracking still emits RESET_STREAM while preserving FIN result", func(t *testing.T) {
		sender := &countingAckStreamSender{}
		fc := newTestStreamFlowControllerWithSendWindow(4, protocol.MaxByteCount)
		str := newStream(context.Background(), 4, sender, fc, false)

		_, err := str.Write([]byte("final"))
		require.NoError(t, err)
		require.NoError(t, str.Close())
		f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		f.Handler.OnAcked(f.Frame)

		// Without terminalAckTracked, explicit CancelWrite preserves HTTP/3 reset signaling.
		str.CancelWrite(90)
		require.Equal(t, 1, sender.controlCalls)
		rf, ok, _ := str.sendStr.getControlFrame(monotime.Now())
		require.True(t, ok)
		rf.Handler.OnAcked(rf.Frame)

		// First WaitFINAckedV1 still reports the earlier confirmed clean FIN.
		st, werr := str.WaitFINAckedV1(context.Background())
		require.Equal(t, StreamFINAckedV1, st)
		require.NoError(t, werr)
	})

	t.Run("post-shutdown FIN OnAcked does not flip late waiter from connection closed to fin_acked", func(t *testing.T) {
		str := newTestAckBidiStream(protocol.MaxByteCount, false)
		_, err := str.Write([]byte("in-flight"))
		require.NoError(t, err)
		require.NoError(t, str.Close())
		f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)

		connErr := errors.New("shutdown before ack")
		str.closeForShutdown(connErr)
		f.Handler.OnAcked(f.Frame)

		st, werr := str.WaitFINAckedV1(context.Background())
		require.Equal(t, StreamFINConnectionClosedV1, st)
		require.ErrorIs(t, werr, connErr)
	})

	t.Run("SetReliableBoundary still advances boundary after clean FIN ACK for legacy CancelWrite", func(t *testing.T) {
		str := newTestAckBidiStream(protocol.MaxByteCount, true)
		_, err := str.Write([]byte("prefix"))
		require.NoError(t, err)
		str.SetReliableBoundary()
		_, err = str.Write([]byte("suffix"))
		require.NoError(t, err)
		require.NoError(t, str.Close())
		f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		f.Handler.OnAcked(f.Frame)

		// Advancing reliable boundary on a live stream after FIN ACK must take effect for legacy CancelWrite.
		str.SetReliableBoundary()
		str.CancelWrite(61)
		rf, ok, _ := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		rsf := rf.Frame.(*wire.ResetStreamFrame)
		require.Equal(t, protocol.ByteCount(12), rsf.ReliableSize)
		require.Equal(t, protocol.ByteCount(12), rsf.FinalSize)

		// First WaitFINAckedV1 still reports the earlier confirmed clean FIN.
		st, werr := str.WaitFINAckedV1(context.Background())
		require.Equal(t, StreamFINAckedV1, st)
		require.NoError(t, werr)
	})

	t.Run("cancellation after claim waits for the pending FIN notification", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			str := newTestAckBidiStream(protocol.MaxByteCount, false)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan streamFINAckResult, 1)
			var callbackErr error
			var returnedEarly bool
			// Notifications run in registration order after both results have
			// been claimed. Hold the public notification behind this callback.
			streamack.NotifyTerminalAck(str, func(err error) {
				callbackErr = err
				cancel()
				synctest.Wait()
				returnedEarly = len(done) != 0
			})
			require.NoError(t, str.Close())
			f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, f.Frame)
			go func() {
				state, err := str.WaitFINAckedV1(ctx)
				done <- streamFINAckResult{state: state, err: err}
			}()
			synctest.Wait()
			f.Handler.OnAcked(f.Frame)
			synctest.Wait()
			require.ErrorIs(t, ctx.Err(), context.Canceled)
			require.NoError(t, callbackErr)
			require.False(t, returnedEarly, "the waiter returned before notification")
			require.NotEmpty(t, done, "the claimed FIN result was not delivered")
			got := <-done
			require.Equal(t, StreamFINAckedV1, got.state)
			require.NoError(t, got.err)
		})
	})

	partialReset := func(t *testing.T, sender streamSender) (*Stream, ackhandler.StreamFrame, ackhandler.Frame, ackhandler.StreamFrame) {
		t.Helper()
		fc := newTestStreamFlowControllerWithSendWindow(4, protocol.MaxByteCount)
		str := newStream(context.Background(), 4, sender, fc, true)
		_, err := str.Write([]byte("prefix"))
		require.NoError(t, err)
		fPrefix, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, fPrefix.Frame)

		str.SetReliableBoundary()
		_, err = str.Write([]byte("suffix"))
		require.NoError(t, err)
		fSuffix, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, fSuffix.Frame)

		// Leave the suffix in flight so the stream is still eligible for a replacement reset.
		str.CancelWrite(71)
		rfAt, ok, _ := str.getControlFrame(monotime.Now())
		require.True(t, ok)
		return str, fPrefix, rfAt, fSuffix
	}

	t.Run("expired wait leaves drain protection active before callback delivery", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			sender := &countingAckStreamSender{}
			str, prefix, reset, suffix := partialReset(t, sender)
			var callbacks []error
			streamack.NotifyTerminalAck(str, func(err error) { callbacks = append(callbacks, err) })
			expireFINWait(t, str)
			reset.Handler.OnAcked(reset.Frame)
			prefix.Handler.OnAcked(prefix.Frame)

			// Only the drain observer protects the acknowledged reset. The
			// suffix still prevents the callback from running.
			str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 4, ErrorCode: 72})
			_, queued, _ := str.getControlFrame(monotime.Now())
			require.False(t, queued)
			require.Equal(t, 1, sender.controlCalls)
			require.Empty(t, callbacks)
			suffix.Handler.OnLost(suffix.Frame)
			require.Equal(t, []error{nil}, callbacks)
		})
	})

	t.Run("expired wait preserves another waiter's claimed reset before delivery", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			str, prefix, reset, suffix := partialReset(t, noopAckStreamSender{})
			defer suffix.Handler.OnLost(suffix.Frame)
			gate, resume := context.WithCancel(context.Background())
			defer resume()
			defer str.closeForShutdown(errors.New("test finished"))
			ctx := pausedFINWaitContext{Context: context.Background(), resume: gate.Done()}
			done := make(chan streamFINAckResult, 1)
			go func() {
				state, err := str.WaitFINAckedV1(ctx)
				done <- streamFINAckResult{state: state, err: err}
			}()
			synctest.Wait()
			expireFINWait(t, str)
			// The gate must pause the caller after registration. Check that
			// premise before using a missing replacement as evidence.
			str.sendStr.mutex.Lock()
			pending := str.sendStr.ackState
			registered := pending != nil && len(pending.waiters) == 1 && pending.waiters[0].finAck
			str.sendStr.mutex.Unlock()
			require.True(t, registered, "surviving FIN waiter must be registered before feedback")
			reset.Handler.OnAcked(reset.Frame)
			prefix.Handler.OnAcked(prefix.Frame)
			synctest.Wait()
			require.Empty(t, done, "the surviving waiter must still be paused")
			str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 4, ErrorCode: 72})
			_, queued, _ := str.getControlFrame(monotime.Now())
			require.False(t, queued, "STOP_SENDING replaced an already claimed reset")
			resume()
			synctest.Wait()
			require.NotEmpty(t, done, "confirmed reset was not delivered")
			got := <-done
			require.Equal(t, StreamFINResetAckedV1, got.state)
			var se *StreamError
			require.ErrorAs(t, got.err, &se)
			require.Equal(t, StreamErrorCode(71), se.ErrorCode)
		})
	})

	t.Run("STOP_SENDING superseding acknowledged RESET_STREAM_AT waits for replacement RESET_STREAM ACK", func(t *testing.T) {
		for _, tc := range []struct {
			name                          string
			expire, prefixFirst, shutdown bool
		}{
			{name: "replacement_acked"},
			{name: "shutdown_before_replacement_ack", shutdown: true},
			{name: "expired_after_reset_ack", expire: true, shutdown: true},
			{name: "expired_after_prefix_ack", expire: true, prefixFirst: true, shutdown: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					str, fPrefix, rfAt, suffix := partialReset(t, noopAckStreamSender{})
					defer suffix.Handler.OnLost(suffix.Frame)
					ackReset := func() { rfAt.Handler.OnAcked(rfAt.Frame) }
					ackPrefix := func() { fPrefix.Handler.OnAcked(fPrefix.Frame) }
					first, last := ackReset, ackPrefix
					if tc.prefixFirst {
						first, last = ackPrefix, ackReset
					}
					first()
					if tc.expire {
						expireFINWait(t, str)
					}
					last()

					// With no confirmed waiter, STOP_SENDING still replaces the partial reset.
					str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 4, ErrorCode: 72})
					rfPlain, ok, _ := str.getControlFrame(monotime.Now())
					require.True(t, ok)
					replacement := rfPlain.Frame.(*wire.ResetStreamFrame)
					require.Zero(t, replacement.ReliableSize)
					require.Equal(t, StreamErrorCode(71), replacement.ErrorCode)
					require.Equal(t, protocol.ByteCount(12), replacement.FinalSize)

					type res struct {
						state StreamFINAckStateV1
						err   error
					}
					done := make(chan res, 1)
					go func() {
						st, werr := str.WaitFINAckedV1(context.Background())
						done <- res{state: st, err: werr}
					}()
					synctest.Wait()
					select {
					case got := <-done:
						t.Fatalf("unblocked before replacement RESET_STREAM was acknowledged: %+v", got)
					default:
					}

					if !tc.shutdown {
						rfPlain.Handler.OnAcked(rfPlain.Frame)
						got := <-done
						require.Equal(t, StreamFINResetAckedV1, got.state)
						var se *StreamError
						require.ErrorAs(t, got.err, &se)
						require.Equal(t, StreamErrorCode(71), se.ErrorCode)
					} else {
						connErr := errors.New("shutdown before replacement reset ack")
						str.closeForShutdown(connErr)
						got := <-done
						require.Equal(t, StreamFINConnectionClosedV1, got.state)
						require.ErrorIs(t, got.err, connErr)
					}
				})
			})
		}
	})

	t.Run("RESET_STREAM_AT boundary-crossing frame must be acknowledged before reset completion", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			str := newTestAckBidiStream(protocol.MaxByteCount, true)
			require.NoError(t, str.TryWriteAll([]byte("prefix")))
			str.SetReliableBoundary()
			require.NoError(t, str.TryWriteAll([]byte("suffix")))

			// Pop a single frame spanning [0, 12) across reliableOffset=6.
			fSpan, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, fSpan.Frame)
			require.Equal(t, protocol.ByteCount(0), fSpan.Frame.Offset)
			require.Equal(t, []byte("prefixsuffix"), fSpan.Frame.Data)

			type res struct {
				state StreamFINAckStateV1
				err   error
			}
			done := make(chan res, 1)
			go func() {
				st, werr := str.WaitFINAckedV1(context.Background())
				done <- res{state: st, err: werr}
			}()
			synctest.Wait()

			str.CancelWrite(66)
			rf, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok)
			rf.Handler.OnAcked(rf.Frame)
			synctest.Wait()
			select {
			case got := <-done:
				t.Fatalf("unblocked before boundary-crossing frame was acknowledged: %+v", got)
			default:
			}

			// Lose the spanning frame; OnLost truncates it to [0, 6) and queues retransmission.
			fSpan.Handler.OnLost(fSpan.Frame)
			synctest.Wait()
			select {
			case got := <-done:
				t.Fatalf("unblocked while truncated reliable prefix awaited retransmission: %+v", got)
			default:
			}

			fRetrans, _ := str.sendStr.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, fRetrans.Frame)
			require.Equal(t, []byte("prefix"), fRetrans.Frame.Data)
			fRetrans.Handler.OnAcked(fRetrans.Frame)

			got := <-done
			require.Equal(t, StreamFINResetAckedV1, got.state)
			var se *StreamError
			require.ErrorAs(t, got.err, &se)
			require.Equal(t, StreamErrorCode(66), se.ErrorCode)
		})
	})

	t.Run("acknowledged reset preserved across shutdown while queued and in-flight resets report shutdown", func(t *testing.T) {
		connErr := errors.New("parent shutdown")

		// 1. Acknowledged reset survives shutdown (receive half remains open).
		acked := newTestAckBidiStream(protocol.MaxByteCount, false)
		acked.CancelWrite(41)
		rf, ok, _ := acked.getControlFrame(monotime.Now())
		require.True(t, ok)
		rf.Handler.OnAcked(rf.Frame)
		acked.closeForShutdown(connErr)
		st, err := acked.WaitFINAckedV1(context.Background())
		require.Equal(t, StreamFINResetAckedV1, st)
		var se *StreamError
		require.ErrorAs(t, err, &se)
		require.Equal(t, StreamErrorCode(41), se.ErrorCode)

		// 2. Queued (unsent) reset reports connection closed at shutdown.
		queued := newTestAckBidiStream(protocol.MaxByteCount, false)
		queued.CancelWrite(42)
		queued.closeForShutdown(connErr)
		st, err = queued.WaitFINAckedV1(context.Background())
		require.Equal(t, StreamFINConnectionClosedV1, st)
		require.ErrorIs(t, err, connErr)

		// 3. In-flight (unacknowledged) reset reports connection closed at shutdown.
		inFlight := newTestAckBidiStream(protocol.MaxByteCount, false)
		inFlight.CancelWrite(43)
		rfInFlight, ok, _ := inFlight.getControlFrame(monotime.Now())
		require.True(t, ok)
		require.NotNil(t, rfInFlight.Frame)
		inFlight.closeForShutdown(connErr)
		st, err = inFlight.WaitFINAckedV1(context.Background())
		require.Equal(t, StreamFINConnectionClosedV1, st)
		require.ErrorIs(t, err, connErr)
	})

	t.Run("clean FIN survives late STOP_SENDING after first wait and CancelWrite after shutdown", func(t *testing.T) {
		sender := &countingAckStreamSender{}
		fc := newTestStreamFlowControllerWithSendWindow(4, protocol.MaxByteCount)
		str := newStream(context.Background(), 4, sender, fc, false)

		_, err := str.Write([]byte("final"))
		require.NoError(t, err)
		require.NoError(t, str.Close())
		f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
		require.NotNil(t, f.Frame)
		require.True(t, f.Frame.Fin)
		f.Handler.OnAcked(f.Frame)

		// First WaitFINAckedV1 sets terminalAckTracked; subsequent STOP_SENDING,
		// shutdown, and CancelWrite must keep reset queue empty and FIN confirmed.
		st, err := str.WaitFINAckedV1(context.Background())
		require.Equal(t, StreamFINAckedV1, st)
		require.NoError(t, err)

		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 4, ErrorCode: 91})
		require.Zero(t, sender.controlCalls)
		_, ok, _ := str.sendStr.getControlFrame(monotime.Now())
		require.False(t, ok)

		// C-011: Shutdown followed by CancelWrite and STOP_SENDING keeps reset queue empty and FIN confirmed.
		str.closeForShutdown(errors.New("shutdown after clean FIN"))
		str.CancelWrite(92)
		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 4, ErrorCode: 93})
		require.Zero(t, sender.controlCalls)
		require.Nil(t, str.sendStr.queuedResetStreamFrame)
		st, err = str.WaitFINAckedV1(context.Background())
		require.Equal(t, StreamFINAckedV1, st)
		require.NoError(t, err)
	})

	t.Run("0-RTT rejection preserves Err0RTTRejected at both wait timings and allows replacement stream", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m := newStreamsMap(
				context.Background(),
				noopAckStreamSender{},
				func(*blockedReport) {},
				func(protocol.StreamType, protocol.StreamNum) {},
				func(id protocol.StreamID) *streamFlowController {
					return newTestStreamFlowControllerWithSendWindow(id, protocol.MaxByteCount)
				},
				10,
				10,
				protocol.PerspectiveClient,
			)
			m.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: 10})

			strReg, err := m.OpenStream()
			require.NoError(t, err)
			_, err = strReg.Write([]byte("early-registered"))
			require.NoError(t, err)
			require.NoError(t, strReg.Close())

			strLate, err := m.OpenStream()
			require.NoError(t, err)
			_, err = strLate.Write([]byte("early-late"))
			require.NoError(t, err)
			require.NoError(t, strLate.Close())

			type res struct {
				state StreamFINAckStateV1
				err   error
			}
			regDone := make(chan res, 1)
			go func() {
				st, werr := strReg.WaitFINAckedV1(context.Background())
				regDone <- res{state: st, err: werr}
			}()
			synctest.Wait()

			m.ResetFor0RTT()

			gotReg := <-regDone
			require.Equal(t, StreamFINConnectionClosedV1, gotReg.state)
			require.ErrorIs(t, gotReg.err, Err0RTTRejected)

			stLate, errLate := strLate.WaitFINAckedV1(context.Background())
			require.Equal(t, StreamFINConnectionClosedV1, stLate)
			require.ErrorIs(t, errLate, Err0RTTRejected)

			// Replacement stream can be opened on the reset stream map (mirroring NextConnection).
			m.UseResetMaps()
			m.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: 10})
			replacement, err := m.OpenStream()
			require.NoError(t, err)
			require.NotNil(t, replacement)
		})
	})

	t.Run("context expiry and cancellation clean up waiter", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			str := newTestAckBidiStream(protocol.MaxByteCount, false)
			_, err := str.Write([]byte("terminal"))
			require.NoError(t, err)
			require.NoError(t, str.Close())

			canceledCtx, cancel := context.WithCancel(context.Background())
			cancel()
			state, err := str.WaitFINAckedV1(canceledCtx)
			require.Equal(t, StreamFINExpiredV1, state)
			require.ErrorIs(t, err, context.Canceled)

			ctx, cancelWait := context.WithCancel(context.Background())
			type res struct {
				state StreamFINAckStateV1
				err   error
			}
			done := make(chan res, 1)
			go func() {
				st, werr := str.WaitFINAckedV1(ctx)
				done <- res{state: st, err: werr}
			}()
			synctest.Wait()

			cancelWait()
			got := <-done
			require.Equal(t, StreamFINExpiredV1, got.state)
			require.ErrorIs(t, got.err, context.Canceled)

			str.sendStr.mutex.Lock()
			require.Nil(t, str.sendStr.ackState)
			str.sendStr.mutex.Unlock()

			// Both waits expired, so a late cancellation can still signal an error to the peer.
			f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			require.NotNil(t, f.Frame)
			require.True(t, f.Frame.Fin)
			f.Handler.OnAcked(f.Frame)
			str.CancelWrite(90)
			rf, ok, _ := str.getControlFrame(monotime.Now())
			require.True(t, ok, "expired waits suppressed RESET_STREAM")
			require.Equal(t, StreamErrorCode(90), rf.Frame.(*wire.ResetStreamFrame).ErrorCode)
			rf.Handler.OnAcked(rf.Frame)
			state, err = str.WaitFINAckedV1(context.Background())
			require.Equal(t, StreamFINAckedV1, state)
			require.NoError(t, err)
		})
	})

	t.Run("real loopback clean FIN ACK and STOP_SENDING reset classification", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		client, server := congestionControlPair(t, &Config{EnableDatagrams: true}, &Config{EnableDatagrams: true})

		// 1. Clean write + Close + WaitFINAckedV1 + SealAndDiscardUnsentDatagramsV1.
		cStream, err := client.OpenStreamSync(ctx)
		require.NoError(t, err)
		_, err = cStream.Write([]byte("hello-fin-ack"))
		require.NoError(t, err)
		client.SealAndDiscardUnsentDatagramsV1(nil)
		require.ErrorIs(t, client.SendDatagram([]byte("after-seal")), ErrDatagramAdmissionSealedV1)
		require.NoError(t, cStream.Close())

		sStream, err := server.AcceptStream(ctx)
		require.NoError(t, err)
		gotData, err := io.ReadAll(sStream)
		require.NoError(t, err)
		require.Equal(t, []byte("hello-fin-ack"), gotData)

		state, err := cStream.WaitFINAckedV1(ctx)
		require.Equal(t, StreamFINAckedV1, state)
		require.NoError(t, err)

		// 2. Peer STOP_SENDING before FIN produces StreamFINResetAckedV1.
		cStream2, err := client.OpenStreamSync(ctx)
		require.NoError(t, err)
		_, err = cStream2.Write([]byte("will-be-stopped"))
		require.NoError(t, err)
		sStream2, err := server.AcceptStream(ctx)
		require.NoError(t, err)
		sStream2.CancelRead(73)

		state2, err2 := cStream2.WaitFINAckedV1(ctx)
		require.Equal(t, StreamFINResetAckedV1, state2)
		var se *StreamError
		require.ErrorAs(t, err2, &se)
		require.True(t, se.Remote)
		require.Equal(t, StreamErrorCode(73), se.ErrorCode)
	})
}

func BenchmarkSendStreamWritePopAck(b *testing.B) {
	payload := make([]byte, 1024)
	b.Run("disabled", func(b *testing.B) {
		s := newTestAckSendStream(protocol.MaxByteCount, false)
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			if _, err := s.Write(payload); err != nil {
				b.Fatal(err)
			}
			f, _, _ := s.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			f.Handler.OnAcked(f.Frame)
		}
	})

	b.Run("stream_lifecycle_disabled", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			str := newTestAckBidiStream(protocol.MaxByteCount, false)
			if _, err := str.Write(payload); err != nil {
				b.Fatal(err)
			}
			if err := str.Close(); err != nil {
				b.Fatal(err)
			}
			f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			f.Handler.OnAcked(f.Frame)
		}
	})

	b.Run("stream_lifecycle_opted_in", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			str := newTestAckBidiStream(protocol.MaxByteCount, false)
			streamack.NotifyTerminalAck(str, func(error) {})
			if _, err := str.Write(payload); err != nil {
				b.Fatal(err)
			}
			if err := str.Close(); err != nil {
				b.Fatal(err)
			}
			f, _, _ := str.sendStr.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
			f.Handler.OnAcked(f.Frame)
		}
	})
}
