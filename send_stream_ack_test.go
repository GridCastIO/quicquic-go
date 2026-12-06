package quic

import (
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"unsafe"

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
	completed int
}

func (s *countingAckStreamSender) onStreamCompleted(protocol.StreamID) {
	s.completed++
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
	// Baseline before adding closedForShutdown (in existing bool padding) + ackState pointer was 232 B on 64-bit.
	if unsafe.Sizeof(uintptr(0)) == 8 {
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

		// Also verify when Close() ran before closeForShutdown (where shutdownErr remains nil).
		s2 := newTestAckSendStream(protocol.MaxByteCount, false)
		require.NoError(t, s2.Close())
		s2.closeForShutdown(connErr)
		require.Error(t, streamack.WaitWrittenAcked(context.Background(), s2))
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

		// Post-shutdown registration after Close() (when shutdownErr stays nil) must still return error.
		str2 := newTestAckBidiStream(protocol.MaxByteCount, false)
		require.NoError(t, str2.Close())
		str2.closeForShutdown(connErr)
		done2 := make(chan error, 1)
		streamack.NotifyTerminalAck(str2, func(err error) { done2 <- err })
		require.Error(t, <-done2)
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
