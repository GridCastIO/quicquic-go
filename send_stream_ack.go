package quic

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/streamack"
)

var errStreamClosedForShutdown = errors.New("quic: stream closed for shutdown")

func init() {
	streamack.Register(
		waitSendStreamWrittenAckedBridge,
		notifyStreamTerminalAckBridge,
		notifyStreamReceiveDoneBridge,
	)
}

func waitSendStreamWrittenAckedBridge(ctx context.Context, sendStream streamack.SendStream) error {
	s, ok := sendStream.(*SendStream)
	if !ok {
		panic(fmt.Sprintf("streamack: expected *quic.SendStream, got %T", sendStream))
	}
	return s.waitWrittenAcked(ctx)
}

func notifyStreamTerminalAckBridge(stream streamack.Stream, onDone func(error)) {
	s, ok := stream.(*Stream)
	if !ok {
		panic(fmt.Sprintf("streamack: expected *quic.Stream, got %T", stream))
	}
	s.sendStr.notifyTerminalAck(onDone)
}

func notifyStreamReceiveDoneBridge(stream streamack.Stream, onDone func(err error, abrupt bool)) {
	s, ok := stream.(*Stream)
	if !ok {
		panic(fmt.Sprintf("streamack: expected *quic.Stream, got %T", stream))
	}
	s.receiveStr.notifyReceiveDone(onDone)
}

func (s *ReceiveStream) receiveDoneErrLocked() error {
	if s.closeForShutdownErr != nil {
		return s.closeForShutdownErr
	}
	if s.cancelErr != nil {
		return s.cancelErr
	}
	if s.errorRead {
		return io.EOF
	}
	return errStreamClosedForShutdown
}

func (s *ReceiveStream) notifyReceiveDone(onDone func(err error, abrupt bool)) {
	s.mutex.Lock()
	if s.closeForShutdownErr != nil {
		err := s.closeForShutdownErr
		s.mutex.Unlock()
		onDone(err, true)
		return
	}
	if s.errorRead || s.cancelledLocally {
		err := s.receiveDoneErrLocked()
		s.mutex.Unlock()
		onDone(err, false)
		return
	}
	if prev := s.receiveDoneCallback; prev != nil {
		s.receiveDoneCallback = func(err error, abrupt bool) {
			prev(err, abrupt)
			onDone(err, abrupt)
		}
	} else {
		s.receiveDoneCallback = onDone
	}
	s.mutex.Unlock()
}

type sendStreamAckWaiter struct {
	terminal bool               // true: wait for FIN or terminal reset ACK; false: wait for offset ACK
	offset   protocol.ByteCount // used when !terminal
	ch       chan error         // used by waitWrittenAcked
	onDone   func(error)        // used by notifyTerminalAck
}

type sendStreamAckState struct {
	waiters []sendStreamAckWaiter
}

type ackWaiterNotification struct {
	ch     chan error
	onDone func(error)
	err    error
}

// writtenOffsetLocked returns the quiescent stream end offset of all bytes
// accepted by completed Write / TryWriteAll calls. Callers must invoke this
// when no Write is concurrently in progress (dataForWriting is excluded).
func (s *SendStream) writtenOffsetLocked() protocol.ByteCount {
	offset := s.writeOffset
	if s.nextFrame != nil {
		offset += s.nextFrame.DataLen()
	}
	return offset
}

func (s *SendStream) shutdownWaiterErrLocked() error {
	if s.shutdownErr != nil {
		return s.shutdownErr
	}
	if cause := context.Cause(s.ctx); cause != nil && cause != context.Canceled {
		return cause
	}
	return errStreamClosedForShutdown
}

// isOffsetAckedLocked reports whether every byte in [0, targetOffset) has been
// sent and transport-acknowledged. Requires s.closedForShutdown == false and
// s.resetErr == nil.
func (s *SendStream) isOffsetAckedLocked(targetOffset protocol.ByteCount) bool {
	return s.writeOffset >= targetOffset &&
		s.numOutstandingFrames == 0 &&
		len(s.retransmissionQueue) == 0
}

// isTerminalAckedLocked reports whether the send side has reached a terminal
// transport-acknowledged disposition (FIN acknowledged, or RESET_STREAM /
// RESET_STREAM_AT plus any required reliable prefix acknowledged).
// Requires s.closedForShutdown == false.
//
// Deliberately does NOT check len(s.dataForWriting) == 0: if a reset is
// acknowledged while a blocked Write goroutine still holds dataForWriting,
// write() clears dataForWriting upon resuming without notifying ACK waiters.
func (s *SendStream) isTerminalAckedLocked() bool {
	if s.queuedResetStreamFrame != nil || s.numOutstandingFrames > 0 || len(s.retransmissionQueue) > 0 {
		return false
	}
	if s.nextFrame != nil && s.nextFrame.DataLen() > 0 {
		return false
	}
	if s.resetErr != nil {
		return s.writeOffset >= s.reliableOffset()
	}
	return s.finSent
}

func (s *SendStream) evalAckWaiterLocked(w sendStreamAckWaiter) (ready bool, err error) {
	if s.closedForShutdown {
		return true, s.shutdownWaiterErrLocked()
	}
	if w.terminal {
		if s.isTerminalAckedLocked() {
			return true, nil
		}
		return false, nil
	}
	if s.resetErr != nil {
		return true, s.resetErr
	}
	if s.isOffsetAckedLocked(w.offset) {
		return true, nil
	}
	return false, nil
}

func (s *SendStream) takeSatisfiedAckWaitersLocked() []ackWaiterNotification {
	if s.ackState == nil || len(s.ackState.waiters) == 0 {
		return nil
	}
	var notifications []ackWaiterNotification
	remaining := s.ackState.waiters[:0]
	for _, w := range s.ackState.waiters {
		ready, err := s.evalAckWaiterLocked(w)
		if ready {
			notifications = append(notifications, ackWaiterNotification{
				ch:     w.ch,
				onDone: w.onDone,
				err:    err,
			})
		} else {
			remaining = append(remaining, w)
		}
	}
	if len(remaining) == 0 {
		s.ackState = nil
	} else {
		clear(s.ackState.waiters[len(remaining):])
		s.ackState.waiters = remaining
	}
	return notifications
}

func (s *SendStream) takeAllAckWaitersForShutdownLocked(err error) []ackWaiterNotification {
	if s.ackState == nil || len(s.ackState.waiters) == 0 {
		return nil
	}
	if err == nil {
		err = errStreamClosedForShutdown
	}
	notifications := make([]ackWaiterNotification, len(s.ackState.waiters))
	for i, w := range s.ackState.waiters {
		notifications[i] = ackWaiterNotification{
			ch:     w.ch,
			onDone: w.onDone,
			err:    err,
		}
	}
	s.ackState = nil
	return notifications
}

func notifyAckWaiters(notifications []ackWaiterNotification) {
	for _, n := range notifications {
		if n.ch != nil {
			n.ch <- n.err
		}
		if n.onDone != nil {
			n.onDone(n.err)
		}
	}
}

func (s *SendStream) addAckWaiterLocked(w sendStreamAckWaiter) {
	if s.ackState == nil {
		s.ackState = &sendStreamAckState{}
	}
	s.ackState.waiters = append(s.ackState.waiters, w)
}

func (s *SendStream) removeAckWaiter(ch chan error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.ackState == nil {
		return
	}
	for i, w := range s.ackState.waiters {
		if w.ch == ch {
			last := len(s.ackState.waiters) - 1
			s.ackState.waiters[i] = s.ackState.waiters[last]
			s.ackState.waiters[last] = sendStreamAckWaiter{}
			s.ackState.waiters = s.ackState.waiters[:last]
			if len(s.ackState.waiters) == 0 {
				s.ackState = nil
			}
			return
		}
	}
}

func (s *SendStream) waitWrittenAcked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mutex.Lock()
	w := sendStreamAckWaiter{
		offset: s.writtenOffsetLocked(),
	}
	if ready, err := s.evalAckWaiterLocked(w); ready {
		s.mutex.Unlock()
		return err
	}
	ch := make(chan error, 1)
	w.ch = ch
	s.addAckWaiterLocked(w)
	s.mutex.Unlock()
	streamack.NotifyWaitWrittenRegistered()

	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		s.removeAckWaiter(ch)
		return ctx.Err()
	}
}

func (s *SendStream) notifyTerminalAck(onDone func(error)) {
	s.mutex.Lock()
	s.terminalAckTracked = true
	w := sendStreamAckWaiter{
		terminal: true,
		onDone:   onDone,
	}
	if ready, err := s.evalAckWaiterLocked(w); ready {
		s.mutex.Unlock()
		onDone(err)
		return
	}
	s.addAckWaiterLocked(w)
	s.mutex.Unlock()
}
