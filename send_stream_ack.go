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

// StreamFINAckStateV1 classifies the terminal send-side disposition observed by
// [SendStream.WaitFINAckedV1] and [Stream.WaitFINAckedV1].
type StreamFINAckStateV1 uint8

const (
	// StreamFINAckedV1 reports that every written byte and the stream FIN were
	// acknowledged by the peer's QUIC transport without any stream reset.
	StreamFINAckedV1 StreamFINAckStateV1 = iota + 1
	// StreamFINResetAckedV1 reports that the send side terminated via stream
	// reset (local CancelWrite or peer STOP_SENDING) and RESET_STREAM /
	// RESET_STREAM_AT (plus any required reliable prefix) was acknowledged.
	// The returned error is the underlying *StreamError.
	StreamFINResetAckedV1
	// StreamFINConnectionClosedV1 reports that the parent connection shut down
	// before all written bytes and FIN (or a terminal reset) were acknowledged.
	StreamFINConnectionClosedV1
	// StreamFINExpiredV1 reports that the caller context expired or was
	// canceled before transport acknowledgement arrived. Peer receipt remains
	// uncertain.
	StreamFINExpiredV1
)

// String returns a stable label for s.
func (s StreamFINAckStateV1) String() string {
	switch s {
	case StreamFINAckedV1:
		return "fin_acked"
	case StreamFINResetAckedV1:
		return "reset_acked"
	case StreamFINConnectionClosedV1:
		return "connection_closed"
	case StreamFINExpiredV1:
		return "expired"
	default:
		return fmt.Sprintf("StreamFINAckStateV1(%d)", uint8(s))
	}
}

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

type streamFINAckResult struct {
	state StreamFINAckStateV1
	err   error
}

type sendStreamAckWaiter struct {
	terminal bool                    // true: wait for FIN or terminal reset ACK; false: wait for offset ACK
	finAck   bool                    // true: WaitFINAckedV1 waiter distinguishing FIN, reset, and shutdown
	offset   protocol.ByteCount      // used when !terminal && !finAck
	ch       chan error              // used by waitWrittenAcked
	finCh    chan streamFINAckResult // used by WaitFINAckedV1
	onDone   func(error)             // used by notifyTerminalAck
}

type sendStreamAckState struct {
	waiters []sendStreamAckWaiter
}

type ackWaiterNotification struct {
	ch     chan error
	finCh  chan streamFINAckResult
	onDone func(error)
	state  StreamFINAckStateV1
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

// isCleanFINAckedLocked reports whether every written byte and the stream FIN
// have been sent and transport-acknowledged without any stream reset.
// Because closeForShutdown never sets finSent or clears outstanding frames
// after Close, this stays true if shutdown follows an already-acknowledged FIN.
func (s *SendStream) isCleanFINAckedLocked() bool {
	return s.resetErr == nil &&
		s.finSent &&
		len(s.dataForWriting) == 0 &&
		s.queuedResetStreamFrame == nil &&
		s.numOutstandingFrames == 0 &&
		len(s.retransmissionQueue) == 0 &&
		(s.nextFrame == nil || s.nextFrame.DataLen() == 0)
}

func (s *SendStream) evalAckWaiterLocked(w sendStreamAckWaiter) (ready bool, state StreamFINAckStateV1, err error) {
	if w.finAck {
		if s.isCleanFINAckedLocked() {
			return true, StreamFINAckedV1, nil
		}
		if s.closedForShutdown {
			return true, StreamFINConnectionClosedV1, s.shutdownWaiterErrLocked()
		}
		if s.resetErr != nil && s.isTerminalAckedLocked() {
			return true, StreamFINResetAckedV1, s.resetErr
		}
		return false, 0, nil
	}
	if s.closedForShutdown {
		return true, 0, s.shutdownWaiterErrLocked()
	}
	if w.terminal {
		if s.isTerminalAckedLocked() {
			return true, 0, nil
		}
		return false, 0, nil
	}
	if s.resetErr != nil {
		return true, 0, s.resetErr
	}
	if s.isOffsetAckedLocked(w.offset) {
		return true, 0, nil
	}
	return false, 0, nil
}

func (s *SendStream) takeSatisfiedAckWaitersLocked() []ackWaiterNotification {
	if s.ackState == nil || len(s.ackState.waiters) == 0 {
		return nil
	}
	var notifications []ackWaiterNotification
	remaining := s.ackState.waiters[:0]
	for _, w := range s.ackState.waiters {
		ready, state, err := s.evalAckWaiterLocked(w)
		if ready {
			notifications = append(notifications, ackWaiterNotification{
				ch:     w.ch,
				finCh:  w.finCh,
				onDone: w.onDone,
				state:  state,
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
		var state StreamFINAckStateV1
		if w.finAck {
			state = StreamFINConnectionClosedV1
		}
		notifications[i] = ackWaiterNotification{
			ch:     w.ch,
			finCh:  w.finCh,
			onDone: w.onDone,
			state:  state,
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
		if n.finCh != nil {
			n.finCh <- streamFINAckResult{state: n.state, err: n.err}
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

func (s *SendStream) removeFINAckWaiter(finCh chan streamFINAckResult) bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.ackState == nil {
		return false
	}
	for i, w := range s.ackState.waiters {
		if w.finCh == finCh {
			last := len(s.ackState.waiters) - 1
			s.ackState.waiters[i] = s.ackState.waiters[last]
			s.ackState.waiters[last] = sendStreamAckWaiter{}
			s.ackState.waiters = s.ackState.waiters[:last]
			if len(s.ackState.waiters) == 0 {
				s.ackState = nil
			}
			return true
		}
	}
	return false
}

func (s *SendStream) waitWrittenAcked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mutex.Lock()
	w := sendStreamAckWaiter{
		offset: s.writtenOffsetLocked(),
	}
	if ready, _, err := s.evalAckWaiterLocked(w); ready {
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

// WaitFINAckedV1 waits until every written byte and the stream FIN are
// acknowledged by the peer's QUIC transport, a terminal reset is acknowledged,
// the connection shuts down, or ctx expires.
//
// Unlike internal terminal-drain tracking, WaitFINAckedV1 never classifies an
// acknowledged RESET_STREAM / RESET_STREAM_AT (such as after peer STOP_SENDING
// or local CancelWrite) as clean FIN delivery:
//   - [StreamFINAckedV1] (err == nil): all written bytes and FIN were
//     acknowledged without any stream reset.
//   - [StreamFINResetAckedV1] (err wraps *StreamError): the stream terminated
//     via reset and the reset frame (plus any required reliable prefix) was
//     acknowledged.
//   - [StreamFINConnectionClosedV1] (err != nil): the parent connection shut
//     down before FIN or reset acknowledgement completed.
//   - [StreamFINExpiredV1] (err == ctx.Err()): ctx expired or was canceled
//     before transport acknowledgement arrived; peer receipt remains uncertain.
//
// ctx must not be nil. An already-canceled ctx returns StreamFINExpiredV1
// immediately. Once called, an acknowledged FIN is irreversible against later
// local CancelWrite or peer STOP_SENDING.
func (s *SendStream) WaitFINAckedV1(ctx context.Context) (StreamFINAckStateV1, error) {
	if err := ctx.Err(); err != nil {
		return StreamFINExpiredV1, err
	}

	s.mutex.Lock()
	s.terminalAckTracked = true
	w := sendStreamAckWaiter{
		finAck: true,
	}
	if ready, state, err := s.evalAckWaiterLocked(w); ready {
		s.mutex.Unlock()
		return state, err
	}
	finCh := make(chan streamFINAckResult, 1)
	w.finCh = finCh
	s.addAckWaiterLocked(w)
	s.mutex.Unlock()

	select {
	case res := <-finCh:
		return res.state, res.err
	case <-ctx.Done():
		if !s.removeFINAckWaiter(finCh) {
			res := <-finCh
			return res.state, res.err
		}
		return StreamFINExpiredV1, ctx.Err()
	}
}

func (s *SendStream) notifyTerminalAck(onDone func(error)) {
	s.mutex.Lock()
	s.terminalAckTracked = true
	w := sendStreamAckWaiter{
		terminal: true,
		onDone:   onDone,
	}
	if ready, _, err := s.evalAckWaiterLocked(w); ready {
		s.mutex.Unlock()
		onDone(err)
		return
	}
	s.addAckWaiterLocked(w)
	s.mutex.Unlock()
}
