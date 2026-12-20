package quic

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

// A ReceiveStream is a unidirectional Receive Stream.
type ReceiveStream struct {
	mutex sync.Mutex

	streamID protocol.StreamID

	sender streamSender

	frameQueue               *frameSorter
	finalOffset              protocol.ByteCount
	receiveFinalSizeCallback func(int64)

	currentFrame       []byte
	currentFrameDone   func()
	readPosInFrame     int
	currentFrameIsLast bool // is the currentFrame the last frame on this stream

	queuedStopSending   bool
	queuedMaxStreamData bool

	// Set once we read the io.EOF or the cancellation error.
	// Note that for local cancellations, this doesn't necessarily mean that we know the final offset yet.
	errorRead           bool
	completed           bool // set once we've called streamSender.onStreamCompleted
	cancelledRemotely   bool
	cancelledLocally    bool
	drainAfterShutdown  bool
	cancelErr           *StreamError
	closeForShutdownErr error

	readPos      protocol.ByteCount
	reliableSize protocol.ByteCount

	readChan chan struct{}
	readOnce chan struct{} // cap: 1, to protect against concurrent use of Read
	deadline monotime.Time

	flowController *streamFlowController

	// receivePhase is the connection's receive epoch, installed at creation;
	// nil unless the connection has one. It is read only on the connection
	// loop, when frames are admitted.
	receivePhase *receivePhase

	// receiveDoneCallback is lazily installed only when an HTTP/3 handler takes
	// over a stream on an opted-in connection so raw QUICStream() EOF/CancelRead
	// still releases server stream tracking.
	receiveDoneCallback func(err error, abrupt bool)
}

var (
	_ streamControlFrameGetter  = &ReceiveStream{}
	_ receiveStreamFrameHandler = &ReceiveStream{}
)

func newReceiveStream(
	streamID protocol.StreamID,
	sender streamSender,
	flowController *streamFlowController,
) *ReceiveStream {
	return &ReceiveStream{
		streamID:       streamID,
		sender:         sender,
		flowController: flowController,
		frameQueue:     newFrameSorter(),
		readChan:       make(chan struct{}, 1),
		readOnce:       make(chan struct{}, 1),
		finalOffset:    protocol.InvalidByteCount,
	}
}

// gateReceivePhase installs the connection's receive epoch before the stream
// receives a frame.
func (s *ReceiveStream) gateReceivePhase(p *receivePhase) {
	s.receivePhase = p
}

// StreamID returns the stream ID.
func (s *ReceiveStream) StreamID() StreamID {
	return s.streamID
}

func (s *ReceiveStream) hasFinalOffset() bool {
	return s.finalOffset != protocol.InvalidByteCount
}

// SetReceiveFinalSizeCallback sets a callback that is called when the receive stream's final size is known.
// The final size is learned from a FIN or RESET_STREAM frame.
// Most applications don't need this. It is mainly useful for protocol layers
// that need exact stream final sizes, such as WebTransport flow control accounting.
// If the final size is already known, the callback is called before this method returns.
// When the final size is learned later, the callback is called from the connection's event loop and must not block.
// The callback is not called if the connection is closed before the final size is known.
// Setting a nil callback removes it if the final size is not yet known.
func (s *ReceiveStream) SetReceiveFinalSizeCallback(callback func(int64)) {
	s.mutex.Lock()
	hasFinal := s.hasFinalOffset()
	size := s.finalOffset

	// final size is already known
	if hasFinal {
		s.mutex.Unlock()
		if callback != nil {
			callback(int64(size))
		}
		return
	}

	if s.closeForShutdownErr != nil {
		s.mutex.Unlock()
		return
	}
	s.receiveFinalSizeCallback = callback
	s.mutex.Unlock()
}

// Read reads data from the stream.
// Read can be made to time out using [ReceiveStream.SetReadDeadline].
// If the stream was canceled, the error is a [StreamError].
// If the peer closes the connection with a remote [ApplicationError] or a remote
// [TransportError] with [NoError] after the stream has already received all bytes
// contiguously through FIN (and was opened or accepted before closure), Read
// drains the remaining buffered bytes until returning [io.EOF]. Local closures,
// other transport errors, incomplete streams, and RESET_STREAM_AT streams with
// an unread reliable prefix discard buffered storage and return the
// connection-close error immediately; an already-effective remote reset
// (including plain RESET_STREAM) preserves its remote [StreamError].
func (s *ReceiveStream) Read(p []byte) (int, error) {
	return s.read(p, nil)
}

// ReadReceivePhaseV1 reads data like [ReceiveStream.Read] and returns the
// receive phase of the bytes read: 0 for the closed phase and 1 once
// [Conn.OpenReceivePhaseV1] opened it. A byte's phase is fixed when the
// connection first admits it, even if it is retransmitted, reordered or
// buffered for reading later. One call never returns bytes of two phases; it
// stops at a phase boundary, and the next call continues there. No byte is
// skipped. The phase is meaningful only when bytes are returned.
//
// It fails without reading for a stream of a connection without a
// configured receive phase.
func (s *ReceiveStream) ReadReceivePhaseV1(p []byte) (int, uint64, error) {
	if s.receivePhase == nil {
		return 0, 0, errNoReceivePhase
	}
	var phase uint64
	n, err := s.read(p, &phase)
	return n, phase, err
}

// read reports the phase of the bytes read in phase if it is not nil.
func (s *ReceiveStream) read(p []byte, phase *uint64) (int, error) {
	// Concurrent use of Read is not permitted (and doesn't make any sense),
	// but sometimes people do it anyway.
	// Make sure that we only execute one call at any given time to avoid hard to debug failures.
	s.readOnce <- struct{}{}
	defer func() { <-s.readOnce }()

	s.mutex.Lock()
	queuedStreamWindowUpdate, queuedConnWindowUpdate, n, err := s.readImpl(p, phase)
	completed := s.isNewlyCompleted()
	var receiveDoneCB func(error, bool)
	var receiveDoneErr error
	if s.receiveDoneCallback != nil && s.errorRead {
		receiveDoneCB = s.receiveDoneCallback
		s.receiveDoneCallback = nil
		receiveDoneErr = err
	}
	s.mutex.Unlock()

	if receiveDoneCB != nil {
		receiveDoneCB(receiveDoneErr, false)
	}
	if completed {
		s.sender.onStreamCompleted(s.streamID)
	}
	if queuedStreamWindowUpdate {
		s.sender.onHasStreamControlFrame(s.streamID, s)
	}
	if queuedConnWindowUpdate {
		s.sender.onHasConnectionData()
	}
	return n, err
}

func (s *ReceiveStream) isNewlyCompleted() bool {
	if s.completed || s.closeForShutdownErr != nil {
		return false
	}
	// We need to know the final offset (either via FIN or RESET_STREAM) for flow control accounting.
	if !s.hasFinalOffset() {
		return false
	}
	// We're done with the stream if it was cancelled locally...
	if s.cancelledLocally {
		s.completed = true
		return true
	}
	// ... or if the error (either io.EOF or the reset error) was read
	if s.errorRead {
		s.completed = true
		return true
	}
	return false
}

// readImpl stops at a receive-phase boundary if phase is not nil, and sets it
// to the phase of the bytes read.
func (s *ReceiveStream) readImpl(p []byte, phase *uint64) (hasStreamWindowUpdate bool, hasConnWindowUpdate bool, _ int, _ error) {
	defer s.retireReadStorage()
	if s.currentFrameIsLast && s.currentFrame == nil {
		s.errorRead = true
		return false, false, 0, io.EOF
	}
	if s.cancelledLocally || s.isRemoteCancellationEffective() {
		s.errorRead = true
		return false, false, 0, s.cancelErr
	}
	if s.isAbruptlyShutdown() {
		return false, false, 0, s.closeForShutdownErr
	}

	var bytesRead int
	var deadlineTimer *time.Timer
	for bytesRead < len(p) {
		if s.currentFrame == nil || s.readPosInFrame >= len(s.currentFrame) {
			s.dequeueNextFrame()
		}
		if s.currentFrame == nil && bytesRead > 0 {
			if s.drainAfterShutdown {
				return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, nil
			}
			return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, s.closeForShutdownErr
		}

		for {
			// Stop waiting on errors
			if s.cancelledLocally || s.isRemoteCancellationEffective() {
				s.errorRead = true
				return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, s.cancelErr
			}
			if s.isAbruptlyShutdown() {
				return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, s.closeForShutdownErr
			}

			deadline := s.deadline
			if !deadline.IsZero() && !monotime.Now().Before(deadline) {
				return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, errDeadline
			}

			if s.currentFrame != nil || s.currentFrameIsLast {
				break
			}

			s.mutex.Unlock()
			if deadline.IsZero() {
				<-s.readChan
			} else {
				if deadlineTimer == nil {
					deadlineTimer = time.NewTimer(monotime.Until(deadline))
					defer deadlineTimer.Stop()
				} else {
					deadlineTimer.Reset(monotime.Until(deadline))
				}
				select {
				case <-s.readChan:
				case <-deadlineTimer.C:
				}
			}
			s.mutex.Lock()
			s.dequeueNextFrame()
		}

		if bytesRead > len(p) {
			return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, fmt.Errorf("BUG: bytesRead (%d) > len(p) (%d) in stream.Read", bytesRead, len(p))
		}
		if s.readPosInFrame > len(s.currentFrame) {
			return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, fmt.Errorf("BUG: readPosInFrame (%d) > frame.DataLen (%d) in stream.Read", s.readPosInFrame, len(s.currentFrame))
		}
		available := s.currentFrame[s.readPosInFrame:]
		if phase != nil && len(available) > 0 {
			bytePhase, next := s.frameQueue.phaseAt(s.readPos)
			if bytesRead == 0 {
				*phase = bytePhase
			} else if bytePhase != *phase {
				return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, nil
			}
			if limit := next - s.readPos; limit < protocol.ByteCount(len(available)) {
				available = available[:limit]
			}
		}
		m := copy(p[bytesRead:], available)

		// when a RESET_STREAM was received, the flow controller was already
		// informed about the final offset for this stream; once closed for shutdown,
		// the connection cannot send window updates anymore.
		if !s.isRemoteCancellationEffective() && s.closeForShutdownErr == nil {
			hasStream, hasConn := s.flowController.AddBytesRead(protocol.ByteCount(m))
			if hasStream {
				s.queuedMaxStreamData = true
				hasStreamWindowUpdate = true
			}
			if hasConn {
				hasConnWindowUpdate = true
			}
		}

		s.readPosInFrame += m
		s.readPos += protocol.ByteCount(m)
		bytesRead += m

		if s.isRemoteCancellationEffective() {
			s.flowController.Abandon()
		}

		if s.readPosInFrame >= len(s.currentFrame) {
			s.releaseCurrentFrame()
			if s.currentFrameIsLast {
				s.errorRead = true
				return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, io.EOF
			}
		}
	}
	if s.isRemoteCancellationEffective() {
		s.errorRead = true
		return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, s.cancelErr
	}
	return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, nil
}

// isRemoteCancellationEffective returns whether the stream was cancelled remotely
// and all reliable data has been read.
func (s *ReceiveStream) isRemoteCancellationEffective() bool {
	return s.cancelledRemotely && s.readPos >= s.reliableSize
}

// Peek fills b with stream data, without consuming the stream data.
// It blocks until len(b) bytes are available, or an error occurs.
// It respects the stream deadline set by [ReceiveStream.SetReadDeadline].
// If the stream ends before len(b) bytes are available,
// it returns the number of bytes peeked along with [io.EOF].
// Like [ReceiveStream.Read], Peek drains buffered data from a complete stream
// (all bytes through FIN received) after a qualifying remote connection close.
func (s *ReceiveStream) Peek(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}

	// prevent concurrent use with Read
	s.readOnce <- struct{}{}
	defer func() { <-s.readOnce }()

	return s.peekImpl(b)
}

func (s *ReceiveStream) peekImpl(b []byte) (int, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	var deadlineTimer *time.Timer

	for {
		if s.currentFrameIsLast && s.currentFrame == nil {
			return 0, io.EOF
		}
		if s.cancelledLocally || s.isRemoteCancellationEffective() {
			return 0, s.cancelErr
		}
		if s.isAbruptlyShutdown() {
			return 0, s.closeForShutdownErr
		}

		deadline := s.deadline
		if !deadline.IsZero() && !monotime.Now().Before(deadline) {
			return 0, errDeadline
		}

		if s.currentFrame == nil || s.readPosInFrame >= len(s.currentFrame) {
			s.dequeueNextFrame()
		}

		if s.currentFrame != nil && s.readPosInFrame < len(s.currentFrame) {
			availableInCurrentFrame := len(s.currentFrame) - s.readPosInFrame

			if availableInCurrentFrame >= len(b) {
				copy(b, s.currentFrame[s.readPosInFrame:])
				return len(b), nil
			}

			offset := s.readPos + protocol.ByteCount(availableInCurrentFrame)
			// First peek, then copy.
			// This avoids copying data if there's not enough data in the queue.
			if err := s.frameQueue.Peek(offset, b[availableInCurrentFrame:]); err == nil {
				copy(b[:availableInCurrentFrame], s.currentFrame[s.readPosInFrame:])
				return len(b), nil
			}

			if s.currentFrameIsLast {
				copy(b[:availableInCurrentFrame], s.currentFrame[s.readPosInFrame:])
				return availableInCurrentFrame, io.EOF
			}

			// If the stream was remotely cancelled and the request extends beyond the reliable size,
			// return the data available with the cancel error (once it's all received).
			if s.cancelledRemotely && s.readPos+protocol.ByteCount(len(b)) > s.reliableSize {
				total := int(s.reliableSize - s.readPos)
				needed := total - availableInCurrentFrame
				// only return once all available data is contiguous
				if needed <= 0 || s.frameQueue.Peek(offset, b[availableInCurrentFrame:total]) == nil {
					copy(b[:availableInCurrentFrame], s.currentFrame[s.readPosInFrame:])
					return total, s.cancelErr
				}
			}

			// If the request extends beyond the stream's final offset,
			// return the data available with EOF (once it's all received).
			if s.hasFinalOffset() && s.readPos+protocol.ByteCount(len(b)) > s.finalOffset {
				total := int(s.finalOffset - s.readPos)
				needed := total - availableInCurrentFrame
				// only return once all available data is contiguous
				if needed <= 0 || s.frameQueue.Peek(offset, b[availableInCurrentFrame:total]) == nil {
					copy(b[:availableInCurrentFrame], s.currentFrame[s.readPosInFrame:])
					return total, io.EOF
				}
			}
		}

		if s.currentFrameIsLast || (s.hasFinalOffset() && s.readPos >= s.finalOffset) {
			return 0, io.EOF
		}

		s.mutex.Unlock()
		if deadline.IsZero() {
			<-s.readChan
		} else {
			if deadlineTimer == nil {
				deadlineTimer = time.NewTimer(monotime.Until(deadline))
				defer deadlineTimer.Stop()
			} else {
				deadlineTimer.Reset(monotime.Until(deadline))
			}
			select {
			case <-s.readChan:
			case <-deadlineTimer.C:
			}
		}
		s.mutex.Lock()
		if s.currentFrame == nil || s.readPosInFrame >= len(s.currentFrame) {
			s.dequeueNextFrame()
		}
	}
}

// releaseCurrentFrame takes the callback before returning its storage.
// The caller holds the stream mutex and owns the final-frame state.
func (s *ReceiveStream) releaseCurrentFrame() {
	done := s.currentFrameDone
	s.currentFrameDone = nil
	s.currentFrame = nil
	s.readPosInFrame = 0
	if done != nil {
		done()
	}
}

func (s *ReceiveStream) isAbruptlyShutdown() bool {
	return s.closeForShutdownErr != nil && !s.drainAfterShutdown
}

// readStorageIsTerminal uses the existing read state to seal storage admission.
func (s *ReceiveStream) readStorageIsTerminal() bool {
	return s.cancelledLocally ||
		s.isAbruptlyShutdown() ||
		s.isRemoteCancellationEffective() ||
		(s.currentFrameIsLast && s.currentFrame == nil)
}

func (s *ReceiveStream) retireReadStorage() {
	if !s.readStorageIsTerminal() {
		return
	}
	// Only a consumed final frame establishes the sticky EOF predicate.
	// Discarding an unread FIN must leave the cancellation/shutdown error visible.
	eof := s.currentFrameIsLast && s.currentFrame == nil
	s.releaseCurrentFrame()
	s.currentFrameIsLast = eof
	s.frameQueue.discard()
}

func (s *ReceiveStream) dequeueNextFrame() {
	if s.readStorageIsTerminal() && !s.frameQueue.HasMoreData() {
		return
	}
	var offset protocol.ByteCount
	s.releaseCurrentFrame()
	offset, s.currentFrame, s.currentFrameDone = s.frameQueue.Pop()
	s.currentFrameIsLast = s.hasFinalOffset() && offset+protocol.ByteCount(len(s.currentFrame)) >= s.finalOffset && !s.cancelledRemotely
	s.readPosInFrame = 0
}

// CancelRead aborts receiving on this stream.
// It instructs the peer to stop transmitting stream data.
// [ReceiveStream.Read] will unblock immediately, and future calls to it will fail.
// When called on a complete stream still draining buffered data after a qualifying
// remote connection close, CancelRead immediately discards the remaining buffered
// storage and causes future reads to return a local [StreamError] without sending
// a STOP_SENDING frame.
// When called multiple times or after [ReceiveStream.Read] returns [io.EOF], it is a no-op.
func (s *ReceiveStream) CancelRead(errorCode StreamErrorCode) {
	s.mutex.Lock()
	queuedNewControlFrame := s.cancelReadImpl(errorCode)
	completed := s.isNewlyCompleted()
	var receiveDoneCB func(error, bool)
	var receiveDoneErr error
	if s.receiveDoneCallback != nil && s.cancelledLocally {
		receiveDoneCB = s.receiveDoneCallback
		s.receiveDoneCallback = nil
		receiveDoneErr = s.receiveDoneErrLocked()
	}
	s.mutex.Unlock()

	if receiveDoneCB != nil {
		receiveDoneCB(receiveDoneErr, false)
	}
	if queuedNewControlFrame {
		s.sender.onHasStreamControlFrame(s.streamID, s)
	}
	if completed {
		s.flowController.Abandon()
		s.sender.onStreamCompleted(s.streamID)
	}
}

func (s *ReceiveStream) cancelReadImpl(errorCode qerr.StreamErrorCode) (queuedNewControlFrame bool) {
	if s.cancelledLocally { // duplicate call to CancelRead
		return false
	}
	if s.closeForShutdownErr != nil {
		if !s.drainAfterShutdown || s.errorRead || (s.currentFrameIsLast && s.currentFrame == nil) {
			return false
		}
		s.cancelledLocally = true
		s.drainAfterShutdown = false
		s.cancelErr = &StreamError{StreamID: s.streamID, ErrorCode: errorCode, Remote: false}
		s.retireReadStorage()
		s.signalRead()
		return false
	}
	s.cancelledLocally = true
	s.retireReadStorage()
	// A partial remote reset can leave readers waiting for reliable bytes.
	s.signalRead()
	if s.errorRead || s.cancelledRemotely {
		return false
	}
	s.queuedStopSending = true
	s.cancelErr = &StreamError{StreamID: s.streamID, ErrorCode: errorCode, Remote: false}
	return true
}

func (s *ReceiveStream) handleStreamFrame(frame *wire.StreamFrame, now monotime.Time) error {
	s.mutex.Lock()
	err := s.handleStreamFrameImpl(frame, now)
	completed := s.isNewlyCompleted()
	size, callback := s.takeReceiveFinalSizeCallback()
	s.mutex.Unlock()

	if completed {
		s.flowController.Abandon()
		s.sender.onStreamCompleted(s.streamID)
	}
	if callback != nil {
		callback(size)
	}
	return err
}

// handleStreamFrameImpl consumes frame, transferring accepted data to the sorter.
func (s *ReceiveStream) handleStreamFrameImpl(frame *wire.StreamFrame, now monotime.Time) error {
	if s.closeForShutdownErr != nil {
		frame.PutBack()
		return nil
	}
	maxOffset := frame.Offset + frame.DataLen()
	if err := s.flowController.UpdateHighestReceived(maxOffset, frame.Fin, now); err != nil {
		frame.PutBack()
		return err
	}
	if frame.Fin {
		s.finalOffset = maxOffset
	}
	if s.readStorageIsTerminal() {
		frame.PutBack()
		return nil
	}
	if s.receivePhase != nil && s.receivePhase.admitsApplication() {
		s.frameQueue.openPhase()
	}
	if err := s.frameQueue.Push(frame.Data, frame.Offset, frame.PutBack); err != nil {
		return err
	}
	s.signalRead()
	return nil
}

func (s *ReceiveStream) handleResetStreamFrame(frame *wire.ResetStreamFrame, now monotime.Time) error {
	s.mutex.Lock()
	err := s.handleResetStreamFrameImpl(frame, now)
	completed := s.isNewlyCompleted()
	size, callback := s.takeReceiveFinalSizeCallback()
	s.mutex.Unlock()

	if completed {
		s.sender.onStreamCompleted(s.streamID)
	}
	if callback != nil {
		callback(size)
	}
	return err
}

func (s *ReceiveStream) handleResetStreamFrameImpl(frame *wire.ResetStreamFrame, now monotime.Time) error {
	defer s.retireReadStorage()
	if s.closeForShutdownErr != nil {
		return nil
	}
	if err := s.flowController.UpdateHighestReceived(frame.FinalSize, true, now); err != nil {
		return err
	}
	s.finalOffset = frame.FinalSize

	// senders are allowed to reduce the reliable size, but frames might have been reordered
	reliableSizeReduced := frame.ReliableSize < s.reliableSize
	if (!s.cancelledRemotely && s.reliableSize == 0) || reliableSizeReduced {
		s.reliableSize = frame.ReliableSize
	}
	if s.readPos >= s.reliableSize {
		// calling Abandon multiple times is a no-op
		s.flowController.Abandon()
	}
	// A reduction can make the reset effective or shorten a waiting Peek.
	// Wake at this transition: terminal storage admission rejects later data.
	if s.cancelledRemotely {
		if reliableSizeReduced {
			s.signalRead()
		}
		return nil
	}
	s.cancelledRemotely = true

	// don't save the error if the RESET_STREAM frames was received after CancelRead was called
	if s.cancelledLocally {
		return nil
	}
	s.cancelErr = &StreamError{StreamID: s.streamID, ErrorCode: frame.ErrorCode, Remote: true}
	s.signalRead()
	return nil
}

func (s *ReceiveStream) takeReceiveFinalSizeCallback() (int64, func(int64)) {
	if !s.hasFinalOffset() {
		return 0, nil
	}
	callback := s.receiveFinalSizeCallback
	s.receiveFinalSizeCallback = nil
	return int64(s.finalOffset), callback
}

func (s *ReceiveStream) popControlFrame(now monotime.Time, remaining protocol.ByteCount, _ protocol.Version) (_ ackhandler.Frame, ok, hasMore bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.closeForShutdownErr != nil {
		return ackhandler.Frame{}, false, false
	}
	// Don't send STOP_SENDING once the peer reset the stream and doesn't have to deliver any more data.
	// A FIN, or a RESET_STREAM_AT with unread reliable data, is not enough.
	if s.isRemoteCancellationEffective() {
		s.queuedStopSending = false
	}
	// The peer doesn't need more flow control credit once it sent the final size, or after CancelRead.
	if s.hasFinalOffset() || s.cancelledLocally {
		s.queuedMaxStreamData = false
	}
	if !s.queuedStopSending && !s.queuedMaxStreamData {
		return ackhandler.Frame{}, false, false
	}
	if remaining <= maxOrdinaryStreamControlFrameSize {
		return ackhandler.Frame{}, false, true
	}
	if s.queuedStopSending {
		s.queuedStopSending = false
		return ackhandler.Frame{
			Frame:   &wire.StopSendingFrame{StreamID: s.streamID, ErrorCode: s.cancelErr.ErrorCode},
			Handler: (*receiveStreamStopSendingHandler)(s),
		}, true, s.queuedMaxStreamData
	}

	s.queuedMaxStreamData = false
	offset := s.flowController.GetWindowUpdate(now)
	if offset == 0 { // retransmission of a lost MAX_STREAM_DATA frame
		offset = s.flowController.ReceiveWindow()
	}
	return ackhandler.Frame{
		Frame:   &wire.MaxStreamDataFrame{StreamID: s.streamID, MaximumStreamData: offset},
		Handler: (*receiveStreamMaxStreamDataHandler)(s),
	}, true, false
}

// SetReadDeadline sets the deadline for future [ReceiveStream.Read] calls and
// any currently blocked call.
// A zero value for t means [ReceiveStream.Read] will not time out.
func (s *ReceiveStream) SetReadDeadline(t time.Time) error {
	s.mutex.Lock()
	s.deadline = monotime.FromTime(t)
	s.mutex.Unlock()
	s.signalRead()
	return nil
}

func canDrainCompleteReceiveStreamOnShutdown(err error) bool {
	if appErr, ok := errors.AsType[*qerr.ApplicationError](err); ok {
		return appErr.Remote
	}
	if transportErr, ok := errors.AsType[*qerr.TransportError](err); ok {
		return transportErr.Remote && transportErr.ErrorCode == qerr.NoError
	}
	return false
}

func (s *ReceiveStream) canDrainCompleteLocked() bool {
	if s.cancelledLocally || s.cancelledRemotely {
		return false
	}
	if s.currentFrameIsLast && s.currentFrame == nil {
		return false
	}
	if !s.hasFinalOffset() {
		return false
	}
	return s.frameQueue.hasAllBytesUpTo(s.finalOffset)
}

// closeForShutdown closes a stream when the connection shuts down.
// For an opened or accepted stream that has already received all bytes through FIN
// (Data Recvd), a remote ApplicationError or remote TransportError(NoError) lets
// the application drain the buffered data to io.EOF instead of discarding it.
// The peer will NOT be informed about this: the stream is closed without sending a FIN or RESET.
func (s *ReceiveStream) closeForShutdown(err error) {
	s.closeForShutdownImpl(err, true)
}

// closeUnacceptedForShutdown abruptly closes an unaccepted incoming stream on
// connection shutdown and immediately retires any buffered storage.
func (s *ReceiveStream) closeUnacceptedForShutdown(err error) {
	s.closeForShutdownImpl(err, false)
}

func (s *ReceiveStream) closeForShutdownImpl(err error, allowDrain bool) {
	s.mutex.Lock()
	receiveDoneCB, changed := s.closeForShutdownLocked(err, allowDrain)
	s.mutex.Unlock()
	if !changed {
		return
	}
	if receiveDoneCB != nil {
		receiveDoneCB(err, true)
	}
	s.signalRead()
}

func (s *ReceiveStream) closeForShutdownLocked(err error, allowDrain bool) (func(error, bool), bool) {
	if s.closeForShutdownErr != nil {
		return nil, false
	}
	s.closeForShutdownErr = err
	s.queuedStopSending = false
	s.queuedMaxStreamData = false
	s.drainAfterShutdown = allowDrain &&
		canDrainCompleteReceiveStreamOnShutdown(err) &&
		s.canDrainCompleteLocked()
	if !s.drainAfterShutdown {
		s.retireReadStorage()
	}
	s.receiveFinalSizeCallback = nil
	receiveDoneCB := s.receiveDoneCallback
	s.receiveDoneCallback = nil
	return receiveDoneCB, true
}

// signalRead performs a non-blocking send on the readChan
func (s *ReceiveStream) signalRead() {
	select {
	case s.readChan <- struct{}{}:
	default:
	}
}

type receiveStreamStopSendingHandler ReceiveStream

var _ ackhandler.FrameHandler = &receiveStreamStopSendingHandler{}

func (s *receiveStreamStopSendingHandler) OnAcked(wire.Frame) {}

func (s *receiveStreamStopSendingHandler) OnLost(wire.Frame) {
	s.mutex.Lock()
	if s.closeForShutdownErr != nil || (*ReceiveStream)(s).isRemoteCancellationEffective() {
		s.mutex.Unlock()
		return
	}
	s.queuedStopSending = true
	s.mutex.Unlock()
	s.sender.onHasStreamControlFrame(s.streamID, (*ReceiveStream)(s))
}

type receiveStreamMaxStreamDataHandler ReceiveStream

var _ ackhandler.FrameHandler = &receiveStreamMaxStreamDataHandler{}

func (s *receiveStreamMaxStreamDataHandler) OnAcked(wire.Frame) {}

// OnLost queues the frame again, unless it was superseded by a newer limit or is no longer needed.
func (s *receiveStreamMaxStreamDataHandler) OnLost(f wire.Frame) {
	s.mutex.Lock()
	if s.closeForShutdownErr != nil ||
		(*ReceiveStream)(s).hasFinalOffset() ||
		s.cancelledLocally ||
		f.(*wire.MaxStreamDataFrame).MaximumStreamData != s.flowController.ReceiveWindow() {
		s.mutex.Unlock()
		return
	}
	s.queuedMaxStreamData = true
	s.mutex.Unlock()
	s.sender.onHasStreamControlFrame(s.streamID, (*ReceiveStream)(s))
}
