package quic

import (
	"slices"
	"sync"
	"sync/atomic"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils/minheap"
	"github.com/GridCastIO/quicquic-go/internal/utils/ringbuffer"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/quicvarint"
)

const (
	maxPathResponses = 256
	maxControlFrames = 16 << 10

	// Type, stream ID and stream data limit, each encoded in one byte.
	minStreamDataBlockedFrameSize = 3
)

// Ordinary stream controls fit in one type byte and three varints.
// RESET_STREAM_AT has a fourth varint and checks its exact size before dequeue.
const maxOrdinaryStreamControlFrameSize = 1 + 3*8

type streamFrameGetter interface {
	blockedHandler() ackhandler.FrameHandler
	isClosedForShutdown() bool
	priority() (urgency int8, incremental bool, generation uint32)
	popStreamFrame(protocol.ByteCount, protocol.Version) (_ ackhandler.StreamFrame, _ *wire.StreamDataBlockedFrame, hasMoreData bool)
	popRetransmissionFrame(protocol.ByteCount, protocol.Version) (ackhandler.StreamFrame, bool)
}

// streamControlFrameGetter implementations must be comparable (pointer types),
// because the framer deduplicates pending stream control-frame registrations
// by getter instance rather than stream ID across 0-RTT rejection.
type streamControlFrameGetter interface {
	popControlFrame(monotime.Time, protocol.ByteCount, protocol.Version) (_ ackhandler.Frame, ok, hasMore bool)
}

// streamQueueEntry captures the stream's generation when it is queued.
// A mismatch with the current generation identifies an entry left behind by a priority change.
type streamQueueEntry struct {
	id         protocol.StreamID
	generation uint32
}

// queuedStream tracks the latest generation added to a scheduling queue,
// preventing duplicate and out-of-order notifications from queueing it again.
type queuedStream struct {
	streamFrameGetter
	generation uint32
}

type framer struct {
	deliveryStreams map[protocol.StreamID]streamFrameGetter // nil for default Reno
	mutex           sync.Mutex

	activeStreams         map[protocol.StreamID]queuedStream
	retransmissionStreams map[protocol.StreamID]streamFrameGetter
	closed                bool

	incrementalStreams    [8]ringbuffer.RingBuffer[streamQueueEntry]
	nonIncrementalStreams [8]minheap.Heap[protocol.StreamID, uint32 /* generation */]
	// If an urgency level contains both incremental and non-incremental streams,
	// we round-robin between incremental and non-incremental streams.
	lastSendWasIncremental [8]bool

	streamsWithControlFrames map[streamControlFrameGetter]struct{}
	// Retransmissions are not incremental: repair all lost data for the first queued stream.
	// New losses extend its batch, so A, B, A is repaired as A, A, B, delaying B.
	// The ring buffer provides FIFO scheduling while reusing its storage.
	retransmissionQueue    [8]ringbuffer.RingBuffer[protocol.StreamID]
	streamQueued           int         // total entries across incrementalStreams and nonIncrementalStreams; protected by mutex
	retransmissionQueued   int         // total entries across retransmissionQueue; protected by mutex
	hasQueuedStreamEntries atomic.Bool // true iff streamQueued+retransmissionQueued > 0; written under mutex

	controlFrameMutex   sync.Mutex
	hasControlFrames    atomic.Bool // true iff any controlFrameMutex-guarded control frame source is non-empty; written under controlFrameMutex (connIDManager tracks hasRetireFrames separately)
	controlFramesClosed bool
	controlFrames       []wire.Frame
	pathResponses       []*wire.PathResponseFrame
	connFlowController  *connectionFlowController
	connIDManager       *connIDManager

	maxStreamsUni        protocol.StreamNum // the latest MAX_STREAMS limit
	maxStreamsBidi       protocol.StreamNum // the latest MAX_STREAMS limit
	maxStreamsUniQueued  bool               // a MAX_STREAMS frame needs to be sent
	maxStreamsBidiQueued bool               // a MAX_STREAMS frame needs to be sent
	dataBlocked          *blockedReport
	streamsBlocked       [2]*blockedReport
	maxDataQueued        bool // a MAX_DATA frame needs to be sent

	queuedTooManyControlFrames bool
}

func newFramer(connFlowController *connectionFlowController, connIDManager *connIDManager) *framer {
	return &framer{
		activeStreams:            make(map[protocol.StreamID]queuedStream),
		retransmissionStreams:    make(map[protocol.StreamID]streamFrameGetter),
		streamsWithControlFrames: make(map[streamControlFrameGetter]struct{}),
		connFlowController:       connFlowController,
		connIDManager:            connIDManager,
	}
}

func (f *framer) hasControlFramesLocked() bool {
	return len(f.streamsWithControlFrames) > 0 || len(f.controlFrames) > 0 || len(f.pathResponses) > 0 ||
		f.maxStreamsUniQueued || f.maxStreamsBidiQueued || f.maxDataQueued || f.dataBlocked != nil || f.streamsBlocked != [2]*blockedReport{}
}

func (f *framer) syncControlFramesLocked() {
	f.hasControlFrames.Store(f.hasControlFramesLocked())
}

func (f *framer) syncQueuedStreamEntriesLocked() {
	f.hasQueuedStreamEntries.Store(f.streamQueued+f.retransmissionQueued > 0)
}

func (f *framer) HasData() bool {
	return f.hasControlFrames.Load() || f.hasQueuedStreamEntries.Load() ||
		(f.connIDManager != nil && f.connIDManager.HasRetireConnectionIDFrame())
}

func (f *framer) QueueControlFrame(frame wire.Frame) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	if pr, ok := frame.(*wire.PathResponseFrame); ok {
		// Only queue up to maxPathResponses PATH_RESPONSE frames.
		// This limit should be high enough to never be hit in practice,
		// unless the peer is doing something malicious.
		if len(f.pathResponses) >= maxPathResponses {
			return
		}
		f.pathResponses = append(f.pathResponses, pr)
		f.hasControlFrames.Store(true)
		return
	}
	// This is a hack.
	if len(f.controlFrames) >= maxControlFrames {
		f.queuedTooManyControlFrames = true
		return
	}
	f.controlFrames = append(f.controlFrames, frame)
	f.hasControlFrames.Store(true)
}

// QueueMaxStreams queues a MAX_STREAMS frame, replacing a lower queued limit for the same stream type.
func (f *framer) QueueMaxStreams(t protocol.StreamType, num protocol.StreamNum) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	switch t {
	case protocol.StreamTypeUni:
		if num <= f.maxStreamsUni {
			return
		}
		f.maxStreamsUni = num
		f.maxStreamsUniQueued = true
		f.hasControlFrames.Store(true)
	case protocol.StreamTypeBidi:
		if num <= f.maxStreamsBidi {
			return
		}
		f.maxStreamsBidi = num
		f.maxStreamsBidiQueued = true
		f.hasControlFrames.Store(true)
	}
}

// QueueMaxData queues a MAX_DATA frame with the current connection-level limit.
func (f *framer) QueueMaxData() {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	f.maxDataQueued = true
	f.hasControlFrames.Store(true)
}

func (f *framer) AppendControlFrames(
	frames []ackhandler.Frame,
	maxLen protocol.ByteCount,
	now monotime.Time,
	v protocol.Version,
) ([]ackhandler.Frame, protocol.ByteCount) {
	if !f.hasControlFrames.Load() && (f.connIDManager == nil || !f.connIDManager.HasRetireConnectionIDFrame()) {
		return frames, 0
	}
	f.controlFrameMutex.Lock()
	if !f.hasControlFramesLocked() && (f.connIDManager == nil || !f.connIDManager.HasRetireConnectionIDFrame()) {
		f.hasControlFrames.Store(false)
		f.controlFrameMutex.Unlock()
		return frames, 0
	}
	frames, length := f.appendControlFrames(frames, maxLen, now, v)
	f.syncControlFramesLocked()
	f.controlFrameMutex.Unlock()
	return frames, length
}

func (f *framer) AppendStreamFrames(
	frames []ackhandler.Frame,
	streamFrames []ackhandler.StreamFrame,
	maxLen protocol.ByteCount,
	v protocol.Version,
) ([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount) {
	if maxLen < protocol.MinStreamFrameSize {
		return frames, streamFrames, 0
	}

	var lastFrame ackhandler.StreamFrame
	var controlFrameLen protocol.ByteCount
	var streamFrameLen protocol.ByteCount
	var overflowStreamBlocked *ackhandler.Frame
	var overflowConnBlocked *blockedReport

	f.mutex.Lock()
	// retransmit all lost STREAM data before sending new STREAM data
	if f.retransmissionQueued > 0 {
	retransmissions:
		for urgency := range f.retransmissionQueue {
			bucket := &f.retransmissionQueue[urgency]
			for !bucket.Empty() && protocol.MinStreamFrameSize <= maxLen {
				id := bucket.PeekFront()
				str, ok := f.retransmissionStreams[id]
				if !ok {
					bucket.PopFront()
					f.retransmissionQueued--
					continue
				}
				currentUrgency, _, _ := str.priority()
				if currentUrgency != int8(urgency) {
					bucket.PopFront()
					f.retransmissionQueue[currentUrgency].PushBack(id)
					continue
				}
				// For the last STREAM frame, we'll remove the DataLen field later.
				frameMaxLen := maxLen + protocol.ByteCount(quicvarint.Len(uint64(maxLen)))
				sf, hasMoreRetransmissions := str.popRetransmissionFrame(frameMaxLen, v)
				if !hasMoreRetransmissions {
					bucket.PopFront()
					f.retransmissionQueued--
					delete(f.retransmissionStreams, id)
				}
				if sf.Frame == nil {
					// If the retransmission didn't fit, retry it in the next packet.
					if hasMoreRetransmissions {
						break retransmissions
					}
					continue
				}
				streamFrames = append(streamFrames, sf)
				maxLen -= sf.Frame.Length(v)
				lastFrame = sf
				streamFrameLen += sf.Frame.Length(v)
			}
		}
	}
	var hasNewStreamData bool
	// pop STREAM frames, until less than 128 bytes are left in the packet
activeStreams:
	for urgency := range f.incrementalStreams {
		numActiveStreams := f.incrementalStreams[urgency].Len() + f.nonIncrementalStreams[urgency].Len()

		for range numActiveStreams {
			if protocol.MinStreamFrameSize > maxLen {
				break activeStreams
			}
			sf, blocked, hasMoreData := f.getNextStreamFrame(maxLen, int8(urgency), v)
			if hasMoreData || blocked != nil || (sf.Frame != nil && sf.Frame.DataLen() > 0) {
				hasNewStreamData = true
			}
			if sf.Frame != nil {
				streamFrames = append(streamFrames, sf)
				maxLen -= sf.Frame.Length(v)
				lastFrame = sf
				streamFrameLen += sf.Frame.Length(v)
			}
			// If the stream just became blocked on stream flow control, attempt to pack the
			// STREAM_DATA_BLOCKED into the same packet.
			if blocked != nil {
				l := blocked.Frame.Length(v)
				// In case it doesn't fit, queue it for the next packet.
				if maxLen < l {
					overflowStreamBlocked = blocked
					break activeStreams
				}
				frames = append(frames, *blocked)
				maxLen -= l
				controlFrameLen += l
			}
		}
	}

	// A zero connection limit can also mean we have yet to receive the peer's
	// transport parameters. Only report blocking when there is new stream data.
	if hasNewStreamData {
		if r := f.connFlowController.newBlockedReport(); r != nil {
			r.framer = f
			if l := r.frame.Length(v); maxLen >= l {
				frames = append(frames, r.pack())
				controlFrameLen += l
			} else {
				overflowConnBlocked = r
			}
		}
	}
	f.syncQueuedStreamEntriesLocked()
	f.mutex.Unlock()

	if overflowConnBlocked != nil {
		f.queueBlocked(overflowConnBlocked)
	}
	if overflowStreamBlocked != nil {
		// Scheduling a stream control frame can reenter the framer.
		overflowStreamBlocked.Handler.OnLost(overflowStreamBlocked.Frame)
	}

	if lastFrame.Frame != nil {
		// account for the smaller size of the last STREAM frame
		streamFrameLen -= lastFrame.Frame.Length(v)
		lastFrame.Frame.DataLenPresent = false
		streamFrameLen += lastFrame.Frame.Length(v)
	}

	return frames, streamFrames, controlFrameLen + streamFrameLen
}

func (f *framer) appendControlFrames(
	frames []ackhandler.Frame,
	maxLen protocol.ByteCount,
	now monotime.Time,
	v protocol.Version,
) ([]ackhandler.Frame, protocol.ByteCount) {
	var length protocol.ByteCount
	// add a PATH_RESPONSE first, but only pack a single PATH_RESPONSE per packet
	if len(f.pathResponses) > 0 {
		frame := f.pathResponses[0]
		frameLen := frame.Length(v)
		if frameLen <= maxLen {
			frames = append(frames, ackhandler.Frame{Frame: frame})
			length += frameLen
			f.pathResponses = f.pathResponses[1:]
		}
	}

	if f.maxStreamsUniQueued {
		frame := wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: f.maxStreamsUni}
		if frameLen := frame.Length(v); length+frameLen <= maxLen {
			msf := frame
			frames = append(frames, ackhandler.Frame{Frame: &msf, Handler: (*framerMaxStreamsHandler)(f)})
			length += frameLen
			f.maxStreamsUniQueued = false
		}
	}
	if f.maxStreamsBidiQueued {
		frame := wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: f.maxStreamsBidi}
		if frameLen := frame.Length(v); length+frameLen <= maxLen {
			msf := frame
			frames = append(frames, ackhandler.Frame{Frame: &msf, Handler: (*framerMaxStreamsHandler)(f)})
			length += frameLen
			f.maxStreamsBidiQueued = false
		}
	}
	if f.maxDataQueued {
		frame := &wire.MaxDataFrame{MaximumData: f.connFlowController.ReceiveWindow()}
		if frameLen := frame.Length(v); length+frameLen <= maxLen {
			frames = append(frames, ackhandler.Frame{Frame: frame, Handler: (*framerMaxDataHandler)(f)})
			length += frameLen
			f.maxDataQueued = false
		}
	}
	if f.connIDManager != nil && f.connIDManager.HasRetireConnectionIDFrame() {
		for {
			frame, ok := f.connIDManager.GetRetireConnectionIDFrame(maxLen-length, v)
			if !ok {
				break
			}
			frames = append(frames, frame)
			length += frame.Frame.Length(v)
		}
	}

	// add stream-related control frames
	if len(f.streamsWithControlFrames) > 0 {
		for str := range f.streamsWithControlFrames {
		start:
			remainingLen := maxLen - length
			// A pending STREAM_DATA_BLOCKED can use a short remainder.
			// The stream reserves space for ordinary controls before dequeue.
			if remainingLen < minStreamDataBlockedFrameSize {
				break
			}
			fr, ok, hasMore := str.popControlFrame(now, remainingLen, v)
			if !hasMore {
				delete(f.streamsWithControlFrames, str)
			}
			if !ok {
				continue
			}
			frames = append(frames, fr)
			length += fr.Frame.Length(v)
			if hasMore {
				// It is rare that a stream has more than one control frame to queue.
				// We don't want to spawn another loop for just to cover that case.
				goto start
			}
		}
	}

	var n protocol.ByteCount
	frames, n = appendBlocked(frames, &f.dataBlocked, maxLen-length, v)
	length += n
	for i := range f.streamsBlocked {
		frames, n = appendBlocked(frames, &f.streamsBlocked[i], maxLen-length, v)
		length += n
	}

	for len(f.controlFrames) > 0 {
		frame := f.controlFrames[len(f.controlFrames)-1]
		frameLen := frame.Length(v)
		if length+frameLen > maxLen {
			break
		}
		frames = append(frames, ackhandler.Frame{Frame: frame})
		length += frameLen
		f.controlFrames = f.controlFrames[:len(f.controlFrames)-1]
	}

	return frames, length
}

// QueuedTooManyControlFrames says if the control frame queue exceeded its maximum queue length.
// This is a hack.
// It is easier to implement than propagating an error return value in QueueControlFrame.
// The correct solution would be to queue frames with their respective structs.
// See https://github.com/quic-go/quic-go/issues/4271 for the queueing of stream-related control frames.
func (f *framer) QueuedTooManyControlFrames() bool {
	return f.queuedTooManyControlFrames
}

func (f *framer) AddActiveStream(id protocol.StreamID, str streamFrameGetter) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	// Rejection retires the old streams before clearing the framer under this lock.
	// Ignore their notifications before recording an owner for a reused stream ID.
	if f.closed || str.isClosedForShutdown() {
		return
	}
	if f.deliveryStreams != nil {
		f.deliveryStreams[id] = str
	}

	urgency, incremental, generation := str.priority()
	if activeStr, ok := f.activeStreams[id]; ok && activeStr.generation == generation {
		return
	}
	f.queueStream(id, str, urgency, incremental, generation)
}

// queueStream queues the stream.
// If the queue holds more than twice as many entries as there are active streams,
// it first removes the entries left behind by priority changes and removed streams.
// Otherwise, they'd only be discarded when popped, which doesn't happen while higher-urgency streams fill every packet.
func (f *framer) queueStream(id protocol.StreamID, str streamFrameGetter, urgency int8, incremental bool, generation uint32) {
	// at most one entry per active stream has its current generation
	maxLen := 2 * len(f.activeStreams)
	if incremental {
		queue := &f.incrementalStreams[urgency]
		if queue.Len() > maxLen {
			before := queue.Len()
			queue.DeleteFunc(func(e streamQueueEntry) bool { return f.isStale(e.id, e.generation) })
			f.streamQueued -= before - queue.Len()
		}
		queue.PushBack(streamQueueEntry{id: id, generation: generation})
	} else {
		queue := &f.nonIncrementalStreams[urgency]
		if queue.Len() > maxLen {
			before := queue.Len()
			queue.DeleteFunc(f.isStale)
			f.streamQueued -= before - queue.Len()
		}
		queue.Push(id, generation)
	}
	f.streamQueued++
	f.activeStreams[id] = queuedStream{streamFrameGetter: str, generation: generation}
	f.hasQueuedStreamEntries.Store(true)
}

func (f *framer) isStale(id protocol.StreamID, generation uint32) bool {
	str, ok := f.activeStreams[id]
	return !ok || str.generation != generation
}

func (f *framer) AddStreamWithRetransmission(id protocol.StreamID, str streamFrameGetter) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if f.closed {
		return
	}

	urgency, _, _ := str.priority()
	if _, ok := f.retransmissionStreams[id]; ok {
		return
	}
	f.retransmissionQueue[urgency].PushBack(id)
	f.retransmissionQueued++
	f.retransmissionStreams[id] = str
	f.hasQueuedStreamEntries.Store(true)
}

func (f *framer) AddStreamWithControlFrames(str streamControlFrameGetter) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()
	if f.controlFramesClosed {
		return
	}

	f.streamsWithControlFrames[str] = struct{}{}
	f.hasControlFrames.Store(true)
}

// Close releases all stream references retained by the framer on connection
// teardown and prevents late concurrent callbacks from re-pinning streams.
func (f *framer) Close() {
	f.controlFrameMutex.Lock()
	f.controlFramesClosed = true
	f.dataBlocked = nil
	f.streamsBlocked = [2]*blockedReport{}
	clear(f.streamsWithControlFrames)
	f.syncControlFramesLocked()
	f.controlFrameMutex.Unlock()

	f.mutex.Lock()
	f.closed = true
	f.deliveryStreams = nil
	clear(f.activeStreams)
	clear(f.retransmissionStreams)
	f.mutex.Unlock()
}

// RemoveActiveStream is called when a stream completes.
func (f *framer) RemoveActiveStream(id protocol.StreamID) {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	// We don't delete the stream from the ring buffers and heaps,
	// since we'd have to find it there first.
	// Instead, we check if the stream is still active when appending STREAM frames,
	// or when its queue is compacted.
	delete(f.activeStreams, id)
	delete(f.retransmissionStreams, id)
	delete(f.deliveryStreams, id)
}

func (f *framer) UpdateStreamPriority(id protocol.StreamID) {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	str, ok := f.activeStreams[id]
	if !ok {
		return
	}
	urgency, incremental, generation := str.priority()
	if str.generation != generation {
		// Leave the old queue entry in place. It will be discarded when it reaches
		// the front of that queue and no longer matches the stream's generation,
		// or when that queue is compacted.
		f.queueStream(id, str.streamFrameGetter, urgency, incremental, generation)
	}
}

func (f *framer) getNextStreamFrame(
	maxLen protocol.ByteCount,
	urgency int8,
	v protocol.Version,
) (ackhandler.StreamFrame, *ackhandler.Frame, bool) {
	if f.nonIncrementalStreams[urgency].Empty() || (!f.lastSendWasIncremental[urgency] && !f.incrementalStreams[urgency].Empty()) {
		return f.getNextIncrementalStreamFrame(maxLen, urgency, v)
	}
	return f.getNextNonIncrementalStreamFrame(maxLen, urgency, v)
}

func (f *framer) getNextIncrementalStreamFrame(
	maxLen protocol.ByteCount,
	urgency int8,
	v protocol.Version,
) (ackhandler.StreamFrame, *ackhandler.Frame, bool) {
	queue := &f.incrementalStreams[urgency]
	if queue.Empty() {
		return ackhandler.StreamFrame{}, nil, false
	}
	entry := queue.PopFront()
	f.streamQueued--
	str, ok := f.activeStreams[entry.id]
	if !ok {
		return ackhandler.StreamFrame{}, nil, false
	}
	_, _, generation := str.priority()
	if generation != entry.generation {
		return ackhandler.StreamFrame{}, nil, false
	}

	frame, blocked, hasMoreData := f.popStreamFrame(entry.id, str, maxLen, v)
	if hasMoreData {
		queue.PushBack(entry)
		f.streamQueued++
	}
	f.lastSendWasIncremental[urgency] = true
	return frame, blocked, hasMoreData
}

func (f *framer) getNextNonIncrementalStreamFrame(
	maxLen protocol.ByteCount,
	urgency int8,
	v protocol.Version,
) (ackhandler.StreamFrame, *ackhandler.Frame, bool) {
	queue := &f.nonIncrementalStreams[urgency]
	if queue.Empty() {
		return ackhandler.StreamFrame{}, nil, false
	}
	id, queuedGeneration := queue.Peek()
	str, ok := f.activeStreams[id]
	if !ok {
		queue.Pop()
		f.streamQueued--
		return ackhandler.StreamFrame{}, nil, false
	}
	_, _, generation := str.priority()
	if generation != queuedGeneration {
		queue.Pop()
		f.streamQueued--
		return ackhandler.StreamFrame{}, nil, false
	}

	frame, blocked, hasMoreData := f.popStreamFrame(id, str, maxLen, v)
	if !hasMoreData {
		queue.Pop()
		f.streamQueued--
	}
	f.lastSendWasIncremental[urgency] = false
	return frame, blocked, hasMoreData
}

func (f *framer) popStreamFrame(
	id protocol.StreamID,
	str queuedStream,
	maxLen protocol.ByteCount,
	v protocol.Version,
) (ackhandler.StreamFrame, *ackhandler.Frame, bool) {
	// For the last STREAM frame, we'll remove the DataLen field later.
	// Therefore, we can pretend to have more bytes available when popping
	// the STREAM frame (which will always have the DataLen set).
	maxLen += protocol.ByteCount(quicvarint.Len(uint64(maxLen)))
	frame, blocked, hasMoreData := str.popStreamFrame(maxLen, v)
	if !hasMoreData {
		delete(f.activeStreams, id)
	}
	// Note that the frame.Frame can be nil:
	// * if the stream was canceled after it said it had data
	// * the remaining size doesn't allow us to add another STREAM frame
	if blocked != nil {
		return frame, &ackhandler.Frame{Frame: blocked, Handler: str.blockedHandler()}, hasMoreData
	}
	return frame, nil, hasMoreData
}

func (f *framer) Handle0RTTRejection() {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()
	clear(f.deliveryStreams)

	for urgency := range f.incrementalStreams {
		f.incrementalStreams[urgency].Clear()
		f.nonIncrementalStreams[urgency].Clear()
		f.lastSendWasIncremental[urgency] = false
		f.retransmissionQueue[urgency].Clear()
	}
	f.streamQueued = 0
	f.retransmissionQueued = 0
	clear(f.activeStreams)
	clear(f.retransmissionStreams)
	f.hasQueuedStreamEntries.Store(false)
	clear(f.streamsWithControlFrames)
	f.dataBlocked = nil
	f.streamsBlocked = [2]*blockedReport{}
	f.maxStreamsUni = 0
	f.maxStreamsBidi = 0
	f.maxStreamsUniQueued = false
	f.maxStreamsBidiQueued = false
	f.maxDataQueued = false

	var j int
	for i, frame := range f.controlFrames {
		switch frame.(type) {
		case *wire.MaxDataFrame, *wire.MaxStreamDataFrame,
			*wire.DataBlockedFrame, *wire.StreamDataBlockedFrame, *wire.StreamsBlockedFrame:
			continue
		default:
			f.controlFrames[j] = f.controlFrames[i]
			j++
		}
	}
	f.controlFrames = slices.Delete(f.controlFrames, j, len(f.controlFrames))
	f.syncControlFramesLocked()
}

type framerMaxStreamsHandler framer

var _ ackhandler.FrameHandler = &framerMaxStreamsHandler{}

func (f *framerMaxStreamsHandler) OnAcked(wire.Frame) {}

// OnLost queues the frame again, unless it was superseded by a newer limit.
func (f *framerMaxStreamsHandler) OnLost(frame wire.Frame) {
	msf := frame.(*wire.MaxStreamsFrame)
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	switch msf.Type {
	case protocol.StreamTypeUni:
		if msf.MaxStreamNum == f.maxStreamsUni {
			f.maxStreamsUniQueued = true
			f.hasControlFrames.Store(true)
		}
	case protocol.StreamTypeBidi:
		if msf.MaxStreamNum == f.maxStreamsBidi {
			f.maxStreamsBidiQueued = true
			f.hasControlFrames.Store(true)
		}
	}
}

type framerMaxDataHandler framer

var _ ackhandler.FrameHandler = &framerMaxDataHandler{}

func (f *framerMaxDataHandler) OnAcked(wire.Frame) {}

// OnLost queues the frame again, unless it was superseded by a newer limit.
func (f *framerMaxDataHandler) OnLost(frame wire.Frame) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	if frame.(*wire.MaxDataFrame).MaximumData == f.connFlowController.ReceiveWindow() {
		f.maxDataQueued = true
		f.hasControlFrames.Store(true)
	}
}
