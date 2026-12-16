package quic

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/utils/ringbuffer"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

const (
	maxDatagramSendQueueLen = 128
	maxDatagramRcvQueueLen  = 1024

	// One backing size covers common near-MTU payloads, including 1190-byte
	// sends. Keep exact-size allocations outside this range to avoid rounding
	// up small payloads or retaining jumbo buffers. This is a cache policy.
	minReusableDatagramPayloadSize = 1024
	maxReusableDatagramPayloadSize = 1280

	// peerFrameLimitUninstalled is the zero value before the peer's
	// max_datagram_frame_size has been installed. Public readback reports
	// disabled (0), direct low-level queue admission retains its uninstalled
	// fixture behavior, and first installation wakes parked waiters.
	peerFrameLimitUninstalled int64 = 0
	// peerFrameLimitDisabled represents an installed disabled limit (<= 0).
	// Public readback reports 0, and queue commit rejects with
	// errDatagramSupportDisabled.
	peerFrameLimitDisabled int64 = -1
)

func normalizePeerDatagramLimit(limit protocol.ByteCount) protocol.ByteCount {
	if limit <= 0 {
		return 0
	}
	return limit
}

func encodePeerFrameLimit(limit protocol.ByteCount) int64 {
	if limit <= 0 {
		return peerFrameLimitDisabled
	}
	return int64(limit)
}

func decodePeerFrameLimit(encoded int64) protocol.ByteCount {
	if encoded <= 0 {
		return 0
	}
	return protocol.ByteCount(encoded)
}

var (
	errDatagramSupportDisabled     = errors.New("datagram support disabled")
	errDatagramPeerFrameLimitSmall = errors.New("peer DATAGRAM frame limit is too small for length-prefixed framing")

	// ErrDatagramAdmissionSealedV1 is the default nonfatal sentinel error used by
	// [Conn.SealAndDiscardUnsentDatagramsV1] when sealing DATAGRAM admission and
	// discarding queued unsent DATAGRAM frames during graceful close.
	ErrDatagramAdmissionSealedV1 = errors.New("quic: datagram admission sealed")
)

func validatePeerDatagramFrameLimit(limit protocol.ByteCount, f *wire.DatagramFrame, version protocol.Version) error {
	if limit <= 0 {
		return errDatagramSupportDisabled
	}
	if limit < 2 {
		return errDatagramPeerFrameLimitSmall
	}
	if f.Length(version) > limit {
		return &DatagramTooLargeError{MaxDatagramPayloadSize: int64(f.MaxDataLen(limit, version))}
	}
	return nil
}

type datagramQueue struct {
	closeOnce sync.Once
	sendMx    sync.Mutex
	sendQueue ringbuffer.RingBuffer[*wire.DatagramFrame]
	sendLen   atomic.Int32  // number of queued frames in sendQueue; written under sendMx
	sent      chan struct{} // signals blocked Add callers that send capacity is available
	sendDrops atomic.Uint64 // queued frames dropped due to path fit, peer-limit pruning, or owner-requested discard
	// Idle backing storage for copies made at admission, bounded by the send
	// queue limit. sendMx protects both taking and returning these buffers.
	sendPayloadCache []*[maxReusableDatagramPayloadSize]byte
	// Installed peer max_datagram_frame_size: 0 means uninstalled, negative
	// means installed-disabled (<= 0), and positive values are the exact peer
	// frame limit. Written under sendMx in setPeerFrameLimit after pruning;
	// read lock-free via effectivePeerFrameLimit and under sendMx at commit.
	peerFrameLimit atomic.Int64
	// Broadcast channel closed and cleared under sendMx whenever setPeerFrameLimit
	// tightens the peer frame limit, waking all parked addContext waiters even
	// when pruning drops zero frames or fitting waiters consume all freed slots.
	// Lazily created when a waiter parks so idle queues allocate nothing.
	peerLimitDecreased chan struct{}

	rcvMx    sync.Mutex
	rcvQueue [][]byte
	rcvd     chan struct{} // used to notify Receive that a new datagram was received
	rcvDrops atomic.Uint64 // payloads refused because rcvQueue was full
	// rcvLen mirrors len(rcvQueue) for readers without rcvMx: every push, pop
	// and clear of rcvQueue stores it afterwards, still under rcvMx.
	rcvLen atomic.Int32

	closeErr error
	closed   chan struct{}

	hasData func()

	logger utils.Logger
}

func newDatagramQueue(hasData func(), logger utils.Logger) *datagramQueue {
	return &datagramQueue{
		hasData: hasData,
		rcvd:    make(chan struct{}, 1),
		sent:    make(chan struct{}, 1),
		closed:  make(chan struct{}),
		logger:  logger,
	}
}

// Add queues a new DATAGRAM frame for sending.
// Up to 128 DATAGRAM frames will be queued.
// Once that limit is reached, Add blocks until the queue size has reduced.
func (h *datagramQueue) Add(f *wire.DatagramFrame) error {
	return h.AddContext(context.Background(), f)
}

func (h *datagramQueue) AddContext(ctx context.Context, f *wire.DatagramFrame) error {
	return h.addContext(ctx, f, protocol.Version1, false)
}

// signalSendCapacityLocked relays a wakeup token on the 1-buffered sent channel
// whenever slots remain under sendMx, so multi-slot releases (bulk pruning or
// coalesced dequeues) chain across parked addContext waiters.
func (h *datagramQueue) signalSendCapacityLocked() {
	if h.sendQueue.Len() < maxDatagramSendQueueLen {
		select {
		case h.sent <- struct{}{}:
		default:
		}
	}
}

func (h *datagramQueue) addContext(ctx context.Context, f *wire.DatagramFrame, version protocol.Version, copyPayload bool) error {
	h.sendMx.Lock()

	for {
		if err := ctx.Err(); err != nil {
			h.signalSendCapacityLocked()
			h.sendMx.Unlock()
			return err
		}
		// Recheck closure before admitting a frame, including after a dequeue.
		select {
		case <-h.closed:
			h.sendMx.Unlock()
			return h.closeErr
		default:
		}
		// Recheck the peer's current frame limit before taking ownership or
		// committing the frame, closing the 0-RTT blocked-sender downgrade window.
		if encoded := h.peerFrameLimit.Load(); encoded != peerFrameLimitUninstalled {
			if err := validatePeerDatagramFrameLimit(decodePeerFrameLimit(encoded), f, version); err != nil {
				h.signalSendCapacityLocked()
				h.sendMx.Unlock()
				return err
			}
		}
		if h.sendQueue.Len() < maxDatagramSendQueueLen {
			if copyPayload {
				h.copySendPayload(f)
			}
			h.sendQueue.PushBack(f)
			h.sendLen.Store(int32(h.sendQueue.Len()))
			h.signalSendCapacityLocked()
			h.sendMx.Unlock()
			h.hasData()
			return nil
		}
		select {
		case <-h.sent: // drain the queue so we don't loop immediately
		default:
		}
		if h.peerLimitDecreased == nil {
			h.peerLimitDecreased = make(chan struct{})
		}
		limitDecreased := h.peerLimitDecreased
		h.sendMx.Unlock()
		select {
		case <-ctx.Done():
		case <-h.closed:
			return h.closeErr
		case <-h.sent:
		case <-limitDecreased:
		}
		h.sendMx.Lock()
	}
}

// copySendPayload is called with sendMx held once admission has committed.
func (h *datagramQueue) copySendPayload(f *wire.DatagramFrame) {
	size := len(f.Data)
	// Debug logs the bytes after serialization. Keep its copy with the frame.
	if size < minReusableDatagramPayloadSize || size > maxReusableDatagramPayloadSize || h.logger.Debug() {
		data := make([]byte, size)
		copy(data, f.Data)
		f.Data = data
		return
	}
	var buf *[maxReusableDatagramPayloadSize]byte
	if n := len(h.sendPayloadCache); n > 0 {
		buf = h.sendPayloadCache[n-1]
		h.sendPayloadCache[n-1] = nil
		h.sendPayloadCache = h.sendPayloadCache[:n-1]
	} else {
		buf = new([maxReusableDatagramPayloadSize]byte)
	}
	copy(buf[:size], f.Data)
	f.SetReusableData(buf[:size])
}

func (h *datagramQueue) recycleSendPayload(f *wire.DatagramFrame) {
	data := f.DetachReusableData()
	if data == nil {
		return
	}
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	select {
	case <-h.closed:
		return
	default:
	}
	if len(h.sendPayloadCache) == maxDatagramSendQueueLen {
		return
	}
	if h.sendPayloadCache == nil {
		h.sendPayloadCache = make([]*[maxReusableDatagramPayloadSize]byte, 0, maxDatagramSendQueueLen)
	}
	h.sendPayloadCache = append(h.sendPayloadCache, (*[maxReusableDatagramPayloadSize]byte)(data[:cap(data)]))
}

// Peek gets the next DATAGRAM frame for sending.
// If actually sent out, Pop needs to be called before the next call to Peek.
func (h *datagramQueue) Peek() *wire.DatagramFrame {
	if h.sendLen.Load() == 0 {
		return nil
	}
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() {
		return nil
	}
	return h.sendQueue.PeekFront()
}

func (h *datagramQueue) Pop() {
	_ = h.pop()
}

func (h *datagramQueue) pop() bool {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() {
		return false
	}
	_ = h.sendQueue.PopFront()
	h.sendLen.Store(int32(h.sendQueue.Len()))
	h.signalSendCapacityLocked()
	return true
}

// popExpected atomically transfers ownership of expected from the front of
// sendQueue. It returns false if expected is no longer at the queue head
// (for example, after SealAndDiscardUnsentDatagramsV1 cleared the queue).
func (h *datagramQueue) popExpected(expected *wire.DatagramFrame) bool {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() || h.sendQueue.PeekFront() != expected {
		return false
	}
	_ = h.sendQueue.PopFront()
	h.sendLen.Store(int32(h.sendQueue.Len()))
	h.signalSendCapacityLocked()
	return true
}

// popFitting returns the first queued DATAGRAM frame that fits within maxLen.
// When allowDiscard is true, oversized frames already queued ahead of it are
// discarded under a single lock acquisition so concurrent senders cannot
// extend one packing attempt unboundedly.
func (h *datagramQueue) popFitting(maxLen protocol.ByteCount, allowDiscard bool, v protocol.Version) (*wire.DatagramFrame, bool) {
	if h.sendLen.Load() == 0 {
		return nil, false
	}
	h.sendMx.Lock()
	defer h.sendMx.Unlock()

	var discarded bool
	for !h.sendQueue.Empty() {
		f := h.sendQueue.PeekFront()
		if f.Length(v) <= maxLen {
			h.sendQueue.PopFront()
			h.sendLen.Store(int32(h.sendQueue.Len()))
			h.signalSendCapacityLocked()
			return f, discarded
		}
		if !allowDiscard {
			if discarded {
				h.sendLen.Store(int32(h.sendQueue.Len()))
			}
			return nil, false
		}
		h.sendQueue.PopFront()
		discarded = true
	}
	if discarded {
		h.sendLen.Store(int32(h.sendQueue.Len()))
		h.signalSendCapacityLocked()
	}
	return nil, discarded
}

// dropUnfit discards the next frame, which no eligible path can carry. It is
// single-shot and awaits no future path growth.
func (h *datagramQueue) dropUnfit() {
	if !h.pop() {
		return
	}
	h.sendDrops.Add(1)
	if h.logger.Debug() {
		h.logger.Debugf("Dropping queued DATAGRAM frame: no eligible path can carry it")
	}
}

// HandleDatagramFrame handles a received DATAGRAM frame.
func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	var queued bool
	h.rcvMx.Lock()
	if len(h.rcvQueue) < maxDatagramRcvQueueLen {
		data := make([]byte, len(f.Data))
		copy(data, f.Data)
		h.rcvQueue = append(h.rcvQueue, data)
		h.rcvLen.Store(int32(len(h.rcvQueue)))
		queued = true
		select {
		case h.rcvd <- struct{}{}:
		default:
		}
	}
	h.rcvMx.Unlock()
	if queued {
		return
	}
	h.rcvDrops.Add(1)
	if h.logger.Debug() {
		h.logger.Debugf("Discarding received DATAGRAM frame (%d bytes payload)", len(f.Data))
	}
}

// receiveDrops returns how many received payloads HandleDatagramFrame has
// refused because the queue was full. It is safe to call concurrently.
func (h *datagramQueue) receiveDrops() uint64 {
	return h.rcvDrops.Load()
}

// receiveQueueLen returns how many received payloads await Receive. It is
// safe to call concurrently and does not take rcvMx.
func (h *datagramQueue) receiveQueueLen() int {
	return int(h.rcvLen.Load())
}

// invalidateReceived discards every queued received payload.
func (h *datagramQueue) invalidateReceived() {
	h.rcvMx.Lock()
	clear(h.rcvQueue)
	h.rcvQueue = h.rcvQueue[:0]
	h.rcvLen.Store(0)
	h.rcvMx.Unlock()
}

// Receive gets a received DATAGRAM frame.
func (h *datagramQueue) Receive(ctx context.Context) ([]byte, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	for {
		h.rcvMx.Lock()
		if len(h.rcvQueue) > 0 {
			data := h.rcvQueue[0]
			// Reslicing keeps the backing array; clear the slot so it no
			// longer pins the delivered payload.
			h.rcvQueue[0] = nil
			h.rcvQueue = h.rcvQueue[1:]
			h.rcvLen.Store(int32(len(h.rcvQueue)))
			h.rcvMx.Unlock()
			return data, nil
		}
		h.rcvMx.Unlock()
		select {
		case <-h.rcvd:
			continue
		case <-h.closed:
			return nil, h.closeErr
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
}

func (h *datagramQueue) CloseWithError(e error) {
	h.closeOnce.Do(func() {
		h.closeErr = e
		close(h.closed)
	})
}

// clearSendPayloadCache is called by the terminal owner after notifying waiters
// of closure. An admission already holding sendMx can finish before cleanup.
func (h *datagramQueue) clearSendPayloadCache() {
	h.sendMx.Lock()
	h.sendPayloadCache = nil
	h.sendMx.Unlock()
}

// sealAdmission fences new sends without removing already admitted frames.
func (h *datagramQueue) sealAdmission(reason error) {
	h.sendMx.Lock()
	h.CloseWithError(reason)
	h.sendPayloadCache = nil
	h.sendMx.Unlock()
}

// sealAndDiscardUnsent fences new sends, wakes blocked senders with reason
// (preserving any earlier terminal close cause), and discards every queued
// unsent DATAGRAM frame so reliable STREAM and FIN frames are not starved.
func (h *datagramQueue) sealAndDiscardUnsent(reason error) int {
	h.sendMx.Lock()
	h.CloseWithError(reason)
	dropped := h.sendQueue.Len()
	if dropped > 0 {
		h.sendQueue.Clear()
		h.sendLen.Store(0)
		h.sendDrops.Add(uint64(dropped))
	}
	h.sendPayloadCache = nil
	h.sendMx.Unlock()
	if dropped > 0 && h.hasData != nil {
		h.hasData()
	}
	return dropped
}

// effectivePeerFrameLimit returns the installed peer max_datagram_frame_size
// without taking sendMx (0 when uninstalled or installed-disabled).
func (h *datagramQueue) effectivePeerFrameLimit() protocol.ByteCount {
	return decodePeerFrameLimit(h.peerFrameLimit.Load())
}

// setPeerFrameLimit installs the peer's max_datagram_frame_size, prunes queued
// frames that no longer fit, publishes the new effective value while holding
// sendMx, and wakes parked waiters on first installation or tightening.
func (h *datagramQueue) setPeerFrameLimit(limit protocol.ByteCount, version protocol.Version) {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	prev := h.peerFrameLimit.Load()
	tightened := prev == peerFrameLimitUninstalled || normalizePeerDatagramLimit(limit) < decodePeerFrameLimit(prev)
	pruneRoom := limit
	if pruneRoom < 2 {
		pruneRoom = 0
	}
	h.discardOversizedLocked(pruneRoom, version)
	h.peerFrameLimit.Store(encodePeerFrameLimit(limit))
	if tightened && h.peerLimitDecreased != nil {
		close(h.peerLimitDecreased)
		h.peerLimitDecreased = nil
	}
}

// discardOversized preserves the order of surviving queued messages. A sender
// racing the size change can still admit using its earlier estimate; the packer
// retains its existing final fit check for that case.
func (h *datagramQueue) discardOversized(room protocol.ByteCount, version protocol.Version) {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	h.discardOversizedLocked(room, version)
}

func (h *datagramQueue) discardOversizedLocked(room protocol.ByteCount, version protocol.Version) {
	dropped := false
	for range h.sendQueue.Len() {
		frame := h.sendQueue.PopFront()
		if frame.Length(version) > room {
			h.sendDrops.Add(1)
			dropped = true
		} else {
			h.sendQueue.PushBack(frame)
		}
	}
	if dropped {
		h.sendLen.Store(int32(h.sendQueue.Len()))
		h.signalSendCapacityLocked()
	}
}
