package quic

import (
	"fmt"
	"slices"
	"sync"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

type displacedCIDID uint64

type displacedConnID struct {
	seq           uint64
	connID        protocol.ConnectionID
	resetToken    protocol.StatelessResetToken
	hasResetToken bool
}

type newConnID struct {
	SequenceNumber      uint64
	ConnectionID        protocol.ConnectionID
	StatelessResetToken protocol.StatelessResetToken
}

type connIDManager struct {
	pathCIDs map[protocol.PathID]*receivedPathCIDs
	queue    []newConnID

	highestProbingID uint64
	pathMx           sync.Mutex
	pathProbing      map[pathID]newConnID               // initialized lazily
	nextDisplacedID  displacedCIDID                     // monotonic lease IDs for displaced active CIDs
	displaced        map[displacedCIDID]displacedConnID // initialized lazily

	handshakeComplete         bool
	activeSequenceNumber      uint64
	highestRetired            uint64
	activeConnectionID        protocol.ConnectionID
	activeConnectionIDUsed    bool // ordinary current identity use, transferred during private activation
	activeStatelessResetToken *protocol.StatelessResetToken

	// We change the connection ID after sending on average
	// protocol.PacketsPerConnectionID packets. The actual value is randomized
	// hide the packet loss rate from on-path observers.
	rand                   utils.Rand
	packetsSinceLastChange uint32
	packetsPerConnectionID uint32

	addStatelessResetToken    func(protocol.StatelessResetToken)
	removeStatelessResetToken func(protocol.StatelessResetToken)
	queueControlFrame         func(wire.Frame)
	onActiveConnIDChange      func(protocol.ConnectionID)

	closed bool
}

func newConnIDManager(
	initialDestConnID protocol.ConnectionID,
	addStatelessResetToken func(protocol.StatelessResetToken),
	removeStatelessResetToken func(protocol.StatelessResetToken),
	queueControlFrame func(wire.Frame),
	onActiveConnIDChange func(protocol.ConnectionID),
) *connIDManager {
	return &connIDManager{
		activeConnectionID:        initialDestConnID,
		addStatelessResetToken:    addStatelessResetToken,
		removeStatelessResetToken: removeStatelessResetToken,
		queueControlFrame:         queueControlFrame,
		onActiveConnIDChange:      onActiveConnIDChange,
		queue:                     make([]newConnID, 0, protocol.MaxActiveConnectionIDs),
	}
}

func (h *connIDManager) AddFromPreferredAddress(connID protocol.ConnectionID, resetToken protocol.StatelessResetToken) error {
	return h.addConnectionID(1, connID, resetToken)
}

func (h *connIDManager) Add(f *wire.NewConnectionIDFrame) error {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()

	if err := h.add(f); err != nil {
		return err
	}
	if len(h.queue) >= protocol.MaxActiveConnectionIDs {
		return &qerr.TransportError{ErrorCode: qerr.ConnectionIDLimitError}
	}
	return nil
}

func (h *connIDManager) ownsSequenceNumberLocked(seq uint64) bool {
	if seq == h.activeSequenceNumber {
		return true
	}
	for _, entry := range h.pathProbing {
		if entry.SequenceNumber == seq {
			return true
		}
	}
	for _, entry := range h.displaced {
		if entry.seq == seq {
			return true
		}
	}
	return false
}

func (h *connIDManager) add(f *wire.NewConnectionIDFrame) error {
	if h.activeConnectionID.Len() == 0 {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "received NEW_CONNECTION_ID frame but zero-length connection IDs are in use",
		}
	}

	owned := h.ownsSequenceNumberLocked(f.SequenceNumber)
	// If the NEW_CONNECTION_ID frame is reordered, such that its sequence number is smaller than the currently active
	// connection ID or if it was already retired, send the RETIRE_CONNECTION_ID frame immediately.
	// Skip this for sequence numbers already owned by active, probing, or displaced entries.
	if !owned && (f.SequenceNumber < max(h.activeSequenceNumber, h.highestProbingID) || f.SequenceNumber < h.highestRetired) {
		h.queueControlFrame(&wire.RetireConnectionIDFrame{
			SequenceNumber: f.SequenceNumber,
		})
		return nil
	}

	if f.RetirePriorTo != 0 {
		for id, entry := range h.pathProbing {
			if entry.SequenceNumber < f.RetirePriorTo {
				h.queueControlFrame(&wire.RetireConnectionIDFrame{
					SequenceNumber: entry.SequenceNumber,
				})
				h.removeStatelessResetToken(entry.StatelessResetToken)
				delete(h.pathProbing, id)
			}
		}
		for id, entry := range h.displaced {
			if entry.seq < f.RetirePriorTo {
				h.queueControlFrame(&wire.RetireConnectionIDFrame{
					SequenceNumber: entry.seq,
				})
				if entry.hasResetToken {
					h.removeStatelessResetToken(entry.resetToken)
				}
				delete(h.displaced, id)
			}
		}
	}

	// Retire elements in the queue.
	// Doesn't retire the active connection ID.
	if f.RetirePriorTo > h.highestRetired {
		var newQueue []newConnID
		for _, entry := range h.queue {
			if entry.SequenceNumber >= f.RetirePriorTo {
				newQueue = append(newQueue, entry)
			} else {
				h.queueControlFrame(&wire.RetireConnectionIDFrame{SequenceNumber: entry.SequenceNumber})
			}
		}
		h.queue = newQueue
		h.highestRetired = f.RetirePriorTo
	}

	if owned {
		if h.activeSequenceNumber < f.RetirePriorTo && len(h.queue) > 0 {
			h.updateConnectionID()
		}
		return nil
	}

	if err := h.addConnectionID(f.SequenceNumber, f.ConnectionID, f.StatelessResetToken); err != nil {
		return err
	}

	// Retire the active connection ID, if necessary.
	if h.activeSequenceNumber < f.RetirePriorTo {
		// The queue is guaranteed to have at least one element at this point.
		h.updateConnectionID()
	}
	return nil
}

func (h *connIDManager) addConnectionID(seq uint64, connID protocol.ConnectionID, resetToken protocol.StatelessResetToken) error {
	// fast path: add to the end of the queue
	if len(h.queue) == 0 || h.queue[len(h.queue)-1].SequenceNumber < seq {
		h.queue = append(h.queue, newConnID{
			SequenceNumber:      seq,
			ConnectionID:        connID,
			StatelessResetToken: resetToken,
		})
		return nil
	}

	// slow path: insert in the middle
	for i, entry := range h.queue {
		if entry.SequenceNumber == seq {
			if entry.ConnectionID != connID {
				return fmt.Errorf("received conflicting connection IDs for sequence number %d", seq)
			}
			if entry.StatelessResetToken != resetToken {
				return fmt.Errorf("received conflicting stateless reset tokens for sequence number %d", seq)
			}
			return nil
		}

		// insert at the correct position to maintain sorted order
		if entry.SequenceNumber > seq {
			h.queue = slices.Insert(h.queue, i, newConnID{
				SequenceNumber:      seq,
				ConnectionID:        connID,
				StatelessResetToken: resetToken,
			})
			return nil
		}
	}
	return nil // unreachable
}

func (h *connIDManager) updateConnectionID() {
	h.assertNotClosed()
	h.queueControlFrame(&wire.RetireConnectionIDFrame{
		SequenceNumber: h.activeSequenceNumber,
	})
	// highestRetired is an exclusive bound (matching RetirePriorTo): every
	// unowned sequence number < highestRetired is already retired, and every
	// entry remaining in the sorted ascending queue is >= retiredSeq+1.
	h.highestRetired = max(h.highestRetired, h.activeSequenceNumber+1)
	if h.activeStatelessResetToken != nil {
		h.removeStatelessResetToken(*h.activeStatelessResetToken)
	}

	front := h.queue[0]
	h.queue = h.queue[1:]
	h.activeSequenceNumber = front.SequenceNumber
	h.activeConnectionID = front.ConnectionID
	h.activeConnectionIDUsed = false
	h.activeStatelessResetToken = &front.StatelessResetToken
	h.packetsSinceLastChange = 0
	h.packetsPerConnectionID = protocol.PacketsPerConnectionID/2 + uint32(h.rand.Int31n(protocol.PacketsPerConnectionID))
	h.addStatelessResetToken(*h.activeStatelessResetToken)
	if h.onActiveConnIDChange != nil {
		h.onActiveConnIDChange(h.activeConnectionID)
	}
}

func (h *connIDManager) Close() {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()

	h.closed = true
	if h.pathCIDs != nil {
		for _, set := range h.pathCIDs {
			for _, entry := range set.records {
				if entry.detectsReset() {
					h.removeStatelessResetToken(entry.StatelessResetToken)
				}
			}
		}
		clear(h.pathCIDs)
		return
	}
	if h.activeStatelessResetToken != nil {
		h.removeStatelessResetToken(*h.activeStatelessResetToken)
	}
	for _, entry := range h.pathProbing {
		h.removeStatelessResetToken(entry.StatelessResetToken)
	}
	clear(h.pathProbing)
	for _, entry := range h.displaced {
		if entry.hasResetToken {
			h.removeStatelessResetToken(entry.resetToken)
		}
	}
	clear(h.displaced)
}

// is called when the server performs a Retry
// and when the server changes the connection ID in the first Initial sent
func (h *connIDManager) ChangeInitialConnID(newConnID protocol.ConnectionID) {
	if h.activeSequenceNumber != 0 {
		panic("expected first connection ID to have sequence number 0")
	}
	changed := h.activeConnectionID != newConnID
	if changed {
		h.activeConnectionIDUsed = false
	}
	h.activeConnectionID = newConnID
	if changed && h.onActiveConnIDChange != nil {
		h.onActiveConnIDChange(newConnID)
	}
}

// is called when the server provides a stateless reset token in the transport parameters
func (h *connIDManager) SetStatelessResetToken(token protocol.StatelessResetToken) {
	h.assertNotClosed()
	if h.activeSequenceNumber != 0 {
		panic("expected first connection ID to have sequence number 0")
	}
	h.activeStatelessResetToken = &token
	h.addStatelessResetToken(token)
}

func (h *connIDManager) SentPacket() {
	if h.pathCIDs != nil {
		set := h.pathCIDs[0]
		entry := set.records[set.active]
		if !entry.used && !entry.retired {
			entry.used = true
			set.records[set.active] = entry
			if entry.detectsReset() {
				h.addStatelessResetToken(entry.StatelessResetToken)
			}
		}
	} else {
		h.activeConnectionIDUsed = true
	}
	h.packetsSinceLastChange++
}

func (h *connIDManager) shouldUpdateConnID() bool {
	if !h.handshakeComplete {
		return false
	}
	// initiate the first change as early as possible (after handshake completion)
	if len(h.queue) > 0 && h.activeSequenceNumber == 0 {
		return true
	}
	// For later changes, only change if
	// 1. The queue of connection IDs is filled more than 50%.
	// 2. We sent at least PacketsPerConnectionID packets
	return 2*len(h.queue) >= protocol.MaxActiveConnectionIDs &&
		h.packetsSinceLastChange >= h.packetsPerConnectionID
}

// currentDestConnID returns the currently active path-0 destination CID without
// rotating it. It returns false when closed or when path 0 has no active record,
// so callers never mistake a reclaimed path-0 CID for a valid 0-length CID.
func (h *connIDManager) currentDestConnID() (protocol.ConnectionID, bool) {
	if h.closed {
		return protocol.ConnectionID{}, false
	}
	if h.pathCIDs != nil {
		set := h.pathCIDs[0]
		if set == nil {
			return protocol.ConnectionID{}, false
		}
		entry, ok := set.records[set.active]
		if !ok {
			return protocol.ConnectionID{}, false
		}
		return entry.ConnectionID, true
	}
	return h.activeConnectionID, true
}

// Peek returns the destination connection ID that Get would return for the next
// packet and whether Get would rotate the active connection ID, without mutating
// manager state.
func (h *connIDManager) Peek() (protocol.ConnectionID, bool) {
	h.assertNotClosed()
	if h.pathCIDs != nil {
		set := h.pathCIDs[0]
		return set.records[set.active].ConnectionID, false
	}
	if h.shouldUpdateConnID() {
		return h.queue[0].ConnectionID, true
	}
	return h.activeConnectionID, false
}

func (h *connIDManager) Get() protocol.ConnectionID {
	h.assertNotClosed()
	if h.pathCIDs != nil {
		set := h.pathCIDs[0]
		return set.records[set.active].ConnectionID
	}
	if h.shouldUpdateConnID() {
		h.updateConnectionID()
	}
	return h.activeConnectionID
}

func (h *connIDManager) SetHandshakeComplete() {
	h.handshakeComplete = true
}

// HasConnIDForPath reports whether GetConnIDForPath(id) would succeed without
// consuming a spare connection ID or arming its stateless reset token.
func (h *connIDManager) HasConnIDForPath(id pathID) bool {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()

	h.assertNotClosed()
	if h.pathCIDs != nil {
		return false
	}
	if h.activeConnectionID.Len() == 0 {
		return true
	}
	if _, ok := h.pathProbing[id]; ok {
		return true
	}
	return len(h.queue) > 0
}

// GetConnIDForPath retrieves a connection ID for a new path (i.e. not the active one).
// Once a connection ID is allocated for a path, it cannot be used for a different path.
// When called with the same pathID, it will return the same connection ID,
// unless the peer requested that this connection ID be retired.
func (h *connIDManager) GetConnIDForPath(id pathID) (protocol.ConnectionID, bool) {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()

	h.assertNotClosed()
	if h.pathCIDs != nil {
		return protocol.ConnectionID{}, false
	}
	// if we're using zero-length connection IDs, we don't need to change the connection ID
	if h.activeConnectionID.Len() == 0 {
		return protocol.ConnectionID{}, true
	}

	if h.pathProbing == nil {
		h.pathProbing = make(map[pathID]newConnID)
	}
	entry, ok := h.pathProbing[id]
	if ok {
		return entry.ConnectionID, true
	}
	if len(h.queue) == 0 {
		return protocol.ConnectionID{}, false
	}
	front := h.queue[0]
	h.queue = h.queue[1:]
	h.pathProbing[id] = front
	h.highestProbingID = max(h.highestProbingID, front.SequenceNumber)
	h.addStatelessResetToken(front.StatelessResetToken)
	return front.ConnectionID, true
}

// PromoteConnIDForPath transfers candidate id's eligible destination CID (or a
// spare replacement if its reservation was retired) into active ownership.
// When retainDisplaced is true, the displaced active CID is retained under the
// returned lease instead of retiring immediately so queued responses for the
// prior tuple can still emit before retirement.
func (h *connIDManager) PromoteConnIDForPath(id pathID, retainDisplaced bool) (displacedCIDID, bool) {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()

	h.assertNotClosed()
	if h.pathCIDs != nil {
		return 0, false
	}
	if h.activeConnectionID.Len() == 0 {
		return 0, true
	}

	entry, ok := h.pathProbing[id]
	fromQueue := false
	if ok {
		delete(h.pathProbing, id)
	} else {
		if len(h.queue) == 0 {
			return 0, false
		}
		entry = h.queue[0]
		h.queue = h.queue[1:]
		h.highestProbingID = max(h.highestProbingID, entry.SequenceNumber)
		fromQueue = true
	}

	var lease displacedCIDID
	if retainDisplaced {
		if h.displaced == nil {
			h.displaced = make(map[displacedCIDID]displacedConnID)
		}
		h.nextDisplacedID++
		lease = h.nextDisplacedID
		displaced := displacedConnID{
			seq:    h.activeSequenceNumber,
			connID: h.activeConnectionID,
		}
		if h.activeStatelessResetToken != nil {
			displaced.resetToken = *h.activeStatelessResetToken
			displaced.hasResetToken = true
		}
		h.displaced[lease] = displaced
	} else {
		h.queueControlFrame(&wire.RetireConnectionIDFrame{
			SequenceNumber: h.activeSequenceNumber,
		})
		h.highestRetired = max(h.highestRetired, h.activeSequenceNumber+1)
		if h.activeStatelessResetToken != nil {
			h.removeStatelessResetToken(*h.activeStatelessResetToken)
		}
	}

	h.activeSequenceNumber = entry.SequenceNumber
	h.activeConnectionID = entry.ConnectionID
	h.activeConnectionIDUsed = false
	token := entry.StatelessResetToken
	h.activeStatelessResetToken = &token
	h.packetsSinceLastChange = 0
	h.packetsPerConnectionID = protocol.PacketsPerConnectionID/2 + uint32(h.rand.Int31n(protocol.PacketsPerConnectionID))
	if fromQueue {
		h.addStatelessResetToken(token)
	}
	if h.onActiveConnIDChange != nil {
		h.onActiveConnIDChange(h.activeConnectionID)
	}
	return lease, true
}

func (h *connIDManager) RetireConnIDForPath(pathID pathID) {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()

	entry, ok := h.pathProbing[pathID]
	if !ok {
		return
	}
	h.queueControlFrame(&wire.RetireConnectionIDFrame{
		SequenceNumber: entry.SequenceNumber,
	})
	h.highestRetired = max(h.highestRetired, entry.SequenceNumber+1)
	h.removeStatelessResetToken(entry.StatelessResetToken)
	delete(h.pathProbing, pathID)
}

func (h *connIDManager) usesZeroLengthConnID() bool {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()
	return !h.closed && h.pathCIDs == nil && h.activeConnectionID.Len() == 0
}

// HasDisplacedConnID reports whether GetDisplacedConnID(id) would succeed
// without consuming a spare CID or arming its stateless reset token.
func (h *connIDManager) HasDisplacedConnID(id displacedCIDID) bool {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()

	h.assertNotClosed()
	if id == 0 || h.pathCIDs != nil {
		return false
	}
	if h.activeConnectionID.Len() == 0 {
		return true
	}
	if _, ok := h.displaced[id]; ok {
		return true
	}
	return len(h.queue) > 0
}

// GetDisplacedConnID returns the retained displaced CID for lease id, or
// allocates an unused spare replacement if peer RetirePriorTo retired it.
func (h *connIDManager) GetDisplacedConnID(id displacedCIDID) (protocol.ConnectionID, bool) {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()

	h.assertNotClosed()
	if id == 0 || h.pathCIDs != nil {
		return protocol.ConnectionID{}, false
	}
	if h.activeConnectionID.Len() == 0 {
		return protocol.ConnectionID{}, true
	}
	if entry, ok := h.displaced[id]; ok {
		return entry.connID, true
	}
	if len(h.queue) == 0 {
		return protocol.ConnectionID{}, false
	}
	front := h.queue[0]
	h.queue = h.queue[1:]
	if h.displaced == nil {
		h.displaced = make(map[displacedCIDID]displacedConnID)
	}
	h.displaced[id] = displacedConnID{
		seq:           front.SequenceNumber,
		connID:        front.ConnectionID,
		resetToken:    front.StatelessResetToken,
		hasResetToken: true,
	}
	h.highestProbingID = max(h.highestProbingID, front.SequenceNumber)
	h.addStatelessResetToken(front.StatelessResetToken)
	return front.ConnectionID, true
}

func (h *connIDManager) RetireDisplacedConnID(id displacedCIDID) {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()

	entry, ok := h.displaced[id]
	if !ok {
		return
	}
	h.queueControlFrame(&wire.RetireConnectionIDFrame{
		SequenceNumber: entry.seq,
	})
	h.highestRetired = max(h.highestRetired, entry.seq+1)
	if entry.hasResetToken {
		h.removeStatelessResetToken(entry.resetToken)
	}
	delete(h.displaced, id)
}

func (h *connIDManager) IsActiveStatelessResetToken(token protocol.StatelessResetToken) bool {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()

	if h.pathCIDs != nil {
		for _, set := range h.pathCIDs {
			for _, entry := range set.records {
				if entry.detectsReset() && entry.StatelessResetToken == token {
					return true
				}
			}
		}
		return false
	}
	if h.activeStatelessResetToken != nil {
		if *h.activeStatelessResetToken == token {
			return true
		}
	}
	if h.pathProbing != nil {
		for _, entry := range h.pathProbing {
			if entry.StatelessResetToken == token {
				return true
			}
		}
	}
	if h.displaced != nil {
		for _, entry := range h.displaced {
			if entry.hasResetToken && entry.resetToken == token {
				return true
			}
		}
	}
	return false
}

// Using the connIDManager after it has been closed can have disastrous effects:
// If the connection ID is rotated, a new entry would be inserted into the packet handler map,
// leading to a memory leak of the connection struct.
// See https://github.com/quic-go/quic-go/pull/4852 for more details.
func (h *connIDManager) assertNotClosed() {
	if h.closed {
		panic("connection ID manager is closed")
	}
}
