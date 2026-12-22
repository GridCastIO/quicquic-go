package quic

import (
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

// maxRetiredConnIDs is the maximum number of unacknowledged RETIRE_CONNECTION_ID frames allowed when processing NEW_CONNECTION_ID frames.
const maxRetiredConnIDs = 32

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

// connIDPermit allows submitting a datagram built with one destination connection
// ID. The peer revokes it by retiring that ID's sequence number. The connection
// goroutine captures it when it builds the datagram, and the native endpoint and the
// default send queue check it before every submission. A send batch is one submission.
// The zero value is not subject to retirement.
type connIDPermit struct {
	retirePriorTo *atomic.Uint64
	sequence      uint64
}

func (p connIDPermit) valid() bool {
	return p.retirePriorTo == nil || p.sequence >= p.retirePriorTo.Load()
}

type connIDManager struct {
	pathCIDs map[protocol.PathID]*receivedPathCIDs
	queue    []newConnID

	pathMx          sync.Mutex
	pathProbing     map[pathID]newConnID               // initialized lazily
	nextDisplacedID displacedCIDID                     // monotonic lease IDs for displaced active CIDs
	displaced       map[displacedCIDID]displacedConnID // initialized lazily
	retireQueue     []*connIDRetirement
	retireInFlight  []*connIDRetirement
	hasRetireFrames atomic.Bool // true iff len(retireQueue) > 0; written under pathMx

	handshakeComplete         bool
	activeSequenceNumber      uint64
	peerRetirePriorTo         atomic.Uint64 // highest RetirePriorTo threshold received from peer; written under pathMx, read by the send writers through connIDPermit. Multipath activation hands it to path zero (see receivedPathCIDs)
	horizon                   uint64        // exclusive cutoff below which unheld sequences are declined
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
	queuePathControlFrame     func(wire.Frame) // multipath PATH_RETIRE_CONNECTION_ID frames only; connection goroutine only, never called under pathMx
	onActiveConnIDChange      func(protocol.ConnectionID)

	closed bool
}

func newConnIDManager(
	initialDestConnID protocol.ConnectionID,
	addStatelessResetToken func(protocol.StatelessResetToken),
	removeStatelessResetToken func(protocol.StatelessResetToken),
	onActiveConnIDChange func(protocol.ConnectionID),
) *connIDManager {
	return &connIDManager{
		activeConnectionID:        initialDestConnID,
		addStatelessResetToken:    addStatelessResetToken,
		removeStatelessResetToken: removeStatelessResetToken,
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

	prevPeerRetirePriorTo := h.peerRetirePriorTo.Load()
	prevActiveSeq := h.activeSequenceNumber
	prevQueueLen := len(h.queue)
	prevUnacked := len(h.retireQueue) + len(h.retireInFlight)

	if err := h.add(f); err != nil {
		return err
	}
	if !h.activeEligibleLocked() && len(h.queue) > 0 {
		h.updateConnectionIDLocked()
	}
	live := len(h.queue) + len(h.pathProbing) + len(h.displaced)
	if h.activeEligibleLocked() && h.activeConnectionID.Len() > 0 {
		live++
	}
	if live > protocol.MaxActiveConnectionIDs {
		return &qerr.TransportError{ErrorCode: qerr.ConnectionIDLimitError}
	}
	unacked := len(h.retireQueue) + len(h.retireInFlight)
	changed := h.peerRetirePriorTo.Load() != prevPeerRetirePriorTo ||
		h.activeSequenceNumber != prevActiveSeq ||
		len(h.queue) != prevQueueLen ||
		unacked != prevUnacked
	if changed && unacked > maxRetiredConnIDs {
		return &qerr.TransportError{
			ErrorCode:    qerr.ConnectionIDLimitError,
			ErrorMessage: "too many unacknowledged RETIRE_CONNECTION_ID frames",
		}
	}
	return nil
}

func (h *connIDManager) activeEligibleLocked() bool {
	if h.closed || h.pathCIDs != nil {
		return false
	}
	return h.activeConnectionID.Len() == 0 || h.activeSequenceNumber >= h.peerRetirePriorTo.Load()
}

func checkConnIDConflict(
	seq uint64,
	haveCID protocol.ConnectionID,
	haveToken *protocol.StatelessResetToken,
	gotCID protocol.ConnectionID,
	gotToken protocol.StatelessResetToken,
) error {
	if haveCID != gotCID {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: fmt.Sprintf("received conflicting connection IDs for sequence number %d", seq),
		}
	}
	if haveToken != nil && *haveToken != gotToken {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: fmt.Sprintf("received conflicting stateless reset tokens for sequence number %d", seq),
		}
	}
	return nil
}

// matchLiveHolderLocked checks whether seq is currently held by any live owner
// (eligible active CID, pathProbing, displaced, or spare queue) and enforces
// CID and stateless-reset-token consistency for duplicates.
func (h *connIDManager) matchLiveHolderLocked(f *wire.NewConnectionIDFrame) (held bool, err error) {
	if h.activeEligibleLocked() && f.SequenceNumber == h.activeSequenceNumber {
		return true, checkConnIDConflict(
			f.SequenceNumber,
			h.activeConnectionID,
			h.activeStatelessResetToken,
			f.ConnectionID,
			f.StatelessResetToken,
		)
	}
	for _, entry := range h.pathProbing {
		if entry.SequenceNumber == f.SequenceNumber {
			tok := entry.StatelessResetToken
			return true, checkConnIDConflict(f.SequenceNumber, entry.ConnectionID, &tok, f.ConnectionID, f.StatelessResetToken)
		}
	}
	for _, entry := range h.displaced {
		if entry.seq == f.SequenceNumber {
			var tok *protocol.StatelessResetToken
			if entry.hasResetToken {
				t := entry.resetToken
				tok = &t
			}
			return true, checkConnIDConflict(f.SequenceNumber, entry.connID, tok, f.ConnectionID, f.StatelessResetToken)
		}
	}
	for _, entry := range h.queue {
		if entry.SequenceNumber == f.SequenceNumber {
			tok := entry.StatelessResetToken
			return true, checkConnIDConflict(f.SequenceNumber, entry.ConnectionID, &tok, f.ConnectionID, f.StatelessResetToken)
		}
	}
	return false, nil
}

func (h *connIDManager) add(f *wire.NewConnectionIDFrame) error {
	if h.activeConnectionID.Len() == 0 {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "received NEW_CONNECTION_ID frame but zero-length connection IDs are in use",
		}
	}

	// 1. Apply any increased peer RetirePriorTo threshold uniformly across all
	// live holders before duplicate or reordered-frame classification.
	if f.RetirePriorTo > h.peerRetirePriorTo.Load() {
		oldThreshold := h.peerRetirePriorTo.Load()
		h.peerRetirePriorTo.Store(f.RetirePriorTo)
		h.horizon = max(h.horizon, f.RetirePriorTo)

		for id, entry := range h.pathProbing {
			if entry.SequenceNumber < h.peerRetirePriorTo.Load() {
				h.retireLocked(entry.SequenceNumber)
				h.removeStatelessResetToken(entry.StatelessResetToken)
				delete(h.pathProbing, id)
			}
		}
		for id, entry := range h.displaced {
			if entry.seq < h.peerRetirePriorTo.Load() {
				h.retireLocked(entry.seq)
				if entry.hasResetToken {
					h.removeStatelessResetToken(entry.resetToken)
				}
				delete(h.displaced, id)
			}
		}
		var newQueue []newConnID
		for _, entry := range h.queue {
			if entry.SequenceNumber >= h.peerRetirePriorTo.Load() {
				newQueue = append(newQueue, entry)
			} else {
				h.retireLocked(entry.SequenceNumber)
			}
		}
		h.queue = newQueue
		if h.activeSequenceNumber >= oldThreshold && h.activeSequenceNumber < h.peerRetirePriorTo.Load() {
			h.retireLocked(h.activeSequenceNumber)
			h.horizon = max(h.horizon, h.activeSequenceNumber+1)
			if h.activeStatelessResetToken != nil {
				h.removeStatelessResetToken(*h.activeStatelessResetToken)
				h.activeStatelessResetToken = nil
			}
		}
	}

	// 2. Check the incoming sequence against all four live holders (including
	// queued spares) before declining unheld sequences below horizon.
	// Note: reserving or promoting a candidate does not advance horizon to that
	// candidate's sequence, so a delayed never-seen sequence below a candidate
	// reservation (>= horizon) is deliberately admitted as a spare.
	held, err := h.matchLiveHolderLocked(f)
	if err != nil {
		return err
	}
	if held {
		return nil
	}
	if f.SequenceNumber < h.horizon {
		h.retireLocked(f.SequenceNumber)
		return nil
	}
	return h.addConnectionID(f.SequenceNumber, f.ConnectionID, f.StatelessResetToken)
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
	h.pathMx.Lock()
	defer h.pathMx.Unlock()
	h.updateConnectionIDLocked()
}

// updateConnectionIDLocked rotates or restores the active destination CID.
// Callers must hold h.pathMx.
func (h *connIDManager) updateConnectionIDLocked() {
	h.assertNotClosed()
	if h.activeEligibleLocked() {
		h.retireLocked(h.activeSequenceNumber)
		h.horizon = max(h.horizon, h.activeSequenceNumber+1)
		if h.activeStatelessResetToken != nil {
			h.removeStatelessResetToken(*h.activeStatelessResetToken)
		}
	}

	front := h.queue[0]
	h.queue = h.queue[1:]
	h.activeSequenceNumber = front.SequenceNumber
	h.horizon = max(h.horizon, front.SequenceNumber)
	h.activeConnectionID = front.ConnectionID
	h.activeConnectionIDUsed = false
	token := front.StatelessResetToken
	h.activeStatelessResetToken = &token
	h.packetsSinceLastChange = 0
	h.packetsPerConnectionID = protocol.PacketsPerConnectionID/2 + uint32(h.rand.Int31n(protocol.PacketsPerConnectionID))
	h.addStatelessResetToken(token)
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

// retireLocked queues a RETIRE_CONNECTION_ID frame, unless one for this sequence number is queued or in flight,
// which happens when the peer retransmits a NEW_CONNECTION_ID frame for a retired connection ID.
// Callers must hold h.pathMx.
func (h *connIDManager) retireLocked(seq uint64) {
	matches := func(r *connIDRetirement) bool { return r.seq == seq }
	if slices.ContainsFunc(h.retireQueue, matches) || slices.ContainsFunc(h.retireInFlight, matches) {
		return
	}
	h.retireQueue = append(h.retireQueue, &connIDRetirement{manager: h, seq: seq})
	h.hasRetireFrames.Store(true)
}

func (h *connIDManager) HasRetireConnectionIDFrame() bool {
	return h.hasRetireFrames.Load()
}

func (h *connIDManager) GetRetireConnectionIDFrame(maxLen protocol.ByteCount, v protocol.Version) (ackhandler.Frame, bool) {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()

	if len(h.retireQueue) == 0 {
		return ackhandler.Frame{}, false
	}
	r := h.retireQueue[0]
	f := &wire.RetireConnectionIDFrame{SequenceNumber: r.seq}
	if f.Length(v) > maxLen {
		return ackhandler.Frame{}, false
	}
	h.retireQueue = slices.Delete(h.retireQueue, 0, 1)
	h.hasRetireFrames.Store(len(h.retireQueue) > 0)
	r.current = f
	h.retireInFlight = append(h.retireInFlight, r)
	return ackhandler.Frame{Frame: f, Handler: r}, true
}

func (h *connIDManager) shouldUpdateConnID() bool {
	if !h.activeEligibleLocked() {
		return len(h.queue) > 0
	}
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
// rotating it. It returns false when closed, when path 0 has no active record,
// or when the peer has withdrawn the nonzero active destination CID via
// RetirePriorTo and no replacement is available yet.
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
	if !h.activeEligibleLocked() {
		return protocol.ConnectionID{}, false
	}
	return h.activeConnectionID, true
}

func (h *connIDManager) hasActiveDestConnID() bool {
	_, ok := h.currentDestConnID()
	return ok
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
		h.pathMx.Lock()
		if h.shouldUpdateConnID() {
			h.updateConnectionIDLocked()
		}
		h.pathMx.Unlock()
	}
	return h.activeConnectionID
}

// permitAt returns the permit for a sequence number on an ordinary connection.
// Negotiated multipath tracks retirement per path (see pathDestination).
func (h *connIDManager) permitAt(sequence uint64) connIDPermit {
	if h.pathCIDs != nil {
		return connIDPermit{}
	}
	return connIDPermit{retirePriorTo: &h.peerRetirePriorTo, sequence: sequence}
}

// activePermit returns the permit for the active connection ID, without rotating it.
func (h *connIDManager) activePermit() connIDPermit {
	if set := h.pathCIDs[0]; set != nil {
		return connIDPermit{retirePriorTo: set.retirePrior, sequence: set.active}
	}
	return h.permitAt(h.activeSequenceNumber)
}

// nextPermit returns the permit for the next packet built with Get, which may
// rotate the connection ID first (see Peek).
func (h *connIDManager) nextPermit() connIDPermit {
	if h.pathCIDs == nil && h.shouldUpdateConnID() {
		return h.permitAt(h.queue[0].SequenceNumber)
	}
	return h.activePermit()
}

// permitForPath returns the permit for the connection ID that GetConnIDForPath
// reserved for a path. It is found by path, because the peer may have issued the same
// connection ID under several sequence numbers. Closing a client path can release the
// reservation concurrently. A missing reservation counts as the oldest sequence
// number, so any peer retirement revokes the packet.
func (h *connIDManager) permitForPath(id pathID) connIDPermit {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()
	return h.permitAt(h.pathProbing[id].SequenceNumber)
}

// permitForDisplaced is permitForPath for a connection ID that GetDisplacedConnID returned.
func (h *connIDManager) permitForDisplaced(id displacedCIDID) connIDPermit {
	h.pathMx.Lock()
	defer h.pathMx.Unlock()
	return h.permitAt(h.displaced[id].seq)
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
	h.addStatelessResetToken(front.StatelessResetToken)
	return front.ConnectionID, true
}

// PromoteConnIDForPath transfers candidate id's eligible destination CID (or a
// spare replacement if its reservation was retired) into active ownership.
// When retainDisplaced is true and the displaced active CID is still eligible,
// it is retained under the returned lease instead of retiring immediately so
// queued responses for the prior tuple can still emit before retirement.
// When the active CID was already withdrawn by peer RetirePriorTo, promotion
// installs the candidate's eligible CID and returns no displaced lease.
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
		fromQueue = true
	}

	var lease displacedCIDID
	if h.activeEligibleLocked() {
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
			h.retireLocked(h.activeSequenceNumber)
			h.horizon = max(h.horizon, h.activeSequenceNumber+1)
			if h.activeStatelessResetToken != nil {
				h.removeStatelessResetToken(*h.activeStatelessResetToken)
			}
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
	h.retireLocked(entry.SequenceNumber)
	h.horizon = max(h.horizon, entry.SequenceNumber+1)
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
	h.retireLocked(entry.seq)
	h.horizon = max(h.horizon, entry.seq+1)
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

// A retirement is shared by retransmissions. A later NEW_CONNECTION_ID for
// the same sequence after acknowledgment creates a distinct retirement.
type connIDRetirement struct {
	manager *connIDManager
	seq     uint64
	current *wire.RetireConnectionIDFrame // only this transmission can requeue the retirement
}

func (r *connIDRetirement) OnAcked(wire.Frame) { r.AcknowledgeRetirement() }

func (r *connIDRetirement) AcknowledgeRetirement() {
	h := r.manager
	h.pathMx.Lock()
	defer h.pathMx.Unlock()
	if i := slices.Index(h.retireInFlight, r); i >= 0 {
		h.retireInFlight = slices.Delete(h.retireInFlight, i, i+1)
		r.current = nil
	} else if i := slices.Index(h.retireQueue, r); i >= 0 {
		h.retireQueue = slices.Delete(h.retireQueue, i, i+1)
		h.hasRetireFrames.Store(len(h.retireQueue) > 0)
	}
}

func (r *connIDRetirement) OnLost(f wire.Frame) {
	h := r.manager
	h.pathMx.Lock()
	defer h.pathMx.Unlock()
	if r.current == nil || r.current != f {
		return
	}
	r.current = nil
	i := slices.Index(h.retireInFlight, r)
	h.retireInFlight = slices.Delete(h.retireInFlight, i, i+1)
	h.retireQueue = append(h.retireQueue, r)
	h.hasRetireFrames.Store(true)
}
