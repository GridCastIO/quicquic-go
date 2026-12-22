package quic

import (
	"errors"
	"iter"
	"math"
	"sync/atomic"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

var errPathCIDCapacity = errors.New("local path CID retention capacity exhausted")

const maxPathCIDRecords = 16

// noPathCID is the active sequence of a path with no live CID. No peer can announce it.
const noPathCID = math.MaxUint64

type receivedPathCID struct {
	newConnID
	hasToken bool
	used     bool
	retired  bool
	expiry   monotime.Time
}

func (c receivedPathCID) detectsReset() bool { return c.hasToken && c.used && !c.retired }

type receivedPathCIDs struct {
	records map[uint64]receivedPathCID
	active  uint64
	// retirePrior is the peer's threshold, or the ordinary owner's at activation: every
	// live record below it retires. Writers read it through connIDPermit. Path zero keeps
	// the ordinary owner's, so packets queued before activation stay covered.
	retirePrior *atomic.Uint64
	horizon     uint64 // exclusive cutoff from local retirement, below which unheld sequences are declined
	terminal    bool
}

// pathPermit returns the permit for a packet built with a path's current CID. A path
// the peer has issued none for builds no packets, so its empty permit guards nothing.
func (h *connIDManager) pathPermit(id protocol.PathID) connIDPermit {
	set := h.pathCIDs[id]
	if set == nil {
		return connIDPermit{}
	}
	return connIDPermit{retirePriorTo: set.retirePrior, sequence: set.active}
}

// pathPermitFor returns the permit for a packet built with any live CID a path holds. A
// probe's need not be the path's current one. Path zero can hold one CID under two
// sequence numbers since before activation, and it stays usable until both retire. A CID
// without a live record counts as the oldest sequence number, as in permitForPath.
func (h *connIDManager) pathPermitFor(id protocol.PathID, connID protocol.ConnectionID) connIDPermit {
	set := h.pathCIDs[id]
	if set == nil {
		return connIDPermit{}
	}
	permit := connIDPermit{retirePriorTo: set.retirePrior}
	for seq, entry := range set.records {
		if entry.ConnectionID == connID && !entry.retired {
			permit.sequence = max(permit.sequence, seq)
		}
	}
	return permit
}

func (h *connIDManager) enablePathCIDs(queueControlFrame func(wire.Frame)) {
	h.queuePathControlFrame = queueControlFrame
	initial := receivedPathCID{used: h.activeConnectionIDUsed, newConnID: newConnID{SequenceNumber: h.activeSequenceNumber, ConnectionID: h.activeConnectionID}}
	if h.activeStatelessResetToken != nil {
		initial.StatelessResetToken, initial.hasToken = *h.activeStatelessResetToken, true
		if !initial.detectsReset() {
			h.removeStatelessResetToken(initial.StatelessResetToken)
		}
	}
	set := &receivedPathCIDs{records: map[uint64]receivedPathCID{h.activeSequenceNumber: initial}, active: h.activeSequenceNumber, retirePrior: &h.peerRetirePriorTo}
	set.retirePrior.Store(max(h.activeSequenceNumber, h.peerRetirePriorTo.Load(), h.horizon))
	for _, entry := range h.queue {
		set.records[entry.SequenceNumber] = receivedPathCID{newConnID: entry, hasToken: true}
	}
	h.queue = nil
	h.activeStatelessResetToken = nil
	h.pathCIDs = map[protocol.PathID]*receivedPathCIDs{0: set}
}

func (h *connIDManager) addPathCID(f *wire.PathNewConnectionIDFrame, expiry monotime.Time) error {
	h.assertNotClosed()
	set := h.pathCIDs[f.PathID]
	if set == nil {
		set = &receivedPathCIDs{records: make(map[uint64]receivedPathCID), retirePrior: new(atomic.Uint64)}
		h.pathCIDs[f.PathID] = set
	}
	if set.terminal {
		return nil
	}
	old, exists := set.records[f.SequenceNumber]
	if exists && (old.ConnectionID != f.ConnectionID || (old.hasToken && old.StatelessResetToken != f.StatelessResetToken)) {
		return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "conflicting path connection ID"}
	}
	floor := max(set.retirePrior.Load(), f.RetirePriorTo)
	// Expiry forgets a retired record, so the cutoff alone tells that a sequence may
	// already have been retired here. Live records below it are held and stay usable.
	admit := !exists && f.SequenceNumber >= max(floor, set.horizon)
	active := 0
	// A retired record awaits its expiry, and the peer no longer counts it as active.
	for seq, entry := range set.records {
		if seq >= floor && !entry.retired {
			active++
		}
	}
	if admit {
		active++
	}
	if active > 4 {
		return &qerr.TransportError{ErrorCode: qerr.ConnectionIDLimitError}
	}
	if !exists && f.SequenceNumber >= floor { // declined announcements included
		for _, other := range h.pathCIDs {
			for _, entry := range other.records {
				if entry.ConnectionID == f.ConnectionID {
					return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "connection ID reused for another path or sequence"}
				}
			}
		}
	}
	// A full store refuses the new CID, but the announcement still retires what it covers.
	full := admit && len(set.records) == maxPathCIDRecords
	if admit && !full {
		set.records[f.SequenceNumber] = receivedPathCID{newConnID: newConnID{SequenceNumber: f.SequenceNumber, ConnectionID: f.ConnectionID, StatelessResetToken: f.StatelessResetToken}, hasToken: true}
	} else if exists && !old.hasToken {
		old.hasToken, old.StatelessResetToken = true, f.StatelessResetToken
		set.records[f.SequenceNumber] = old
		if old.detectsReset() {
			h.addStatelessResetToken(f.StatelessResetToken)
		}
	}
	for seq, entry := range set.records {
		if seq < floor && !entry.retired {
			if entry.detectsReset() {
				h.removeStatelessResetToken(entry.StatelessResetToken)
			}
			entry.retired, entry.expiry = true, expiry
			set.records[seq] = entry
			h.queuePathControlFrame(&wire.PathRetireConnectionIDFrame{PathID: f.PathID, SequenceNumber: seq})
		}
	}
	set.retirePrior.Store(floor)
	if f.SequenceNumber < floor || (!exists && !admit) {
		h.queuePathControlFrame(&wire.PathRetireConnectionIDFrame{PathID: f.PathID, SequenceNumber: f.SequenceNumber})
	}
	if entry, ok := set.records[set.active]; !ok || entry.retired {
		// A declined announcement can retire the last live CID. The path then has no
		// destination until the peer announces one.
		set.active = noPathCID
		for seq, entry := range set.records {
			if !entry.retired && seq < set.active {
				set.active = seq
			}
		}
		if f.PathID == 0 && h.onActiveConnIDChange != nil {
			if active, ok := set.records[set.active]; ok && !active.retired {
				h.onActiveConnIDChange(active.ConnectionID)
			}
		}
	}
	if full {
		return errPathCIDCapacity
	}
	return nil
}

// pathDestination selects a peer CID for a probe on id. A new tuple on an
// established path takes an unused CID when one exists, so tuples stay unlinkable.
// Selection grants no reset-detection authority; registration records use.
func (h *connIDManager) pathDestination(id protocol.PathID, fresh bool) (protocol.ConnectionID, bool) {
	set := h.pathCIDs[id]
	if set == nil {
		return protocol.ConnectionID{}, false
	}
	if entry, ok := set.records[set.active]; ok && !entry.retired && !fresh {
		return entry.ConnectionID, true
	}
	var selected protocol.ConnectionID
	var seq uint64
	found := false
	for candidate, entry := range set.records {
		if entry.retired || entry.used || candidate == set.active {
			continue
		}
		if !found || candidate < seq {
			selected, seq, found = entry.ConnectionID, candidate, true
		}
	}
	return selected, found
}

// armedResetTokens lists the tokens a newly attached transport has to detect.
func (h *connIDManager) armedResetTokens() []protocol.StatelessResetToken {
	var tokens []protocol.StatelessResetToken
	for _, set := range h.pathCIDs {
		for _, entry := range set.records {
			if entry.detectsReset() {
				tokens = append(tokens, entry.StatelessResetToken)
			}
		}
	}
	return tokens
}

// retirePathDestination retires a CID a tuple no longer uses, so the peer can issue
// another. The path's current CID stays, as does any record already retired.
func (h *connIDManager) retirePathDestination(id protocol.PathID, cid protocol.ConnectionID, expiry monotime.Time) {
	set := h.pathCIDs[id]
	if set == nil {
		return
	}
	for seq, entry := range set.records {
		if entry.ConnectionID == cid && !entry.retired && seq != set.active {
			if entry.detectsReset() {
				h.removeStatelessResetToken(entry.StatelessResetToken)
			}
			entry.retired, entry.expiry = true, expiry
			set.records[seq] = entry
			set.horizon = max(set.horizon, seq+1)
			h.queuePathControlFrame(&wire.PathRetireConnectionIDFrame{PathID: id, SequenceNumber: seq})
			return
		}
	}
}

// activatePathDestination makes cid current at a cutover and retires the old one. A
// CID retired since it was chosen stays out, and the path keeps its current CID.
func (h *connIDManager) activatePathDestination(id protocol.PathID, cid protocol.ConnectionID, expiry monotime.Time) {
	set := h.pathCIDs[id]
	if set == nil {
		return
	}
	for seq, entry := range set.records {
		if entry.ConnectionID == cid && !entry.retired {
			old := set.records[set.active].ConnectionID
			set.active = seq
			if old != cid {
				h.retirePathDestination(id, old, expiry)
				if id == 0 && h.onActiveConnIDChange != nil {
					h.onActiveConnIDChange(cid)
				}
			}
			return
		}
	}
}

// pathDestinationUsable refuses a CID that was retired after a candidate chose it.
func (h *connIDManager) pathDestinationUsable(id protocol.PathID, cid protocol.ConnectionID) bool {
	if set := h.pathCIDs[id]; set != nil {
		for _, entry := range set.records {
			if entry.ConnectionID == cid {
				return !entry.retired
			}
		}
	}
	return false
}

// notePathProbe records use when a probe registers, like ordinary emission.
func (h *connIDManager) notePathProbe(id protocol.PathID, cid protocol.ConnectionID) {
	set := h.pathCIDs[id]
	if set == nil {
		return
	}
	for seq, entry := range set.records {
		if entry.ConnectionID == cid && !entry.used && !entry.retired {
			entry.used = true
			set.records[seq] = entry
			if entry.detectsReset() {
				h.addStatelessResetToken(entry.StatelessResetToken)
			}
			return
		}
	}
}

func (h *connIDManager) releasePathCIDs(id protocol.PathID) {
	if set := h.pathCIDs[id]; set != nil {
		for _, entry := range set.records {
			if entry.detectsReset() {
				h.removeStatelessResetToken(entry.StatelessResetToken)
			}
		}
		delete(h.pathCIDs, id)
	}
}

func (h *connIDManager) expirePathCIDs(now monotime.Time) {
	for _, set := range h.pathCIDs {
		if set.terminal {
			continue
		}
		for seq, entry := range set.records {
			if entry.retired && !entry.expiry.After(now) {
				delete(set.records, seq)
			}
		}
	}
}

func (m *connIDGenerator) retirePathCID(f *wire.PathRetireConnectionIDFrame, dest protocol.ConnectionID, expiry monotime.Time) error {
	set := m.pathCIDs[f.PathID]
	if set == nil || f.SequenceNumber >= set.next {
		return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "retired an unissued path connection ID"}
	}
	cid, ok := set.active[f.SequenceNumber]
	if !ok {
		return nil
	}
	if cid == dest {
		return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "retired the packet destination connection ID"}
	}
	delete(set.active, f.SequenceNumber)
	set.retiring = append(set.retiring, connIDToRetire{t: expiry, connID: cid})
	return m.issuePathCIDs(f.PathID, uint64(len(set.active))+1)
}

func (m *connIDGenerator) expirePathCIDs(now monotime.Time) {
	for _, set := range m.pathCIDs {
		if set.terminal {
			continue
		}
		retained := set.retiring[:0]
		for _, entry := range set.retiring {
			if entry.t.After(now) {
				retained = append(retained, entry)
			} else {
				m.connRunners.RemoveConnectionID(entry.connID)
			}
		}
		set.retiring = retained
	}
}

// pathRoutes includes terminal paths until reclamation. Path zero already
// owns the active source map and any retirements inherited at activation.
func (m *connIDGenerator) pathRoutes() iter.Seq[pathRouteEntry] {
	return func(yield func(pathRouteEntry) bool) {
		for id, set := range m.pathCIDs {
			for _, cid := range set.active {
				if !yield(pathRouteEntry{id: cid, path: id}) {
					return
				}
			}
			for _, entry := range set.retiring {
				if !yield(pathRouteEntry{id: entry.connID, path: id}) {
					return
				}
			}
		}
	}
}
