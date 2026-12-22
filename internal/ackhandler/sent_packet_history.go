package ackhandler

import (
	"fmt"
	"iter"
	"slices"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	list "github.com/GridCastIO/quicquic-go/internal/utils/linkedlist"
)

const maxSkippedPackets = 4

type sentPacketHistory struct {
	// Exact local PTO evidence, owned by this history.
	// Queries and additions are O(1); removing the winner eagerly refills in O(H).
	// Repeated adversarial winner removals can still cost O(H²).
	localPTOTracked bool
	localPTOWinner  *packet
	packets         []*packet
	skippedPackets  []protocol.PacketNumber
	// Derived local evidence, bounded by the retained history span. Pending and
	// proven-unsubmitted PNs do not contribute to packet-distance recovery.
	unqualifiedLocal localPacketRanks
	// Unresolved token membership follows physical slots, including interior holes.
	// It is independent of packet-distance qualification and allocated only locally.
	unresolvedLocal    []bool
	numUnresolvedLocal int
	// Keep probes in send order for timeouts, with indexed O(1) removal on ACKs.
	pathProbePackets list.List[packetWithPacketNumber]
	pathProbeIndex   map[protocol.PacketNumber]*list.Element[packetWithPacketNumber]

	// Packets removed before their default-queue write settled. Packet distance and
	// BBR evidence can outlast them, so a later revocation still needs their numbers.
	unsettled []unsettledPacket

	numOutstanding int

	firstPacketNumber   protocol.PacketNumber
	highestPacketNumber protocol.PacketNumber
}

type unsettledPacket struct {
	pn       protocol.PacketNumber
	position lossPosition
}

func newSentPacketHistory(isAppData bool) *sentPacketHistory {
	h := &sentPacketHistory{
		highestPacketNumber: protocol.InvalidPacketNumber,
		firstPacketNumber:   protocol.InvalidPacketNumber,
	}
	if isAppData {
		h.packets = make([]*packet, 0, 32)
		h.skippedPackets = make([]protocol.PacketNumber, 0, maxSkippedPackets)
	} else {
		h.packets = make([]*packet, 0, 6)
	}
	return h
}

func (h *sentPacketHistory) checkSequentialPacketNumberUse(pn protocol.PacketNumber) {
	if h.highestPacketNumber != protocol.InvalidPacketNumber {
		if pn != h.highestPacketNumber+1 {
			panic("non-sequential packet number use")
		}
	}
	h.highestPacketNumber = pn
	if len(h.packets) == 0 {
		h.firstPacketNumber = pn
	}
}

func (h *sentPacketHistory) SkippedPacket(pn protocol.PacketNumber) {
	h.checkSequentialPacketNumberUse(pn)
	if len(h.packets) > 0 {
		h.appendPacket(nil, false)
	}
	if len(h.skippedPackets) == maxSkippedPackets {
		h.skippedPackets = slices.Delete(h.skippedPackets, 0, 1)
	}
	h.skippedPackets = append(h.skippedPackets, pn)
}

func (h *sentPacketHistory) SentPacket(pn protocol.PacketNumber, p *packet) {
	h.checkSequentialPacketNumberUse(pn)
	h.appendPacket(p, p.local != nil)
	if p.local != nil {
		h.unqualifiedLocal.exclude(pn)
	}
	if p.local != nil && !h.localPTOTracked {
		h.localPTOTracked = true
		h.refillLocalPTO()
	} else {
		h.localPTOChanged(p)
	}
	if p.Outstanding() {
		h.numOutstanding++
	}
}

func (h *sentPacketHistory) SentPathProbePacket(pn protocol.PacketNumber, p *packet) {
	h.checkSequentialPacketNumberUse(pn)
	h.appendPacket(&packet{isPathProbePacket: true}, false)
	if h.pathProbeIndex == nil {
		h.pathProbeIndex = make(map[protocol.PacketNumber]*list.Element[packetWithPacketNumber])
	}
	h.pathProbeIndex[pn] = h.pathProbePackets.PushBack(packetWithPacketNumber{PacketNumber: pn, packet: p})
}

func (h *sentPacketHistory) appendPacket(p *packet, unresolved bool) {
	h.packets = append(h.packets, p)
	if !unresolved && h.unresolvedLocal == nil {
		return
	}
	if cap(h.unresolvedLocal) < len(h.packets) {
		members := make([]bool, len(h.packets)-1, cap(h.packets))
		copy(members, h.unresolvedLocal)
		h.unresolvedLocal = members
	}
	h.unresolvedLocal = append(h.unresolvedLocal, unresolved)
	if unresolved {
		h.numUnresolvedLocal++
	}
}

// completeLocal consumes membership only after the handler validates the token
// and current space epoch. A packet pointer may already have become a hole.
func (h *sentPacketHistory) completeLocal(pn protocol.PacketNumber) {
	if i, ok := h.getIndex(pn); ok && h.unresolvedLocal != nil && h.unresolvedLocal[i] {
		h.unresolvedLocal[i] = false
		h.numUnresolvedLocal--
	}
}

func (h *sentPacketHistory) Packets() iter.Seq2[protocol.PacketNumber, *packet] {
	return func(yield func(protocol.PacketNumber, *packet) bool) {
		// h.firstPacketNumber might be updated in the yield function,
		// so we need to save it here.
		firstPacketNumber := h.firstPacketNumber
		for i, p := range h.packets {
			if p == nil {
				continue
			}
			if !yield(firstPacketNumber+protocol.PacketNumber(i), p) {
				return
			}
		}
	}
}

// PathProbes permits removing the current probe while iterating.
func (h *sentPacketHistory) PathProbes() iter.Seq2[protocol.PacketNumber, *packet] {
	return func(yield func(protocol.PacketNumber, *packet) bool) {
		for el := h.pathProbePackets.Front(); el != nil; {
			next := el.Next()
			p := el.Value
			if !yield(p.PacketNumber, p.packet) {
				return
			}
			el = next
		}
	}
}

// FirstOutstanding returns the first outstanding packet.
func (h *sentPacketHistory) FirstOutstanding() (protocol.PacketNumber, *packet) {
	if !h.HasOutstandingPackets() {
		return protocol.InvalidPacketNumber, nil
	}
	for i, p := range h.packets {
		if p != nil && p.Outstanding() {
			return h.firstPacketNumber + protocol.PacketNumber(i), p
		}
	}
	return protocol.InvalidPacketNumber, nil
}

// EarliestOutstandingPathProbe returns the probe with the earliest send time.
// Buffered packet processing can register probes out of timestamp order.
func (h *sentPacketHistory) EarliestOutstandingPathProbe() (protocol.PacketNumber, *packet) {
	earliestPN := protocol.InvalidPacketNumber
	var earliest *packet
	for pn, p := range h.PathProbes() {
		if earliest == nil || p.SendTime.Before(earliest.SendTime) {
			earliestPN, earliest = pn, p
		}
	}
	return earliestPN, earliest
}

func (h *sentPacketHistory) SkippedPackets() iter.Seq[protocol.PacketNumber] {
	return func(yield func(protocol.PacketNumber) bool) {
		for _, p := range h.skippedPackets {
			if !yield(p) {
				return
			}
		}
	}
}

func (h *sentPacketHistory) Len() int {
	return len(h.packets)
}

func (h *sentPacketHistory) NumOutstanding() int {
	return h.numOutstanding
}

// Remove removes a packet from the sent packet history.
// It must not be used for skipped packet numbers.
func (h *sentPacketHistory) Remove(pn protocol.PacketNumber) error {
	idx, ok := h.getIndex(pn)
	if !ok {
		return fmt.Errorf("packet %d not found in sent packet history", pn)
	}
	p := h.packets[idx]
	if p.Outstanding() {
		h.numOutstanding--
		if h.numOutstanding < 0 {
			panic("negative number of outstanding packets")
		}
	}
	h.packets[idx] = nil
	if p == h.localPTOWinner {
		h.refillLocalPTO()
	}
	if idx == 0 {
		h.cleanupStart()
	}
	if len(h.packets) > 0 && h.packets[0] == nil {
		panic("cleanup failed")
	}
	return nil
}

// RemovePathProbe retires both the probe and its regular history marker.
// The marker may already have been removed by loss detection on the active path.
// Indexed removal is O(1); marker prefix cleanup is amortized O(1).
func (h *sentPacketHistory) RemovePathProbe(pn protocol.PacketNumber) *packet {
	el := h.pathProbeIndex[pn]
	if el == nil {
		return nil
	}
	p := h.pathProbePackets.Remove(el).packet
	delete(h.pathProbeIndex, pn)
	h.DeclareLost(pn)
	return p
}

// releaseRetained drops a retired path's whole span at its final reclamation. No
// outstanding packet remains. The highest packet number stays, because it is what the
// shared tracking ceiling measures the next packet number against.
func (h *sentPacketHistory) releaseRetained() {
	for pn := range h.PathProbes() {
		h.RemovePathProbe(pn)
	}
	clear(h.packets)
	h.packets = h.packets[:0]
	h.localPTOWinner = nil
	clear(h.unresolvedLocal)
	h.unresolvedLocal = h.unresolvedLocal[:0]
	h.numUnresolvedLocal = 0
	h.unqualifiedLocal = localPacketRanks{}
	h.unsettled = nil
	h.numOutstanding = 0
	h.firstPacketNumber = protocol.InvalidPacketNumber
}

// getIndex gets the index of packet p in the packets slice.
func (h *sentPacketHistory) getIndex(p protocol.PacketNumber) (int, bool) {
	if len(h.packets) == 0 {
		return 0, false
	}
	if p < h.firstPacketNumber {
		return 0, false
	}
	index := int(p - h.firstPacketNumber)
	if index > len(h.packets)-1 {
		return 0, false
	}
	return index, true
}

func (h *sentPacketHistory) HasOutstandingPackets() bool {
	return h.numOutstanding > 0
}

func (h *sentPacketHistory) HasOutstandingPathProbes() bool {
	return h.pathProbePackets.Len() > 0
}

// delete all nil entries at the beginning of the packets slice
func (h *sentPacketHistory) cleanupStart() {
	for i, p := range h.packets {
		if p != nil {
			h.packets = h.packets[i:]
			if h.unresolvedLocal != nil {
				h.unresolvedLocal = h.unresolvedLocal[i:]
			}
			h.firstPacketNumber += protocol.PacketNumber(i)
			h.unqualifiedLocal.pruneBelow(h.firstPacketNumber)
			return
		}
		if h.unresolvedLocal != nil && h.unresolvedLocal[i] {
			h.unresolvedLocal[i] = false
			h.numUnresolvedLocal--
		}
	}
	h.packets = h.packets[:0]
	h.unresolvedLocal = h.unresolvedLocal[:0]
	h.firstPacketNumber = protocol.InvalidPacketNumber
	h.unqualifiedLocal.reset()
}

func (h *sentPacketHistory) LowestPacketNumber() protocol.PacketNumber {
	if len(h.packets) == 0 {
		return protocol.InvalidPacketNumber
	}
	return h.firstPacketNumber
}

func (h *sentPacketHistory) DeclareLost(pn protocol.PacketNumber) {
	idx, ok := h.getIndex(pn)
	if !ok {
		return
	}
	p := h.packets[idx]
	if p == nil {
		return
	}
	h.retainUnsettled(pn, p.position)
	if p.Outstanding() {
		h.numOutstanding--
		if h.numOutstanding < 0 {
			panic("negative number of outstanding packets")
		}
	}
	h.packets[idx] = nil
	if p == h.localPTOWinner {
		h.refillLocalPTO()
	}
	if idx == 0 {
		h.cleanupStart()
	}
}

// retainUnsettled forgets finished writes before it grows, so the packets waiting for
// a write bound the list.
func (h *sentPacketHistory) retainUnsettled(pn protocol.PacketNumber, position lossPosition) {
	if pending, revoked := position.unsubmitted(); !pending && !revoked {
		return
	}
	if len(h.unsettled) == cap(h.unsettled) {
		h.unsettled = slices.DeleteFunc(h.unsettled, func(p unsettledPacket) bool {
			pending, revoked := p.position.unsubmitted()
			return !pending && !revoked
		})
	}
	h.unsettled = append(h.unsettled, unsettledPacket{pn: pn, position: position})
}

// takeRevoked removes and yields the retained numbers whose write was revoked.
func (h *sentPacketHistory) takeRevoked(yield func(protocol.PacketNumber)) {
	h.unsettled = slices.DeleteFunc(h.unsettled, func(p unsettledPacket) bool {
		pending, revoked := p.position.unsubmitted()
		if revoked {
			yield(p.pn)
		}
		return !pending
	})
}

// Difference returns the difference between two packet numbers a and b (a - b),
// taking into account any skipped packet numbers between them.
//
// Note that old skipped packets are garbage collected at some point,
// so this function is not guaranteed to return the correct result after a while.
func (h *sentPacketHistory) Difference(a, b protocol.PacketNumber) protocol.PacketNumber {
	diff := a - b
	if a > b {
		// Ordinary ACK qualification clears its bit; a path probe remains
		// excluded, so the upper endpoint is inclusive for local evidence.
		diff -= h.unqualifiedLocal.between(b, a)
	}
	if len(h.skippedPackets) == 0 {
		return diff
	}
	if a < h.skippedPackets[0] || b > h.skippedPackets[len(h.skippedPackets)-1] {
		return diff
	}
	for _, p := range h.skippedPackets {
		if p > b && p < a {
			diff--
		}
	}
	return diff
}

// excludeFromDistance keeps a number with no transmission fact out of packet
// distance. The projection never changes physical history membership.
func (h *sentPacketHistory) excludeFromDistance(pn protocol.PacketNumber) {
	if _, ok := h.getIndex(pn); !ok {
		return // no older packet is left to measure
	}
	// Revocations can exclude a higher number before a lower one, so the ranks
	// start at the retained history rather than at the first exclusion.
	h.unqualifiedLocal.startAt(h.firstPacketNumber)
	h.unqualifiedLocal.exclude(pn)
}

// qualifyLocal admits accepted/uncertain completion or authenticated transmission
// exactly once. Logical ACK qualification does not release its completion token.
func (h *sentPacketHistory) qualifyLocal(pn protocol.PacketNumber) {
	h.unqualifiedLocal.qualify(pn)
}

// latestLocalPTO is a pure observation. Alarm derivation, RTT/backoff and every
// existing eager timer update stay in the handler.
func (h *sentPacketHistory) latestLocalPTO() monotime.Time {
	if h.localPTOWinner == nil {
		return 0
	}
	return h.localPTOWinner.recoveryTime()
}

// localPTOChanged follows a change to canonical packet eligibility before any
// externally observable callback. Retiring a registration alone does not change
// this summary: a packet remains evidence until history removal or frame clear.
func (h *sentPacketHistory) localPTOChanged(p *packet) {
	if !h.localPTOTracked || p == nil {
		return
	}
	if p == h.localPTOWinner {
		h.refillLocalPTO()
		return
	}
	if !p.Outstanding() || !p.networkEligible() || !p.recoveryTime().After(0) {
		return
	}
	// Equal maxima are interchangeable. Favor the last encountered packet so
	// ascending ACK retirement of equal-time group members avoids extra refills.
	if h.localPTOWinner == nil || !p.recoveryTime().Before(h.localPTOWinner.recoveryTime()) {
		h.localPTOWinner = p
	}
}

func (h *sentPacketHistory) refillLocalPTO() {
	h.localPTOWinner = nil
	for _, p := range h.packets {
		if p == nil || !p.Outstanding() || !p.networkEligible() || !p.recoveryTime().After(0) {
			continue
		}
		if h.localPTOWinner == nil || !p.recoveryTime().Before(h.localPTOWinner.recoveryTime()) {
			h.localPTOWinner = p
		}
	}
}
