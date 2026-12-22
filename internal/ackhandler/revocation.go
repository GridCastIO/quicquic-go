package ackhandler

import (
	"sync/atomic"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
)

// revocationNotice tells recovery that some receipt was revoked, never which one.
// Receipts hold it, and pooled buffers hold receipts, so it must not refer to a handler.
type revocationNotice struct {
	pending atomic.Bool
	wake    chan<- struct{}
}

// publish follows the receipt's own result, so taking the notice before reading
// receipts can't miss one.
func (n *revocationNotice) publish() {
	n.pending.Store(true)
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

func (n *revocationNotice) take() bool {
	return n != nil && n.pending.Load() && n.pending.Swap(false)
}

// unsubmittedFrameHandler is an optional FrameHandler capability for owners that must
// tell a frame that never entered the socket from one the network lost.
// OnUnsubmitted runs immediately before OnLost.
type unsubmittedFrameHandler interface {
	OnUnsubmitted()
}

// ObserveRevokedSubmissions makes the handler take back packets whose
// LossSubmission is revoked. A non-blocking send on wake asks the connection to call
// SettleRevokedSubmissions.
func ObserveRevokedSubmissions(handler SentPacketHandler, wake chan<- struct{}) {
	if h, ok := handler.(*sentPacketHandler); ok {
		h.revocations = &revocationNotice{wake: wake}
	}
}

// SettleRevokedSubmissions returns what revoked packets carried to their owners. An
// ACK, a recovery timer and a request for a probe packet settle them first as well.
func SettleRevokedSubmissions(handler SentPacketHandler, now monotime.Time) {
	if h, ok := handler.(*sentPacketHandler); ok {
		h.settleRevoked(now)
	}
}

// settleRevoked retires packets that provably never entered the socket. Unlike a
// loss, that is no evidence about the network: it leaves congestion control, loss
// statistics, MTU search and ECN validation alone, and the spent packet numbers
// don't count toward packet distance. The same goes for a packet that recovery has
// already given up on, whose frames and flight went back then. An ECN mark stays
// counted as sent, so the path can stay unvalidated. A timer may still run from the
// revoked registration, so one probe can be late by its age.
func (h *sentPacketHandler) settleRevoked(now monotime.Time) {
	if !h.revocations.take() {
		return
	}
	// The writer may refuse more packets behind a scan, and the caller may be about to
	// decide what timed out. Only queued packets can be refused, so this ends.
	for more := true; more; more = h.revocations.take() {
		h.settleRevokedPackets(now)
	}
	h.setLossDetectionTimer(now)
}

func (h *sentPacketHandler) settleRevokedPackets(now monotime.Time) {
	for _, level := range [...]protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake, protocol.Encryption1RTT} {
		ps := h.getPacketNumberSpace(level)
		if ps == nil {
			continue
		}
		h.beginCongestionFeedback(now, level, h.bytesInFlight, nil, protocol.InvalidPacketNumber)
		for pn, p := range ps.history.Packets() {
			if _, revoked := p.position.unsubmitted(); revoked {
				h.returnRevoked(ps, pn, p)
			}
		}
		ps.history.takeRevoked(func(pn protocol.PacketNumber) {
			ps.history.excludeFromDistance(pn)
			h.discardCongestionPacket(level, pn)
		})
		h.finishCongestionFeedback()
	}
}

// returnRevoked gives back what a packet in history holds. DeclareLost moves its number
// to the unsettled list, which the caller then settles. A path probe holds nothing
// here and expires on its own timer.
func (h *sentPacketHandler) returnRevoked(ps *packetNumberSpace, pn protocol.PacketNumber, p *packet) {
	ps.history.DeclareLost(pn)
	h.removeFromBytesInFlight(p)
	for _, f := range p.Frames {
		if u, ok := f.Handler.(unsubmittedFrameHandler); ok {
			u.OnUnsubmitted()
		}
	}
	if p.IsAckEliciting() {
		h.queueFramesForRetransmission(p)
	}
}
