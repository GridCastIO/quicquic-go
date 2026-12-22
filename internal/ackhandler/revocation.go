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
// don't count toward packet distance. An ECN mark stays counted as sent but never as
// lost, so the path can stay unvalidated. The probe timer of older packets may still
// run from the revoked registration, so one probe can be late by its age.
func (h *sentPacketHandler) settleRevoked(now monotime.Time) {
	if !h.revocations.take() {
		return
	}
	for _, level := range [...]protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake, protocol.Encryption1RTT} {
		ps := h.getPacketNumberSpace(level)
		if ps == nil {
			continue
		}
		h.beginCongestionFeedback(now, level, h.bytesInFlight, nil, protocol.InvalidPacketNumber)
		for pn, p := range ps.history.Packets() {
			if p.position.revoked() {
				h.retireRevoked(ps, pn, p)
			}
		}
		h.finishCongestionFeedback()
	}
	h.setLossDetectionTimer(now)
}

func (h *sentPacketHandler) retireRevoked(ps *packetNumberSpace, pn protocol.PacketNumber, p *packet) {
	ps.history.excludeFromDistance(pn)
	if p.isPathProbePacket {
		p.position = lossPosition{}
		return // a path probe holds no flight and expires on its own timer
	}
	h.discardCongestionPacket(p.EncryptionLevel, pn)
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
