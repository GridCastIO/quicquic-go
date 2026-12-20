package ackhandler

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

type retirementTracker struct{ acked, lost, late int }

func (r *retirementTracker) OnAcked(wire.Frame)     { r.acked++ }
func (r *retirementTracker) OnLost(wire.Frame)      { r.lost++ }
func (r *retirementTracker) AcknowledgeRetirement() { r.late++ }
func (r *retirementTracker) frame(seq uint64) Frame {
	return Frame{Frame: &wire.RetireConnectionIDFrame{SequenceNumber: seq}, Handler: r}
}

func TestRetirementReceipts(t *testing.T) {
	const level = protocol.Encryption1RTT
	for _, scenario := range []string{"loss", "expiry", "before expiry", "eviction", "path admission", "close", "reclaim"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				now := monotime.Now()
				rtt := utils.NewRTTStats()
				h := NewSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
				h.DropPackets(protocol.EncryptionInitial, now)
				h.DropPackets(protocol.EncryptionHandshake, now)
				send := func(pn protocol.PacketNumber, frames ...Frame) {
					h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, frames, level, protocol.ECNNon, 100, false, false)
				}
				ack := func(at monotime.Time, pns ...protocol.PacketNumber) error {
					_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pns...)}, level, at)
					return err
				}
				var first, second, unrelated retirementTracker
				frames := []Frame{first.frame(1), second.frame(2), {Frame: &wire.PingFrame{}, Handler: &unrelated}}
				send(0, frames...)
				if scenario == "loss" {
					for pn := protocol.PacketNumber(1); pn <= 3; pn++ {
						send(pn, Frame{Frame: &wire.PingFrame{}})
					}
					require.NoError(t, ack(now, 3))
					require.Equal(t, 1, first.lost)
					clear(frames)
					require.Error(t, ack(now, 0, 4))
					require.Zero(t, first.late)
					require.NoError(t, ack(now, 0, 1))
					check := func() {
						t.Helper()
						require.Equal(t, retirementTracker{late: 1, lost: 1}, first)
						require.Equal(t, first, second)
						require.Equal(t, retirementTracker{lost: 1}, unrelated)
					}
					check()
					require.NoError(t, ack(now, 0))
					check()
					return
				}
				require.True(t, h.QueueProbePacketAt(level, now))
				switch scenario {
				case "close", "reclaim":
					require.NotEmpty(t, h.ackCarriers.retirements)
					if scenario == "close" {
						h.Close()
					} else {
						require.NoError(t, h.AddPath(17, 1200))
						h.RetirePath(0)
						require.NotEmpty(t, h.ackCarriers.retirements)
						h.RemovePath(0)
					}
					require.Empty(t, h.ackCarriers.retirements)
					return
				case "expiry", "before expiry":
					at := now.Add(3 * rtt.PTO(true))
					want := 0
					if scenario == "before expiry" {
						at = at.Add(-time.Nanosecond)
						want = 1
					}
					require.NoError(t, ack(at, 0))
					require.Equal(t, want, first.late)
					return
				}
				var oldest retirementTracker
				var last retirementTracker
				n := protocol.PacketNumber(64)
				if scenario == "path admission" {
					n = 32
				}
				for pn := protocol.PacketNumber(1); pn <= n; pn++ {
					if pn == 1 {
						send(pn, oldest.frame(3))
					} else {
						send(pn, last.frame(uint64(pn+2)))
					}
					require.True(t, h.QueueProbePacketAt(level, now))
				}
				if scenario == "path admission" {
					require.NoError(t, h.AddPath(17, 1200))
					var child retirementTracker
					for pn := protocol.PacketNumber(0); pn <= 1; pn++ {
						h.SentPacketWithContext(PacketContext{PathID: 17}, now, pn, protocol.InvalidPacketNumber, nil, []Frame{child.frame(uint64(pn + 100))}, level, protocol.ECNNon, 100, false, false)
					}
					path := h.RecoveryOnPath(17)
					require.True(t, path.QueueProbePacket(level))
					require.True(t, path.QueueProbePacket(level))
					_, err := h.ReceivedAck(&wire.AckFrame{HasPathID: true, PathID: 17, AckRanges: ackRanges(1)}, level, now)
					require.NoError(t, err)
					require.Equal(t, 1, child.late)
					require.Zero(t, oldest.late)
				}
				require.NoError(t, ack(now, 0, 1, n))
				require.Zero(t, first.late)
				require.Equal(t, 1, last.late)
				require.Equal(t, 1, oldest.late)
			})
		})
	}
}

func TestRetirementReceiptLocalCompletion(t *testing.T) {
	for _, ackFirst := range []bool{false, true} {
		now := monotime.Now()
		h := newLocalTestHandler(t)
		var r retirementTracker
		pn, token := registerLocalTestPacket(t, h, now, protocol.Encryption1RTT, []Frame{r.frame(1)})
		h.MigratedPath(now.Add(time.Millisecond), 1200)
		if !ackFirst {
			require.NoError(t, h.CompleteLocalPacket(token, LocalPacketUnsubmitted, now.Add(2*time.Millisecond)))
		}
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.Encryption1RTT, now.Add(3*time.Millisecond))
		require.NoError(t, err)
		if ackFirst {
			require.Equal(t, 1, r.late)
			require.ErrorIs(t, h.CompleteLocalPacket(token, LocalPacketUnsubmitted, now.Add(4*time.Millisecond)), ErrLocalCompletionContradiction)
		} else {
			require.Zero(t, r.late)
		}
	}
}

func TestRetirementReceiptsReclaimExpiredBeforeEviction(t *testing.T) {
	for _, scenario := range []string{"insertion", "path admission"} {
		t.Run(scenario, func(t *testing.T) {
			admit := scenario == "path admission"
			synctest.Test(t, func(t *testing.T) {
				const level = protocol.Encryption1RTT
				rtt := utils.NewRTTStats()
				h := NewSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
				h.DropPackets(protocol.EncryptionInitial, monotime.Now())
				h.DropPackets(protocol.EncryptionHandshake, monotime.Now())
				retire := func(pn protocol.PacketNumber, r *retirementTracker) {
					t.Helper()
					now := monotime.Now()
					h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{r.frame(uint64(pn))}, level, protocol.ECNNon, 100, false, false)
					require.True(t, h.QueueProbePacketAt(level, now))
				}
				var oldest, newer retirementTracker
				retire(0, &oldest)
				// The first RTT sample shortens subsequent deadlines. No intervening ACK
				// visits the history before insertion or path admission needs capacity.
				originalPTO := rtt.PTO(true)
				rtt.UpdateRTT(time.Millisecond, 0)
				delay := 4 * rtt.PTO(true)
				require.Less(t, delay, 3*originalPTO)
				n := protocol.PacketNumber(63)
				if admit {
					n = 32
				}
				for pn := protocol.PacketNumber(1); pn <= n; pn++ {
					retire(pn, &newer)
				}
				time.Sleep(delay)
				if admit {
					require.NoError(t, h.AddPath(17, 1200))
				} else {
					retire(n+1, &newer)
				}
				for range 2 {
					_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(0, 1)}, level, monotime.Now())
					require.NoError(t, err)
					require.Equal(t, 1, oldest.late)
					require.Zero(t, newer.late)
				}
			})
		})
	}
}

func TestRetirementReceiptQueuedAckBeforeExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const level = protocol.Encryption1RTT
		rtt := utils.NewRTTStats()
		h := NewSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
		now := monotime.Now()
		h.DropPackets(protocol.EncryptionInitial, now)
		h.DropPackets(protocol.EncryptionHandshake, now)
		var r retirementTracker
		for pn := protocol.PacketNumber(0); pn <= 1; pn++ {
			h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{r.frame(1)}, level, protocol.ECNNon, 100, false, false)
			if pn == 0 {
				require.True(t, h.QueueProbePacketAt(level, now))
			}
		}
		// A receive batch can leave the original ACK queued across a later loss scan.
		time.Sleep(3*rtt.PTO(true) - time.Nanosecond)
		received := monotime.Now()
		time.Sleep(2 * time.Nanosecond)
		require.True(t, h.QueueProbePacketAt(level, monotime.Now()))
		for range 2 {
			_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(0)}, level, received)
			require.NoError(t, err)
			require.Equal(t, 1, r.late)
		}
	})
}
