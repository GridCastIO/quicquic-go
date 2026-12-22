package ackhandler

import (
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/qlog"
	"github.com/stretchr/testify/require"
)

// revocationFixture registers packets with receipts, the way the default send queue does.
type revocationFixture struct {
	*spuriousLossFixture
	wake    chan struct{}
	revoked []protocol.PacketNumber
	newest  protocol.PacketNumber
}

func newRevocationFixture(controller string) *revocationFixture {
	f := &revocationFixture{spuriousLossFixture: newSpuriousLossFixture(false), wake: make(chan struct{}, 1)}
	if controller == "BBR" {
		EnableBBR(f.h, 1200, func() protocol.ByteCount { return 0 })
	}
	f.h.rttStats.UpdateRTT(100*time.Millisecond, 0)
	ObserveRevokedSubmissions(f.h, f.wake)
	return f
}

func forEachController(t *testing.T, run func(t *testing.T, f *revocationFixture)) {
	t.Helper()
	for _, controller := range []string{"Reno", "BBR"} {
		t.Run(controller, func(t *testing.T) { run(t, newRevocationFixture(controller)) })
	}
}

// track registers one packet per datagram, each ending 1200 bytes after the last.
func (f *revocationFixture) track(at time.Duration, level protocol.EncryptionLevel, count int) (*LossSubmission, []protocol.PacketNumber) {
	receipt := &LossSubmission{}
	return receipt, f.trackOn(receipt, at, level, count)
}

func (f *revocationFixture) trackOn(receipt *LossSubmission, at time.Duration, level protocol.EncryptionLevel, count int) (pns []protocol.PacketNumber) {
	for i := range count {
		pn := f.send(at, level)
		TrackSubmission(f.h, 0, level, pn, 1200*(i+1), receipt)
		pns = append(pns, pn)
	}
	return pns
}

func (f *revocationFixture) settle(at time.Duration) {
	SettleRevokedSubmissions(f.h, f.start.Add(at))
}

// requireNoLoss asserts that nothing told the network model about a loss.
func (f *revocationFixture) requireNoLoss(t *testing.T, window protocol.ByteCount) {
	t.Helper()
	require.Zero(t, f.h.connStats.PacketsLost.Load())
	require.Empty(t, f.events.Events(qlog.PacketLost{}))
	require.Equal(t, window, f.h.congestion.GetCongestionWindow())
	if d := f.h.congestionEvents; d != nil {
		require.Zero(t, d.sampler.lost)
		require.False(t, d.recovery.episode.Active)
		require.Equal(t, f.h.bytesInFlight, d.sampler.outstanding, "BBR must not wait for delivery of a revoked packet")
	}
}

func TestRevokedSubmissionReturnsOnce(t *testing.T) {
	for _, level := range []protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake, protocol.Encryption1RTT} {
		t.Run(level.String(), func(t *testing.T) {
			forEachController(t, func(t *testing.T, f *revocationFixture) {
				window := f.h.congestion.GetCongestionWindow()
				receipt, pns := f.track(0, level, 4)
				receipt.Revoke(1200) // the first datagram may have been sent
				require.Len(t, f.wake, 1)
				f.settle(time.Millisecond)

				require.Equal(t, pns[1:], f.packets.Lost)
				require.Equal(t, protocol.ByteCount(1200), f.h.bytesInFlight)
				f.requireNoLoss(t, window)
				f.settle(2 * time.Millisecond)
				require.Equal(t, pns[1:], f.packets.Lost, "a second settlement has nothing to return")
			})
		})
	}

	t.Run("probe timer", func(t *testing.T) {
		forEachController(t, func(t *testing.T, f *revocationFixture) {
			f.h.DropPackets(protocol.EncryptionInitial, f.start)
			f.h.DropPackets(protocol.EncryptionHandshake, f.start)
			receipt, submitted := f.track(0, protocol.Encryption1RTT, 2)
			receipt.Revoke(1200)
			f.settle(time.Millisecond)
			require.False(t, f.h.GetLossDetectionTimeout().IsZero(), "the submitted packet keeps its timer")
			receipt, _ = f.track(0, protocol.Encryption1RTT, 1)
			f.ack(t, 50*time.Millisecond, submitted[0])
			receipt.Revoke(0)
			f.settle(60 * time.Millisecond)
			require.Zero(t, f.h.bytesInFlight)
			require.True(t, f.h.GetLossDetectionTimeout().IsZero(), "nothing is left to probe for")
		})
	})
}

// The worker revokes on its own goroutine, so recovery can reach a decision before
// the connection's next settlement. Each decision must settle first.
func TestRevokedSubmissionSettlesBeforeRecoveryDecisions(t *testing.T) {
	for _, test := range []struct {
		name   string
		decide func(t *testing.T, f *revocationFixture)
	}{
		{"ACK", func(t *testing.T, f *revocationFixture) {
			// Four revoked numbers would exceed the packet threshold.
			f.ack(t, 50*time.Millisecond, f.newest)
		}},
		{"probe timeout", func(t *testing.T, f *revocationFixture) {
			outcome, err := f.h.OnLossDetectionTimeout(f.h.GetLossDetectionTimeout())
			require.NoError(t, err)
			require.True(t, outcome.PTO, "the submitted packet still times out")
			require.Empty(t, f.events.Events(qlog.PacketLost{}))
		}},
		{"probe packet", func(t *testing.T, f *revocationFixture) {
			require.True(t, f.h.QueueProbePacketAt(protocol.Encryption1RTT, f.start.Add(time.Second)))
			require.Equal(t, append(f.revoked, f.newest), f.packets.Lost, "the probe repeats only the submitted packet")
			f.packets.Lost = f.packets.Lost[:len(f.revoked)]
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			forEachController(t, func(t *testing.T, f *revocationFixture) {
				f.h.DropPackets(protocol.EncryptionInitial, f.start)
				f.h.DropPackets(protocol.EncryptionHandshake, f.start)
				receipt, revoked := f.track(0, protocol.Encryption1RTT, 4)
				f.revoked, f.newest = revoked, f.send(0, protocol.Encryption1RTT)
				window := f.h.congestion.GetCongestionWindow()
				receipt.Revoke(0)
				test.decide(t, f)
				require.Equal(t, revoked, f.packets.Lost)
				require.GreaterOrEqual(t, f.h.congestion.GetCongestionWindow(), window)
				require.Zero(t, f.h.connStats.PacketsLost.Load())
				if d := f.h.congestionEvents; d != nil {
					require.Zero(t, d.sampler.lost)
				}
			})
		})
	}
}

// If nothing was submitted, there is nothing left to time out.
func TestRevokedSubmissionCancelsProbeTimeout(t *testing.T) {
	forEachController(t, func(t *testing.T, f *revocationFixture) {
		f.h.DropPackets(protocol.EncryptionInitial, f.start)
		f.h.DropPackets(protocol.EncryptionHandshake, f.start)
		receipt, revoked := f.track(0, protocol.Encryption1RTT, 2)
		deadline := f.h.GetLossDetectionTimeout()
		require.False(t, deadline.IsZero())
		receipt.Revoke(0)
		outcome, err := f.h.OnLossDetectionTimeout(deadline)
		require.NoError(t, err)
		require.Zero(t, outcome)
		require.Zero(t, f.h.ptoCount)
		require.Equal(t, revoked, f.packets.Lost)
		require.True(t, f.h.GetLossDetectionTimeout().IsZero())
	})
}

// The worker can revoke a write while a decision is settling another one, after the
// scan passed its packets. The decision must still see them returned.
func TestRevokedSubmissionDuringSettlement(t *testing.T) {
	f := newRevocationFixture("Reno")
	f.h.DropPackets(protocol.EncryptionInitial, f.start)
	f.h.DropPackets(protocol.EncryptionHandshake, f.start)
	first, passed := f.track(0, protocol.Encryption1RTT, 1)
	pn := f.h.PopPacketNumber(protocol.Encryption1RTT)
	revokeFirst := &customFrameHandler{onLost: func(wire.Frame) { first.Revoke(0) }}
	f.h.SentPacket(f.start, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}, Handler: revokeFirst}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	var second LossSubmission
	TrackSubmission(f.h, 0, protocol.Encryption1RTT, pn, 1200, &second)
	second.Revoke(0)
	outcome, err := f.h.OnLossDetectionTimeout(f.h.GetLossDetectionTimeout())
	require.NoError(t, err)
	require.Zero(t, outcome, "nothing was submitted that could time out")
	require.Zero(t, f.h.ptoCount)
	require.Equal(t, passed, f.packets.Lost)
}

// Something else can settle a packet while its write is still pending. The late
// revocation then has nothing to return.
func TestRevokedSubmissionAfterSettlement(t *testing.T) {
	at := 50 * time.Millisecond
	for _, test := range []struct {
		name  string
		level protocol.EncryptionLevel
		first func(t *testing.T, f *revocationFixture, pn protocol.PacketNumber)
		lost  int // times the frame was returned before the revocation
	}{
		{"acknowledged", protocol.Encryption1RTT, func(t *testing.T, f *revocationFixture, pn protocol.PacketNumber) { f.ack(t, at, pn) }, 0},
		{"declared lost", protocol.Encryption1RTT, func(t *testing.T, f *revocationFixture, _ protocol.PacketNumber) {
			var later []protocol.PacketNumber
			for range 3 {
				later = append(later, f.send(0, protocol.Encryption1RTT))
			}
			f.ack(t, at, later...)
		}, 1},
		{"migrated", protocol.Encryption1RTT, func(_ *testing.T, f *revocationFixture, _ protocol.PacketNumber) {
			f.h.MigratedPath(f.start.Add(at), 1200)
		}, 1},
		{"keys dropped", protocol.EncryptionInitial, func(_ *testing.T, f *revocationFixture, _ protocol.PacketNumber) {
			f.h.DropPackets(protocol.EncryptionInitial, f.start.Add(at))
		}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			forEachController(t, func(t *testing.T, f *revocationFixture) {
				receipt, pns := f.track(0, test.level, 1)
				test.first(t, f, pns[0])
				require.Len(t, f.packets.Lost, test.lost)
				flight := f.h.bytesInFlight
				receipt.Revoke(0)
				f.settle(at)
				require.Len(t, f.packets.Lost, test.lost)
				require.Equal(t, flight, f.h.bytesInFlight)
				require.Zero(t, f.h.connStats.PacketsLost.Load(), "a packet that never left the host isn't a network loss")
			})
		})
	}
}

// A blocked writer can outlast several probe timeouts. Each one takes a packet out of
// history while BBR still holds its outcome open, until a later ACK decides it.
func TestRevokedSubmissionAfterProbeTimeouts(t *testing.T) {
	forEachController(t, func(t *testing.T, f *revocationFixture) {
		f.h.DropPackets(protocol.EncryptionInitial, f.start)
		f.h.DropPackets(protocol.EncryptionHandshake, f.start)
		f.ack(t, 100*time.Millisecond, f.send(0, protocol.Encryption1RTT)) // measures the RTT
		window := f.h.congestion.GetCongestionWindow()
		var receipts [5]LossSubmission
		var probed []protocol.PacketNumber
		at := time.Second
		for i := range receipts {
			probed = append(probed, f.trackOn(&receipts[i], at, protocol.Encryption1RTT, 1)...)
			at += time.Second
			require.True(t, f.h.QueueProbePacketAt(protocol.Encryption1RTT, f.start.Add(at)))
		}
		require.Equal(t, probed, f.packets.Lost)
		for i := range receipts { // the connection can settle between two entries
			receipts[i].Revoke(0)
			f.settle(at)
		}
		f.requireNoLoss(t, window)

		f.ack(t, at+100*time.Millisecond, f.send(at, protocol.Encryption1RTT))
		require.GreaterOrEqual(t, f.h.congestion.GetCongestionWindow(), window)
		if d := f.h.congestionEvents; d != nil {
			require.Zero(t, d.recovery.reported, "revoked packets can't show persistent congestion")
		}
		require.Equal(t, probed, f.packets.Lost)
	})
}

// One write can stay blocked while many later ones finish on another route. Recovery
// keeps only the blocked one, which it can no longer compare with any packet.
func TestRevokedSubmissionForgetsFinishedWrites(t *testing.T) {
	forEachController(t, func(t *testing.T, f *revocationFixture) {
		giveUp := func(receipt *LossSubmission) {
			f.trackOn(receipt, 0, protocol.Encryption1RTT, 1)
			require.True(t, f.h.QueueProbePacketAt(protocol.Encryption1RTT, f.start.Add(time.Second)))
		}
		var blocked, finished LossSubmission
		giveUp(&blocked)
		for range 100 {
			giveUp(&finished)
			finished.Complete(1200)
		}
		require.Less(t, len(f.h.appDataPackets.history.unsettled), 10)

		later := f.send(time.Second, protocol.Encryption1RTT)
		blocked.Revoke(0)
		f.settle(time.Second)
		require.Empty(t, f.h.appDataPackets.history.unsettled)
		f.ack(t, 1100*time.Millisecond, later)
		require.Equal(t, []protocol.PacketNumber{later}, f.packets.Acked)
	})
}

// Buffers are pooled, so one receipt serves many writes.
func TestRevokedSubmissionReceiptReuse(t *testing.T) {
	forEachController(t, func(t *testing.T, f *revocationFixture) {
		receipt, submitted := f.track(0, protocol.Encryption1RTT, 1)
		receipt.Complete(1200)
		revoked := f.trackOn(receipt, 0, protocol.Encryption1RTT, 2)
		receipt.Revoke(0)
		later := f.trackOn(receipt, 0, protocol.Encryption1RTT, 1)
		receipt.Complete(0) // released without a retired connection ID
		f.settle(time.Millisecond)
		require.Equal(t, revoked, f.packets.Lost)
		require.Equal(t, protocol.ByteCount(2400), f.h.bytesInFlight, "packets %v and %v stay in flight", submitted, later)
	})
}

func sendPathProbe(f *revocationFixture, r *LossSubmission, end int) {
	pn := f.h.PopPacketNumber(protocol.Encryption1RTT)
	f.h.SentPacket(f.start, pn, protocol.InvalidPacketNumber, nil, []Frame{f.packets.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, true)
	TrackSubmission(f.h, 0, protocol.Encryption1RTT, pn, end, r)
}

// A revoked packet number was never on the wire, so it can't be evidence that an
// older packet was reordered.
func TestRevokedSubmissionPacketDistance(t *testing.T) {
	for _, test := range []struct {
		name    string
		expires time.Duration
		send    func(f *revocationFixture, receipt *LossSubmission, end int) // registers one packet
	}{
		{"data", 0, func(f *revocationFixture, r *LossSubmission, end int) {
			pn := f.send(0, protocol.Encryption1RTT)
			TrackSubmission(f.h, 0, protocol.Encryption1RTT, pn, end, r)
		}},
		{"ACK only", 0, func(f *revocationFixture, r *LossSubmission, end int) {
			pn := f.h.PopPacketNumber(protocol.Encryption1RTT)
			f.h.SentPacket(f.start, pn, 1, nil, nil, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
			TrackSubmission(f.h, 0, protocol.Encryption1RTT, pn, end, r)
		}},
		{"path probe", 0, sendPathProbe},
		{"expired path probe", pathProbePacketLossTimeout, sendPathProbe},
	} {
		t.Run(test.name, func(t *testing.T) {
			forEachController(t, func(t *testing.T, f *revocationFixture) {
				f.h.DropPackets(protocol.EncryptionInitial, f.start)
				f.h.DropPackets(protocol.EncryptionHandshake, f.start)
				f.h.rttStats.UpdateRTT(2*test.expires, 0) // the oldest packet must not time out
				oldest := f.send(0, protocol.Encryption1RTT)
				var receipt LossSubmission
				for i := range 4 {
					test.send(f, &receipt, i+1)
				}
				newest := f.send(0, protocol.Encryption1RTT)
				f.h.ExpirePathProbes(f.start.Add(test.expires))
				if test.expires != 0 {
					require.Len(t, f.packets.Lost, 4, "the probes expire before the refusal")
				}
				receipt.Revoke(0)
				f.settle(test.expires + time.Millisecond)
				f.packets.Reset()
				f.ack(t, test.expires+50*time.Millisecond, newest)
				require.NotContains(t, f.packets.Lost, oldest)
				f.ack(t, test.expires+60*time.Millisecond, oldest, newest)
				require.Contains(t, f.packets.Acked, oldest)
			})
		})
	}

	// A scan can observe a later write's revocation before an earlier one's.
	t.Run("out of order", func(t *testing.T) {
		forEachController(t, func(t *testing.T, f *revocationFixture) {
			oldest := f.send(0, protocol.Encryption1RTT)
			first, firstPNs := f.track(0, protocol.Encryption1RTT, 2)
			var between []protocol.PacketNumber
			for range 130 { // the exclusions fall into different words of the index
				between = append(between, f.send(0, protocol.Encryption1RTT))
			}
			second, secondPNs := f.track(0, protocol.Encryption1RTT, 2)
			second.Revoke(0)
			f.settle(time.Millisecond)
			first.Revoke(0)
			f.settle(time.Millisecond)
			require.Equal(t, append(secondPNs, firstPNs...), f.packets.Lost)
			f.packets.Reset()
			f.ack(t, 50*time.Millisecond, between[1])
			require.NotContains(t, f.packets.Lost, oldest)
		})
	})
}

func TestRevokedSubmissionLeavesECNUnvalidated(t *testing.T) {
	f := newSpuriousLossFixture(true)
	ObserveRevokedSubmissions(f.h, make(chan struct{}, 1))
	var receipt LossSubmission
	for i := range numECNTestingPackets {
		pn := f.send(0, protocol.Encryption1RTT)
		TrackSubmission(f.h, 0, protocol.Encryption1RTT, pn, i+1, &receipt)
	}
	receipt.Revoke(0)
	SettleRevokedSubmissions(f.h, f.start.Add(time.Millisecond))
	require.Len(t, f.packets.Lost, numECNTestingPackets)
	for _, ev := range f.events.Events(qlog.ECNStateUpdated{}) {
		require.NotEqual(t, qlog.ECNStateFailed, ev.(qlog.ECNStateUpdated).State, "no mark reached the path")
	}
}

type unsubmittedRecorder struct {
	customFrameHandler
	calls []string
}

func (h *unsubmittedRecorder) OnUnsubmitted() { h.calls = append(h.calls, "unsubmitted") }

// An owner that draws conclusions from loss first learns that nothing was lost.
func TestRevokedSubmissionTellsFrameOwner(t *testing.T) {
	f := newRevocationFixture("Reno")
	owner := &unsubmittedRecorder{}
	owner.onLost = func(wire.Frame) { owner.calls = append(owner.calls, "lost") }
	pn := f.h.PopPacketNumber(protocol.Encryption1RTT)
	f.h.SentPacket(f.start, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}, Handler: owner}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	var receipt LossSubmission
	TrackSubmission(f.h, 0, protocol.Encryption1RTT, pn, 1200, &receipt)
	receipt.Revoke(0)
	f.settle(time.Millisecond)
	require.Equal(t, []string{"unsubmitted", "lost"}, owner.calls)
}
