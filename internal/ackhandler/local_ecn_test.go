package ackhandler

import (
	"fmt"
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

func newLocalECNTestHandler(t *testing.T, bbr bool, capable ...*bool) (*sentPacketHandler, *congestionRecorder) {
	t.Helper()
	handler, err := NewLocalSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, true, nil, protocol.PerspectiveServer, nil, utils.DefaultLogger)
	require.NoError(t, err)
	h := handler.(*sentPacketHandler)
	r := &congestionRecorder{}
	if bbr {
		b := EnableBBR(h, 1200, func() protocol.ByteCount { return 0 })
		h.congestionEvents.sink = &localRichRecorder{recorder: r, controller: b}
		EnableBBRECN(h, func(bool) (uint64, bool, bool) {
			if len(capable) > 0 {
				return h.congestionEvents.pathGeneration, true, *capable[0]
			}
			return h.congestionEvents.pathGeneration, true, true
		})
	}
	return h, r
}

func localECNPacket(t *testing.T, h *sentPacketHandler, now monotime.Time) (protocol.PacketNumber, LocalCompletionToken) {
	t.Helper()
	mark := h.ECNMode(true)
	pn := h.PopPacketNumber(protocol.Encryption1RTT)
	token, err := h.RegisterLocalPacket(PacketContext{}, now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, mark, 1200)
	require.NoError(t, err)
	return pn, token
}

func TestLocalECNOutcomes(t *testing.T) {
	t.Run("uncertain loss degrades without claiming transmission", func(t *testing.T) {
		for _, bbr := range []bool{false, true} {
			for _, ackOnly := range []bool{false, true} {
				t.Run(fmt.Sprintf("BBR=%t/ACK-only=%t", bbr, ackOnly), func(t *testing.T) {
					h, r := newLocalECNTestHandler(t, bbr)
					now := monotime.Now()
					a, ta := localECNPacket(t, h, now)
					require.NoError(t, h.CompleteLocalPacket(ta, LocalPacketAccepted, now.Add(time.Millisecond)))
					ackBBRECNAt(t, h, now.Add(2*time.Millisecond), ackRanges(a), 1, 0)
					frames := []Frame{{Frame: &wire.PingFrame{}}}
					if ackOnly {
						frames = nil
					}
					uncertain := h.PopPacketNumber(protocol.Encryption1RTT)
					token, err := h.RegisterLocalPacket(PacketContext{}, now.Add(3*time.Millisecond), uncertain, protocol.InvalidPacketNumber, nil, frames, protocol.Encryption1RTT, h.ECNMode(true), 1200)
					require.NoError(t, err)
					require.NoError(t, h.CompleteLocalPacket(token, LocalPacketUncertain, now.Add(4*time.Millisecond)))
					before := len(r.feedback)
					var higher []protocol.PacketNumber
					for range 4 {
						pn, token := localECNPacket(t, h, now.Add(5*time.Millisecond))
						higher = append(higher, pn)
						require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(6*time.Millisecond)))
					}
					ackBBRECNAt(t, h, now.Add(7*time.Millisecond), ackRanges(higher...), 5, 0)
					require.Equal(t, protocol.ECNNon, h.ECNMode(true))
					if ackOnly {
						for _, event := range r.feedback[before:] {
							require.Empty(t, event.Lost, "ACK-only retirement supplies no congestion-loss credit")
						}
					}
					ackBBRECNAt(t, h, now.Add(8*time.Millisecond), ackRanges(append(higher, uncertain)...), 6, 0)
					require.Equal(t, protocol.ECNNon, h.ECNMode(true), "late evidence cannot resurrect failed validation")
				})
			}
		}
	})
	t.Run("uncertain PTO retirement supplies no network loss credit", func(t *testing.T) {
		for _, bbr := range []bool{false, true} {
			h, r := newLocalECNTestHandler(t, bbr)
			now := monotime.Now()
			a, ta := localECNPacket(t, h, now)
			require.NoError(t, h.CompleteLocalPacket(ta, LocalPacketAccepted, now.Add(time.Millisecond)))
			ackBBRECNAt(t, h, now.Add(2*time.Millisecond), ackRanges(a), 1, 0)
			pn, token := localECNPacket(t, h, now.Add(3*time.Millisecond))
			require.NoError(t, h.CompleteLocalPacket(token, LocalPacketUncertain, now.Add(4*time.Millisecond)))
			before := len(r.feedback)
			require.True(t, h.QueueProbePacketAt(protocol.Encryption1RTT, now.Add(5*time.Millisecond)))
			require.Equal(t, protocol.ECNNon, h.ECNMode(true))
			ackBBRECNAt(t, h, now.Add(6*time.Millisecond), ackRanges(pn), 2, 0)
			require.Equal(t, protocol.ECNNon, h.ECNMode(true))
			for _, event := range r.feedback[before:] {
				require.Empty(t, event.Lost)
			}
		}
	})
	t.Run("testing loss waits for relevant reservations", func(t *testing.T) {
		for _, bbr := range []bool{false, true} {
			h, _ := newLocalECNTestHandler(t, bbr)
			now := monotime.Now()
			var pns [numECNTestingPackets]protocol.PacketNumber
			var tokens [numECNTestingPackets]LocalCompletionToken
			for i := range tokens {
				pns[i], tokens[i] = localECNPacket(t, h, now)
			}
			require.NoError(t, h.CompleteLocalPacket(tokens[0], LocalPacketAccepted, now.Add(time.Millisecond)))
			var last protocol.PacketNumber
			for range 4 {
				pn, token := localECNPacket(t, h, now.Add(2*time.Millisecond))
				last = pn
				require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(3*time.Millisecond)))
			}
			ackBBRECNAt(t, h, now.Add(4*time.Millisecond), ackRanges(last), 0, 0)
			fresh, token := localECNPacket(t, h, now.Add(5*time.Millisecond))
			require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(6*time.Millisecond)))
			ackBBRECNAt(t, h, now.Add(7*time.Millisecond), ackRanges(pns[1], fresh), 1, 0)
			require.Equal(t, protocol.ECT0, h.ECNMode(true), "qualified ECT receipt remains usable while other tests are pending")
			for _, token := range tokens[1:] {
				require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(8*time.Millisecond)))
			}
			require.Equal(t, protocol.ECT0, h.ECNMode(true))
		}
	})

	for _, bbr := range []bool{false, true} {
		t.Run(map[bool]string{false: "Reno", true: "BBR"}[bbr], func(t *testing.T) {
			h, _ := newLocalECNTestHandler(t, bbr)
			now := monotime.Now()
			var pns [numECNTestingPackets]protocol.PacketNumber
			var tokens [numECNTestingPackets]LocalCompletionToken
			for i := range pns {
				pns[i], tokens[i] = localECNPacket(t, h, now)
			}
			require.Equal(t, protocol.ECNNon, h.ECNMode(true), "pending tests reserve the ten-packet flight")
			require.NoError(t, h.CompleteLocalPacket(tokens[2], LocalPacketUnsubmitted, now.Add(time.Millisecond)))
			require.Equal(t, protocol.ECT0, h.ECNMode(true), "local disposal returns testing reservation")
			replacement, rt := localECNPacket(t, h, now.Add(time.Millisecond))
			require.NoError(t, h.CompleteLocalPacket(rt, LocalPacketAccepted, now.Add(2*time.Millisecond)))
			require.NoError(t, h.CompleteLocalPacket(tokens[1], LocalPacketUncertain, now.Add(time.Millisecond)))
			for i := range tokens {
				if i == 1 || i == 2 {
					continue
				}
				require.NoError(t, h.CompleteLocalPacket(tokens[i], LocalPacketAccepted, now.Add(time.Millisecond)))
			}
			ackBBRECNAt(t, h, now.Add(3*time.Millisecond), ackRanges(pns[0]), 1, 0)
			require.Equal(t, protocol.ECT0, h.ECNMode(true), "qualified receipts suffice without treating uncertainty as transmission")
			ackBBRECNAt(t, h, now.Add(4*time.Millisecond), ackRanges(pns[1], replacement), 3, 0)
			require.Equal(t, protocol.ECT0, h.ECNMode(true), "authenticated receipt resolves possible transmission")
		})
	}
}

func TestLocalECNTupleUnsubmitted(t *testing.T) {
	for _, tc := range []struct {
		name         string
		currentTests int
		oldTests     int
	}{
		{name: "before first current test", oldTests: 2},
		{name: "after partial current testing", currentTests: 4, oldTests: 1},
		{name: "after current Unknown", currentTests: 10, oldTests: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newLocalECNTestHandler(t, false)
			now := monotime.Now()
			old := make([]LocalCompletionToken, tc.oldTests)
			for i := range old {
				_, old[i] = localECNPacket(t, h, now)
			}
			h.MigratedPath(now.Add(time.Millisecond), 1200)
			h.SetPathECN(PathECN{Capable: true, RestartValidation: true})
			for range tc.currentTests {
				require.Equal(t, protocol.ECT0, h.ECNMode(true))
				localECNPacket(t, h, now.Add(2*time.Millisecond))
			}
			for _, token := range old {
				require.NoError(t, h.CompleteLocalPacket(token, LocalPacketUnsubmitted, now.Add(3*time.Millisecond)))
			}
			for i := tc.currentTests; i < 10; i++ {
				require.Equal(t, protocol.ECT0, h.ECNMode(true), "the replacement tuple retains its ten testing reservations")
				localECNPacket(t, h, now.Add(4*time.Millisecond))
			}
			require.Equal(t, protocol.ECNNon, h.ECNMode(true), "old releases neither extend testing nor reopen Unknown")
		})
	}
}

func TestLocalECNSnapshotSupersession(t *testing.T) {
	t.Run("CE precedes Reno loss undo", func(t *testing.T) {
		for _, tc := range []struct {
			name           string
			outcome        LocalPacketOutcome
			completionLoss bool
		}{
			{name: "immediate"},
			{name: "deferred accepted", outcome: LocalPacketAccepted},
			{name: "invalidated unsubmitted", outcome: LocalPacketUnsubmitted},
			{name: "terminal uncertain", outcome: LocalPacketUncertain},
			{name: "completion retires uncertain ACK-only", outcome: LocalPacketUncertain, completionLoss: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h, _ := newLocalECNTestHandler(t, false)
				now := monotime.Now()
				anchor, token := localECNPacket(t, h, now)
				require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(time.Millisecond)))
				ackBBRECNAt(t, h, now.Add(2*time.Millisecond), ackRanges(anchor), 1, 0)
				var pns []protocol.PacketNumber
				for range 4 {
					pn, token := localECNPacket(t, h, now.Add(3*time.Millisecond))
					pns = append(pns, pn)
					require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(4*time.Millisecond)))
				}
				require.Equal(t, protocol.ByteCount(38400), h.congestion.GetCongestionWindow())
				ackBBRECNAt(t, h, now.Add(5*time.Millisecond), ackRanges(pns[3]), 2, 0)
				require.Equal(t, protocol.ByteCount(26880), h.congestion.GetCongestionWindow())
				last, token := localECNPacket(t, h, now.Add(6*time.Millisecond))
				pns = append(pns, last)
				require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(7*time.Millisecond)))
				for h.QueueProbePacketAt(protocol.Encryption1RTT, now.Add(8*time.Millisecond)) {
				}
				counts, ce := uint64(5), uint64(1)
				if tc.completionLoss {
					pn := h.PopPacketNumber(protocol.Encryption1RTT)
					uncertain, err := h.RegisterLocalPacket(PacketContext{}, now.Add(9*time.Millisecond), pn, protocol.InvalidPacketNumber, nil, nil, protocol.Encryption1RTT, h.ECNMode(true), 1200)
					require.NoError(t, err)
					require.NoError(t, h.CompleteLocalPacket(uncertain, LocalPacketUncertain, now.Add(9*time.Millisecond)))
					proof, token := localECNPacket(t, h, now.Add(9*time.Millisecond))
					require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(9*time.Millisecond)))
					pns = append(pns, proof)
					counts++
				}
				var pending LocalCompletionToken
				if tc.outcome != localPacketPending {
					_, pending = localECNPacket(t, h, now.Add(9*time.Millisecond))
					ce = 2
				}
				ackBBRECNAt(t, h, now.Add(10*time.Millisecond), ackRanges(pns...), counts, ce)
				require.Equal(t, protocol.ECT0, h.ECNMode(true))
				require.Zero(t, h.connStats.PacketsLost.Load(), "pending CE must not delay a confirmed public correction")
				require.Zero(t, h.connStats.BytesLost.Load())
				expected := protocol.ByteCount(18816)
				if tc.outcome != localPacketPending {
					require.Equal(t, protocol.ByteCount(26880), h.congestion.GetCongestionWindow(), "pending CE must resolve before undo can restore the window")
					returnedAt := now.Add(11 * time.Millisecond)
					if tc.completionLoss {
						// Reach ACK-only time loss while the received loss remains
						// inside the existing undo-retention window.
						returnedAt = now.Add(15 * time.Millisecond)
					}
					require.NoError(t, h.CompleteLocalPacket(pending, tc.outcome, returnedAt))
					switch tc.outcome {
					case LocalPacketUnsubmitted:
						expected = 38400
						require.Equal(t, protocol.ECNNon, h.ECNMode(true), "invalid counters do not invent CE or suppress legitimate undo")
					case LocalPacketUncertain:
						if !tc.completionLoss {
							require.Equal(t, protocol.ByteCount(26880), h.congestion.GetCongestionWindow())
							require.True(t, h.QueueProbePacketAt(protocol.Encryption1RTT, now.Add(12*time.Millisecond)))
						}
						expected = 38400
						require.Equal(t, protocol.ECNNon, h.ECNMode(true), "unavailable evidence ends the pending CE decision without invented loss")
					}
				}
				require.Equal(t, expected, h.congestion.GetCongestionWindow())
				ackBBRECNAt(t, h, now.Add(21*time.Millisecond), ackRanges(pns...), counts, ce)
				require.Equal(t, expected, h.congestion.GetCongestionWindow(), "duplicate receipts repeat neither CE nor undo")
			})
		}
	})
	t.Run("historical report limits survive later traffic", func(t *testing.T) {
		for _, bbr := range []bool{false, true} {
			for _, supersede := range []bool{false, true} {
				h, _ := newLocalECNTestHandler(t, bbr)
				now := monotime.Now()
				a, _ := localECNPacket(t, h, now)
				_, tb := localECNPacket(t, h, now)
				_, tc := localECNPacket(t, h, now)
				ackBBRECNAt(t, h, now.Add(time.Millisecond), ackRanges(a), 3, 0)
				if supersede {
					d, td := localECNPacket(t, h, now.Add(2*time.Millisecond))
					require.NoError(t, h.CompleteLocalPacket(td, LocalPacketAccepted, now.Add(3*time.Millisecond)))
					ackBBRECNAt(t, h, now.Add(4*time.Millisecond), ackRanges(d), 3, 0)
				}
				require.NoError(t, h.CompleteLocalPacket(tb, LocalPacketUnsubmitted, now.Add(5*time.Millisecond)))
				d, td := localECNPacket(t, h, now.Add(6*time.Millisecond))
				require.NoError(t, h.CompleteLocalPacket(td, LocalPacketAccepted, now.Add(7*time.Millisecond)))
				require.NoError(t, h.CompleteLocalPacket(tc, LocalPacketAccepted, now.Add(8*time.Millisecond)))
				ackBBRECNAt(t, h, now.Add(9*time.Millisecond), ackRanges(d), 3, 0)
				require.Equal(t, protocol.ECNNon, h.ECNMode(true))
			}
		}
	})
	t.Run("completion supplies ECN without ACK authority", func(t *testing.T) {
		h, r := newLocalECNTestHandler(t, true)
		now := monotime.Now()
		a, _ := localECNPacket(t, h, now)
		_, tb := localECNPacket(t, h, now)
		ackBBRECNAt(t, h, now.Add(time.Millisecond), ackRanges(a), 1, 1)
		before := len(r.feedback)
		require.NoError(t, h.CompleteLocalPacket(tb, LocalPacketAccepted, now.Add(2*time.Millisecond)))
		var ce uint64
		for _, e := range r.feedback[before:] {
			require.False(t, e.HasAck)
			require.Zero(t, e.PersistentCongestion.EndOrdinal)
			ce += e.ECN.Delta.CE
		}
		require.Equal(t, uint64(1), ce)
	})

	t.Run("qualified CE progresses through a pipeline", func(t *testing.T) {
		for _, bbr := range []bool{false, true} {
			h, r := newLocalECNTestHandler(t, bbr)
			now := monotime.Now()
			a, ta := localECNPacket(t, h, now)
			require.NoError(t, h.CompleteLocalPacket(ta, LocalPacketAccepted, now.Add(time.Millisecond)))
			ackBBRECNAt(t, h, now.Add(2*time.Millisecond), ackRanges(a), 1, 0)
			b, tb := localECNPacket(t, h, now.Add(3*time.Millisecond))
			_, pending := localECNPacket(t, h, now.Add(3*time.Millisecond))
			require.NoError(t, h.CompleteLocalPacket(tb, LocalPacketAccepted, now.Add(4*time.Millisecond)))
			before := h.congestion.GetCongestionWindow()
			ackBBRECNAt(t, h, now.Add(5*time.Millisecond), ackRanges(b), 1, 1)
			if bbr {
				require.Equal(t, uint64(1), r.feedback[len(r.feedback)-1].ECN.Delta.CE)
			} else {
				require.Less(t, h.congestion.GetCongestionWindow(), before)
			}
			require.NoError(t, h.CompleteLocalPacket(pending, LocalPacketAccepted, now.Add(6*time.Millisecond)))
		}
	})

	for _, bbr := range []bool{false, true} {
		t.Run(map[bool]string{false: "Reno", true: "BBR"}[bbr], func(t *testing.T) {
			h, r := newLocalECNTestHandler(t, bbr)
			now := monotime.Now()
			a, ta := localECNPacket(t, h, now)
			b, tb := localECNPacket(t, h, now)
			_, tc := localECNPacket(t, h, now)
			ackBBRECNAt(t, h, now.Add(time.Millisecond), ackRanges(a), 1, 0)
			ackBBRECNAt(t, h, now.Add(2*time.Millisecond), ackRanges(b), 1, 1)
			require.NoError(t, h.CompleteLocalPacket(tc, LocalPacketUnsubmitted, now.Add(3*time.Millisecond)))
			require.Equal(t, protocol.ECT0, h.ECNMode(true))
			if bbr {
				var ce uint64
				for _, feedback := range r.feedback {
					ce += feedback.ECN.Delta.CE
				}
				require.Equal(t, uint64(1), ce)
			}
			require.NoError(t, h.CompleteLocalPacket(tb, LocalPacketAccepted, now.Add(4*time.Millisecond)))
			require.NoError(t, h.CompleteLocalPacket(ta, LocalPacketAccepted, now.Add(3*time.Millisecond)))
			d, td := localECNPacket(t, h, now.Add(5*time.Millisecond))
			require.NoError(t, h.CompleteLocalPacket(td, LocalPacketAccepted, now.Add(6*time.Millisecond)))
			ackBBRECNAt(t, h, now.Add(7*time.Millisecond), ackRanges(d), 2, 1)
			require.Equal(t, protocol.ECT0, h.ECNMode(true))
			if bbr {
				require.Zero(t, r.feedback[len(r.feedback)-1].ECN.Delta.CE, "superseded snapshots cannot duplicate congestion")
			}
			for _, invalid := range []string{"regression", "missing", "too few", "excess"} {
				t.Run(invalid, func(t *testing.T) {
					h, _ := newLocalECNTestHandler(t, bbr)
					a, _ := localECNPacket(t, h, now)
					b, _ := localECNPacket(t, h, now)
					c, _ := localECNPacket(t, h, now)
					first := uint64(1)
					if invalid == "missing" {
						first = 0
					}
					if invalid == "excess" {
						first = 4
					}
					ackBBRECNAt(t, h, now.Add(time.Millisecond), ackRanges(a), first, 0)
					second := uint64(1)
					if invalid == "regression" {
						second = 0
					}
					if invalid == "missing" || invalid == "excess" {
						second = 2
					}
					ackBBRECNAt(t, h, now.Add(2*time.Millisecond), ackRanges(b), second, 0)
					ackBBRECNAt(t, h, now.Add(3*time.Millisecond), ackRanges(c), 3, 0)
					require.Equal(t, protocol.ECNNon, h.ECNMode(true), "a newer report cannot repair invalid authenticated evidence")
				})
			}
		})
	}
}

func TestLocalECNLifecycleAndExhaustion(t *testing.T) {
	t.Run("settled flight retains ECN capacity", func(t *testing.T) {
		for _, outcome := range []LocalPacketOutcome{LocalPacketAccepted, LocalPacketUnsubmitted} {
			for _, bbr := range []bool{false, true} {
				t.Run(fmt.Sprintf("BBR=%t/outcome=%d", bbr, outcome), func(t *testing.T) {
					h, events := newLocalECNTestHandler(t, bbr)
					now := monotime.Now()
					anchor, token := localECNPacket(t, h, now)
					require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(time.Millisecond)))
					ackBBRECNAt(t, h, now.Add(2*time.Millisecond), ackRanges(anchor), 1, 0)
					var pns []protocol.PacketNumber
					for range maxECNMarkRanges + 2 {
						pn, token := localECNPacket(t, h, now.Add(3*time.Millisecond))
						pns = append(pns, pn)
						require.NoError(t, h.CompleteLocalPacket(token, outcome, now.Add(4*time.Millisecond)))
					}
					require.Equal(t, protocol.ECT0, h.ECNMode(true), "equivalent settled facts retain semantic range capacity")
					counts := uint64(len(pns))
					if outcome == LocalPacketUnsubmitted {
						pn, token := localECNPacket(t, h, now.Add(5*time.Millisecond))
						require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(6*time.Millisecond)))
						pns, counts = []protocol.PacketNumber{pn}, 1
					}
					ackBBRECNAt(t, h, now.Add(7*time.Millisecond), ackRanges(pns...), counts, 1)
					require.Equal(t, protocol.ECT0, h.ECNMode(true))
					if bbr {
						require.Equal(t, uint64(1), events.feedback[len(events.feedback)-1].ECN.Delta.CE)
					}
				})
			}
		}
	})
	t.Run("migration and uncertain outcome converge in either order", func(t *testing.T) {
		for _, bbr := range []bool{false, true} {
			for _, retirementFirst := range []bool{false, true} {
				t.Run(fmt.Sprintf("BBR=%t/retirement-first=%t", bbr, retirementFirst), func(t *testing.T) {
					h, r := newLocalECNTestHandler(t, bbr)
					now := monotime.Now()
					a, ta := localECNPacket(t, h, now)
					require.NoError(t, h.CompleteLocalPacket(ta, LocalPacketAccepted, now.Add(time.Millisecond)))
					ackBBRECNAt(t, h, now.Add(2*time.Millisecond), ackRanges(a), 1, 0)
					pn, token := localECNPacket(t, h, now.Add(3*time.Millisecond))
					before := len(r.feedback)
					if !retirementFirst {
						require.NoError(t, h.CompleteLocalPacket(token, LocalPacketUncertain, now.Add(4*time.Millisecond)))
					}
					h.MigratedPath(now.Add(5*time.Millisecond), 1200)
					if retirementFirst {
						require.NoError(t, h.CompleteLocalPacket(token, LocalPacketUncertain, now.Add(6*time.Millisecond)))
					}
					require.Equal(t, protocol.ECNNon, h.ECNMode(true))
					ackBBRECNAt(t, h, now.Add(7*time.Millisecond), ackRanges(pn), 2, 0)
					require.Equal(t, protocol.ECNNon, h.ECNMode(true), "late proof cannot reopen unavailable evidence")
					for _, event := range r.feedback[before:] {
						require.Empty(t, event.Lost)
					}
				})
			}
		}
	})
	t.Run("pending retirement waits for a known native outcome", func(t *testing.T) {
		for _, bbr := range []bool{false, true} {
			for _, outcome := range []LocalPacketOutcome{LocalPacketAccepted, LocalPacketUnsubmitted} {
				h, _ := newLocalECNTestHandler(t, bbr)
				now := monotime.Now()
				a, ta := localECNPacket(t, h, now)
				require.NoError(t, h.CompleteLocalPacket(ta, LocalPacketAccepted, now.Add(time.Millisecond)))
				ackBBRECNAt(t, h, now.Add(2*time.Millisecond), ackRanges(a), 1, 0)
				pn, token := localECNPacket(t, h, now.Add(3*time.Millisecond))
				h.MigratedPath(now.Add(4*time.Millisecond), 1200)
				require.NoError(t, h.CompleteLocalPacket(token, outcome, now.Add(5*time.Millisecond)))
				counts := uint64(1)
				if outcome == LocalPacketAccepted {
					counts++
					ackBBRECNAt(t, h, now.Add(6*time.Millisecond), ackRanges(pn), counts, 0)
				}
				require.Equal(t, protocol.ECT0, h.ECNMode(true), "pending retirement alone does not fail validation")
				fresh, accepted := localECNPacket(t, h, now.Add(7*time.Millisecond))
				require.NoError(t, h.CompleteLocalPacket(accepted, LocalPacketAccepted, now.Add(8*time.Millisecond)))
				ackBBRECNAt(t, h, now.Add(9*time.Millisecond), ackRanges(fresh), counts+1, 0)
				require.Equal(t, protocol.ECT0, h.ECNMode(true))
			}
		}
	})

	t.Run("pending mark outlives capable feedback compaction", func(t *testing.T) {
		for _, bbr := range []bool{false, true} {
			for _, outcome := range []LocalPacketOutcome{LocalPacketAccepted, LocalPacketUnsubmitted} {
				h, r := newLocalECNTestHandler(t, bbr)
				now := monotime.Now()
				a, ta := localECNPacket(t, h, now)
				require.NoError(t, h.CompleteLocalPacket(ta, LocalPacketAccepted, now.Add(time.Millisecond)))
				ackBBRECNAt(t, h, now.Add(2*time.Millisecond), ackRanges(a), 1, 0)
				_, pending := localECNPacket(t, h, now.Add(3*time.Millisecond))
				c, tc := localECNPacket(t, h, now.Add(3*time.Millisecond))
				require.NoError(t, h.CompleteLocalPacket(tc, LocalPacketAccepted, now.Add(4*time.Millisecond)))
				ackBBRECNAt(t, h, now.Add(5*time.Millisecond), ackRanges(c), 2, 0)
				require.Equal(t, protocol.ECT0, h.ECNMode(true))
				require.NoError(t, h.CompleteLocalPacket(pending, outcome, now.Add(6*time.Millisecond)))
				require.Equal(t, protocol.ECT0, h.ECNMode(true), "authoritative compaction is not missing evidence")
				d, td := localECNPacket(t, h, now.Add(7*time.Millisecond))
				require.NoError(t, h.CompleteLocalPacket(td, LocalPacketAccepted, now.Add(8*time.Millisecond)))
				ackBBRECNAt(t, h, now.Add(9*time.Millisecond), ackRanges(d), 2, 1)
				require.Equal(t, protocol.ECT0, h.ECNMode(true))
				if bbr {
					require.Equal(t, uint64(1), r.feedback[len(r.feedback)-1].ECN.Delta.CE)
				}
			}
		}
	})

	t.Run("discharged prefixes keep ECN usable", func(t *testing.T) {
		for _, bbr := range []bool{false, true} {
			for _, hole := range []string{"unsubmitted", "loss", "0-RTT drop", "ACK-only", "migration"} {
				t.Run(fmt.Sprintf("%t/%s", bbr, hole), func(t *testing.T) {
					h, _ := newLocalECNTestHandler(t, bbr)
					now := monotime.Now()
					var counts uint64
					if hole == "0-RTT drop" {
						_, token := registerLocalTestPacket(t, h, now, protocol.Encryption0RTT, []Frame{{Frame: &wire.PingFrame{}}})
						h.DropPackets(protocol.Encryption0RTT, now.Add(time.Millisecond))
						require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(time.Millisecond)))
					} else {
						var token LocalCompletionToken
						if hole == "ACK-only" {
							pn := h.PopPacketNumber(protocol.Encryption1RTT)
							var err error
							token, err = h.RegisterLocalPacket(PacketContext{}, now, pn, protocol.InvalidPacketNumber, nil, nil, protocol.Encryption1RTT, h.ECNMode(true), 1200)
							require.NoError(t, err)
						} else {
							_, token = localECNPacket(t, h, now)
						}
						outcome := LocalPacketAccepted
						if hole == "unsubmitted" {
							outcome = LocalPacketUnsubmitted
						}
						require.NoError(t, h.CompleteLocalPacket(token, outcome, now.Add(time.Millisecond)))
						if hole == "migration" && bbr {
							h.MigratedPath(now.Add(time.Millisecond), 1200)
							pn, token := localECNPacket(t, h, now.Add(time.Millisecond))
							require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(time.Millisecond)))
							counts = 1
							ackBBRECNAt(t, h, now.Add(2*time.Millisecond), ackRanges(pn), counts, 0)
						}
					}
					for i := range maxECNMarkRanges + 2 {
						at := now.Add(time.Duration(i+3) * time.Millisecond)
						pn, token := localECNPacket(t, h, at)
						require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, at))
						counts++
						ackBBRECNAt(t, h, at.Add(time.Millisecond), ackRanges(pn), counts, 0)
						require.Equal(t, protocol.ECT0, h.ECNMode(true), "resolved holes cannot force evidence exhaustion")
					}
				})
			}
		}
	})

	for _, bbr := range []bool{false, true} {
		t.Run(map[bool]string{false: "Reno", true: "BBR"}[bbr], func(t *testing.T) {
			now := monotime.Now()
			for _, lifecycle := range []string{"Retry", "0-RTT drop", "close"} {
				t.Run(lifecycle, func(t *testing.T) {
					h, _ := newLocalECNTestHandler(t, bbr)
					_, old := registerLocalTestPacket(t, h, now, protocol.Encryption0RTT, []Frame{{Frame: &wire.PingFrame{}}})
					switch lifecycle {
					case "Retry":
						h.ResetForRetry(now.Add(time.Millisecond))
					case "0-RTT drop":
						h.DropPackets(protocol.Encryption0RTT, now.Add(time.Millisecond))
					case "close":
						h.CloseLocal(now.Add(time.Millisecond))
					}
					require.NoError(t, h.CompleteLocalPacket(old, LocalPacketAccepted, now.Add(2*time.Millisecond)))
					if lifecycle == "close" {
						require.Equal(t, protocol.ECNNon, h.ECNMode(true))
						return
					}
					pn, token := localECNPacket(t, h, now.Add(3*time.Millisecond))
					require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(4*time.Millisecond)))
					ackBBRECNAt(t, h, now.Add(5*time.Millisecond), ackRanges(pn), 1, 0)
					require.Equal(t, protocol.ECT0, h.ECNMode(true), "fresh evidence remains usable after disposal")
				})
			}
			capable := true
			h, _ := newLocalECNTestHandler(t, bbr, &capable)
			anchor, accepted := localECNPacket(t, h, now)
			require.NoError(t, h.CompleteLocalPacket(accepted, LocalPacketAccepted, now.Add(time.Millisecond)))
			ackBBRECNAt(t, h, now.Add(2*time.Millisecond), ackRanges(anchor), 1, 0)
			var old LocalCompletionToken
			for i := 0; i <= maxECNMarkRanges; i++ {
				_, token := localECNPacket(t, h, now)
				if i == 0 {
					old = token
				}
			}
			require.Equal(t, protocol.ECNNon, h.ECNMode(true), "unresolved identities exhaust bounded evidence explicitly")
			require.NoError(t, h.CompleteLocalPacket(old, LocalPacketAccepted, now.Add(2*time.Millisecond)))
			require.Equal(t, protocol.ECNNon, h.ECNMode(true))
			if bbr {
				capable = false
				require.Equal(t, protocol.ECNUnsupported, h.ECNMode(true))
				capable = true
				require.Equal(t, protocol.ECNNon, h.ECNMode(true))
			}
			h.CloseLocal(now.Add(3 * time.Millisecond))
			fresh, _ := newLocalECNTestHandler(t, bbr)
			require.Equal(t, protocol.ECT0, fresh.ECNMode(true))
			if bbr {
				capable := true
				h, _ := newLocalECNTestHandler(t, true, &capable)
				oldPN, old := localECNPacket(t, h, now)
				h.MigratedPath(now.Add(time.Millisecond), 1200)
				require.Equal(t, protocol.ECNNon, h.ECNMode(true), "old unresolved transmissions hold the counter fence")
				capable = false
				require.Equal(t, protocol.ECNUnsupported, h.ECNMode(true))
				capable = true
				require.NoError(t, h.CompleteLocalPacket(old, LocalPacketAccepted, now.Add(2*time.Millisecond)))
				ackBBRECNAt(t, h, now.Add(3*time.Millisecond), ackRanges(oldPN), 1, 0)
				require.Equal(t, protocol.ECT0, h.ECNMode(true))
				pn, token := localECNPacket(t, h, now.Add(4*time.Millisecond))
				require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(5*time.Millisecond)))
				ackBBRECNAt(t, h, now.Add(6*time.Millisecond), ackRanges(pn), 2, 0)
				require.Equal(t, protocol.ECT0, h.ECNMode(true))
			}
		})
	}
}

func TestTargetECNDisabledInterval(t *testing.T) {
	h, _ := newLocalECNTestHandler(t, false)
	now := monotime.Now()
	old, token := localECNPacket(t, h, now)
	h.MigratedPath(now.Add(time.Millisecond), 1200)
	h.SetPathECN(PathECN{})
	ResetForMTUReduction(h, now.Add(2*time.Millisecond), 1200, nil)
	require.Equal(t, protocol.ECNUnsupported, h.ECNMode(true))
	pn, plain := localECNPacket(t, h, now.Add(3*time.Millisecond))
	require.NoError(t, h.CompleteLocalPacket(plain, LocalPacketAccepted, now.Add(4*time.Millisecond)))
	require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(5*time.Millisecond)))
	ackBBRECNAt(t, h, now.Add(6*time.Millisecond), ackRanges(old, pn), 1, 0)
	require.Equal(t, protocol.ECNUnsupported, h.ECNMode(true))
	h.MigratedPath(now.Add(7*time.Millisecond), 1200)
	h.SetPathECN(PathECN{Capable: true})
	ResetForMTUReduction(h, now.Add(8*time.Millisecond), 1200, nil)
	require.Equal(t, protocol.ECT0, h.ECNMode(true))
	next, marked := localECNPacket(t, h, now.Add(9*time.Millisecond))
	require.NoError(t, h.CompleteLocalPacket(marked, LocalPacketAccepted, now.Add(10*time.Millisecond)))
	ackBBRECNAt(t, h, now.Add(11*time.Millisecond), ackRanges(next), 2, 0)
	require.Equal(t, protocol.ECT0, h.ECNMode(true), "cumulative feedback includes the old tuple")
}

func TestTargetECNOrdinaryCapableSwitch(t *testing.T) {
	h, _ := newLocalECNTestHandler(t, false)
	now := monotime.Now()
	for range numECNTestingPackets {
		_, token := localECNPacket(t, h, now)
		require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now))
	}
	require.Equal(t, protocol.ECNNon, h.ECNMode(true))
	h.MigratedPath(now.Add(time.Millisecond), 1200)
	h.SetPathECN(PathECN{Capable: true})
	require.Equal(t, protocol.ECNNon, h.ECNMode(true), "an ordinary capable switch preserves the testing limit")
}

func TestTargetECNDelayedTestingReceipt(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("late completion=%t", late), func(t *testing.T) {
			h, _ := newLocalECNTestHandler(t, false)
			now := monotime.Now()
			old, token := localECNPacket(t, h, now)
			if !late {
				require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now))
			}
			h.MigratedPath(now.Add(time.Millisecond), 1200)
			h.SetPathECN(PathECN{})
			h.MigratedPath(now.Add(2*time.Millisecond), 1200)
			h.SetPathECN(PathECN{Capable: true})
			for i := range numECNTestingPackets {
				require.Equal(t, protocol.ECT0, h.ECNMode(true))
				now = now.Add(3 * time.Millisecond)
				_, current := localECNPacket(t, h, now)
				require.NoError(t, h.CompleteLocalPacket(current, LocalPacketAccepted, now))
				if late && i == 7 {
					require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(time.Millisecond)))
				}
				if !late && i == 0 {
					ackBBRECNAt(t, h, now.Add(time.Millisecond), ackRanges(old), 1, 0)
				}
			}
			require.Equal(t, protocol.ECNNon, h.ECNMode(true), "only a receipt from the new tuple can validate it")
		})
	}
}

func TestTargetECNAllCEAfterRestart(t *testing.T) {
	for _, settle := range []string{"before cutover", "during testing", "before disable", "after disable"} {
		t.Run(settle, func(t *testing.T) {
			h, _ := newLocalECNTestHandler(t, false)
			now := monotime.Now()
			_, old := localECNPacket(t, h, now)
			if settle == "before cutover" {
				require.NoError(t, h.CompleteLocalPacket(old, LocalPacketAccepted, now))
			}
			h.MigratedPath(now.Add(time.Millisecond), 1200)
			h.SetPathECN(PathECN{})
			h.MigratedPath(now.Add(2*time.Millisecond), 1200)
			h.SetPathECN(PathECN{Capable: true})
			var current []protocol.PacketNumber
			for i := range numECNTestingPackets {
				now = now.Add(3 * time.Millisecond)
				pn, token := localECNPacket(t, h, now)
				current = append(current, pn)
				require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now))
				if settle == "during testing" && i == 7 {
					require.NoError(t, h.CompleteLocalPacket(old, LocalPacketAccepted, now.Add(time.Millisecond)))
				}
			}
			ackBBRECNAt(t, h, now.Add(time.Millisecond), ackRanges(current...), 0, numECNTestingPackets)
			require.Empty(t, h.local.ecn.constraints)
			failedAtACK := h.ecnTracker.(*ecnTracker).state == ecnStateFailed
			if settle == "before disable" {
				require.NoError(t, h.CompleteLocalPacket(old, LocalPacketAccepted, now.Add(2*time.Millisecond)))
			}
			h.MigratedPath(now.Add(3*time.Millisecond), 1200)
			h.SetPathECN(PathECN{})
			if settle == "after disable" {
				require.NoError(t, h.CompleteLocalPacket(old, LocalPacketAccepted, now.Add(4*time.Millisecond)))
			}
			h.MigratedPath(now.Add(5*time.Millisecond), 1200)
			h.SetPathECN(PathECN{Capable: true})
			require.True(t, failedAtACK, "fully qualified current feedback decides failure immediately")
			require.Equal(t, protocol.ECNNon, h.ECNMode(true), "all current tests were CE-marked, so failure survives restart")
		})
	}
}

// A received loss can still occupy Reno's undo history when the same ACK
// declares a new loss. Public correction capacity must already be free.
func TestLocalECNFullPathLossCorrection(t *testing.T) {
	for _, bbr := range []bool{false, true} {
		t.Run(fmt.Sprintf("BBR=%t", bbr), func(t *testing.T) {
			h, _ := newLocalECNTestHandler(t, bbr)
			start := monotime.Time(time.Second)
			h.DropPackets(protocol.EncryptionInitial, start)
			h.DropPackets(protocol.EncryptionHandshake, start)
			if bbr {
				addTestBBRPath(t, h, 17, &testECNAuthority{drained: true, capable: true})
			} else {
				require.NoError(t, h.AddPath(17, 1200))
			}
			path := h.path(17)
			path.appDataPackets.pns = newSequentialPacketNumberGenerator(0)
			var tracker packetTracker
			send := func(at monotime.Time) {
				t.Helper()
				pn := path.PopPacketNumber(protocol.Encryption1RTT)
				token, err := h.RegisterLocalPacket(PacketContext{PathID: 17}, at, pn, protocol.InvalidPacketNumber, nil, []Frame{tracker.NewPingFrame(pn)}, protocol.Encryption1RTT, path.ECNMode(true), 1200)
				require.NoError(t, err)
				require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, at))
			}
			check := func(count uint64) {
				t.Helper()
				require.Equal(t, count, h.connStats.PacketsLost.Load())
				require.Equal(t, count*1200, h.connStats.BytesLost.Load())
			}
			for range 11 {
				send(start)
			}
			ecnPathAck(t, h, 17, 17, start.Add(100*time.Millisecond), 1, 0, 10)
			require.Equal(t, []protocol.PacketNumber{0, 1, 2, 3, 4, 5, 6, 7}, tracker.Lost)
			check(8)
			send(start.Add(105 * time.Millisecond))
			ecnPathAck(t, h, 17, 17, start.Add(112*time.Millisecond), 4, 0, 7, 9, 10, 11)
			require.Equal(t, []protocol.PacketNumber{0, 1, 2, 3, 4, 5, 6, 7, 8}, tracker.Lost)
			check(8)
			for _, ms := range []int{113, 114} {
				ecnPathAck(t, h, 17, 17, start.Add(time.Duration(ms)*time.Millisecond), 5, 0, 0)
				check(7)
			}
		})
	}
}

func TestLocalECNEnabledAfterLoss(t *testing.T) {
	h := newLocalTestHandler(t).(*sentPacketHandler)
	start := monotime.Time(time.Second)
	const level = protocol.Encryption1RTT
	var pns []protocol.PacketNumber
	for range 4 {
		pn, token := registerLocalTestPacket(t, h, start, level, []Frame{{Frame: &wire.PingFrame{}}})
		require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, start))
		pns = append(pns, pn)
	}
	ackBBRECNAt(t, h, start.Add(100*time.Millisecond), ackRanges(pns[1:]...), 0, 0)
	require.EqualValues(t, 1, h.connStats.PacketsLost.Load())
	h.SetPathECN(PathECN{Capable: true})
	ackBBRECNAt(t, h, start.Add(101*time.Millisecond), ackRanges(pns[0]), 0, 0)
	require.Zero(t, h.connStats.PacketsLost.Load())
	require.Zero(t, h.connStats.BytesLost.Load())
}

// Nine uncorrected losses overflow the eight-slot nonzero path. The next
// two oldest packets then distinguish equality from strict expiration.
func TestLocalECNPathLossCorrectionLimits(t *testing.T) {
	h, _ := newLocalECNTestHandler(t, false)
	start := monotime.Time(time.Second)
	h.DropPackets(protocol.EncryptionInitial, start)
	h.DropPackets(protocol.EncryptionHandshake, start)
	require.NoError(t, h.AddPath(17, 1200))
	path := h.path(17)
	const level = protocol.Encryption1RTT
	path.appDataPackets.pns = newSequentialPacketNumberGenerator(0)
	var tracker packetTracker
	for range 12 {
		pn := path.PopPacketNumber(level)
		token, err := h.RegisterLocalPacket(PacketContext{PathID: 17}, start, pn, protocol.InvalidPacketNumber, nil, []Frame{tracker.NewPingFrame(pn)}, level, path.ECNMode(true), 1200)
		require.NoError(t, err)
		require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, start))
	}
	ecnPathAck(t, h, 17, 17, start.Add(100*time.Millisecond), 3, 0, 9, 10, 11)
	require.Equal(t, []protocol.PacketNumber{0, 1, 2, 3, 4, 5, 6, 7, 8}, tracker.Lost)
	require.EqualValues(t, 9, h.connStats.PacketsLost.Load())
	expiry := start.Add(3 * path.rttStats.PTO(false))
	for i, tc := range []struct {
		at   monotime.Time
		want uint64
	}{
		{start.Add(101 * time.Millisecond), 9},
		{expiry, 8},
		{expiry.Add(time.Nanosecond), 8},
	} {
		ecnPathAck(t, h, 17, 17, tc.at, uint64(i+4), 0, protocol.PacketNumber(i))
		require.Equal(t, tc.want, h.connStats.PacketsLost.Load(), "ACK %d", i)
		require.Equal(t, tc.want*1200, h.connStats.BytesLost.Load(), "ACK %d", i)
	}
}
