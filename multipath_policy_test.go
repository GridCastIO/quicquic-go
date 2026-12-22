//go:build darwin || linux || freebsd

package quic

import (
	"bytes"
	"fmt"
	"os"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// policyPTO fires the aggregated timer until id's PTO expires, through the same two
// calls as the connection loop, and sends its probes.
func (f *reliableFixture) policyPTO(t *testing.T, id protocol.PathID) {
	t.Helper()
	for range 8 {
		time.Sleep(time.Until(f.c.sentPacketHandler.GetLossDetectionTimeout().ToTime()) + time.Millisecond)
		outcome, err := f.c.sentPacketHandler.OnLossDetectionTimeout(monotime.Now())
		require.NoError(t, err)
		f.c.pathCredit.notePTO(outcome, monotime.Now())
		if outcome.PTO && outcome.PathID == id {
			f.pass(t)
			return
		}
	}
	t.Fatalf("path %d's PTO did not fire", id)
}

// suspectAfterPTOs makes id suspect with three known-accepted attempts.
func (f *reliableFixture) suspectAfterPTOs(t *testing.T, id protocol.PathID) {
	t.Helper()
	f.write(t, 1000)
	f.pass(t)
	for range suspectPTOAttempts {
		f.policyPTO(t, id)
	}
	require.True(t, f.c.pathCredit.members[id].suspect)
}

// answerChallenge answers path id's newest PATH_CHALLENGE from its current tuple.
func (f *reliableFixture) answerChallenge(t *testing.T, id protocol.PathID) {
	t.Helper()
	challenges := policyChallenges(f.parseWrites(t, id))
	require.NotEmpty(t, challenges)
	addr := f.c.pathCredit.members[id].addr
	require.True(t, f.receive(t, id, addr, 1200, &wire.PathResponseFrame{Data: challenges[len(challenges)-1]}))
}

func policyChallenges(writes []reliableWrite) [][8]byte {
	var challenges [][8]byte
	for _, write := range writes {
		for _, frame := range write.frames {
			if challenge, ok := frame.(*wire.PathChallengeFrame); ok {
				challenges = append(challenges, challenge.Data)
			}
		}
	}
	return challenges
}

func (f *reliableFixture) observed() *utils.RTTStats { return f.c.observedRTT() }

func destinationError(cause syscall.Errno) func([]byte) (int, error) {
	return func([]byte) (int, error) { return 0, &os.SyscallError{Syscall: "sendmsg", Err: cause} }
}

func TestPathPolicyThreeAcceptedPTOsPromoteBackup(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		p := f.c.pathCredit
		require.True(t, p.members[1].backup, "a newly validated path starts as a backup")
		require.Zero(t, p.primary, "initial path zero is the sticky primary")

		f.write(t, 1000)
		f.pass(t)
		f.policyPTO(t, 0)
		f.policyPTO(t, 0)
		require.False(t, p.members[0].suspect, "two attempts are not enough")
		require.Equal(t, 2, p.members[0].attempts)
		f.socket.writes = nil
		f.policyPTO(t, 0)

		require.True(t, p.members[0].suspect)
		require.Equal(t, protocol.PathID(1), p.primary)
		require.True(t, p.members[1].backup, "promotion doesn't rewrite local use")
		require.Same(t, p.rtt[1], f.observed())
		require.Nil(t, p.terminals[0], "suspicion spends no wire ID")
		f.pass(t)
		onZero := f.parseWrites(t, 0)
		for _, write := range onZero {
			for _, frame := range write.frames {
				_, abandon := frame.(*wire.PathAbandonFrame)
				require.False(t, abandon, "and sends no PATH_ABANDON")
			}
		}
		require.NotEmpty(t, policyChallenges(onZero), "a suspect path keeps bounded probes")

		// The work stranded on the suspect path returns to the logical owners, so the
		// promoted path carries it without waiting out the backed-off PTO.
		require.Equal(t, 1000, reliableBytes(f.parseWrites(t, 1)))

		// New ordinary work never leaves on the suspect path, though its last PTO's
		// probe credit is still pending.
		f.socket.writes = nil
		f.c.peerParams.MaxDatagramFrameSize = wire.MaxDatagramSize
		f.queueDatagram(t, 100)
		f.write(t, 700)
		f.pass(t)
		onZero = f.parseWrites(t, 0)
		require.Zero(t, reliableBytes(onZero))
		for _, write := range onZero {
			require.Empty(t, write.datagrams)
		}
		onOne := f.parseWrites(t, 1)
		require.Equal(t, 700, reliableBytes(onOne))
		carried := 0
		for _, write := range onOne {
			carried += len(write.datagrams)
		}
		require.Equal(t, 1, carried)

		// The observation follows the survivor, and retention still counts a slower zero.
		p.rtt[1].UpdateRTT(time.Millisecond, 0)
		f.c.rttStats.UpdateRTT(2*time.Second, 0)
		require.Same(t, p.rtt[1], f.observed())
		require.Equal(t, f.c.rttStats.PTO(true), p.largestPTO(true))
	})
}

func TestPathPolicySoleAdmittedPathReachesSuspicion(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newAdmissionFixture(t, protocol.PerspectiveServer)
		f.supplyPeerCIDs(t)
		r := &reliableFixture{admissionFixture: f, stream: reliableStream(t, f.c)}
		r.pass(t)
		r.ackPath(t, 0, 0, r.parseWrites(t, 0))
		r.pass(t)
		f.socket.writes = nil
		p := f.c.pathCredit
		require.Nil(t, p.members[1], "path zero is the only member")

		r.suspectAfterPTOs(t, 0)
		require.Equal(t, noPrimary, p.primary)
		r.answerChallenge(t, 0)
		require.False(t, p.members[0].suspect)
		require.Zero(t, p.primary)

		// The work held while it was suspect leaves without the probes it gave up.
		f.socket.writes = nil
		r.pass(t)
		require.Equal(t, 1000, reliableBytes(r.parseWrites(t, 0)))
	})
}

// newCID announces a CID as long as the path's others, so parseWrites can decode it.
func (f *admissionFixture) newCID(id protocol.PathID, seq, retirePrior uint64) *wire.PathNewConnectionIDFrame {
	length := admissionPeerCID.Len()
	if id == 0 {
		length = f.tc.destConnID.Len()
	}
	cid := bytes.Repeat([]byte{0xc0 + byte(id)}, length)
	cid[0] = byte(seq)
	return &wire.PathNewConnectionIDFrame{PathID: id, SequenceNumber: seq, RetirePriorTo: retirePrior, ConnectionID: protocol.ParseConnectionID(cid), StatelessResetToken: protocol.StatelessResetToken{0xc0 + byte(id), byte(seq)}}
}

// exhaust leaves a path without a live CID: the peer repeats its announcement of one
// that the path has retired and forgotten, now retiring the others too.
func (f *admissionFixture) exhaust(t *testing.T, id protocol.PathID) {
	t.Helper()
	f.exhaustWith(t, id, f.newCID(id, 2, 2))
}

// exhaustWith is exhaust with a chosen frame for the repeated announcement.
func (f *admissionFixture) exhaustWith(t *testing.T, id protocol.PathID, repeated wire.Frame) {
	t.Helper()
	m, now := f.c.connIDManager, monotime.Now()
	spare := f.newCID(id, 2, 0)
	require.NoError(t, creditIngress(t, f.tc, now, spare))
	m.retirePathDestination(id, spare.ConnectionID, now)
	require.NoError(t, f.c.pathCredit.expire(now))
	require.NotContains(t, m.pathCIDs[id].records, spare.SequenceNumber)
	require.NoError(t, creditIngress(t, f.tc, now, repeated))
	_, _, ok := m.pathDestination(id, false)
	require.False(t, ok)
	f.socket.writes = nil
}

func TestPathPolicyZeroWithoutCIDMovesToSurvivor(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveClient)
		f.exhaust(t, 0)

		f.peerSends(t, 0, 2) // the threshold queues path zero's ACK
		f.write(t, 1000)
		f.pass(t)

		writes := f.parseWrites(t, 1)
		require.Equal(t, 1000, reliableBytes(writes))
		require.Equal(t, 1, acksFor(writes, 0))
		require.Len(t, f.socket.writes, len(writes), "nothing leaves on path zero")

		f.socket.writes = nil
		f.closeLocally(t, "path zero has no CID")
		require.Len(t, f.closeWrites(t, 1), 1)
		require.Len(t, f.socket.writes, 1, "path zero sends no close")
	})
}

// Data in flight on a path that loses its last CID can't be repaired there.
func TestPathPolicyWithoutCIDReturnsInFlightData(t *testing.T) {
	for name, newFixture := range map[string]func(*testing.T, protocol.Perspective) *reliableFixture{"reno": newReliableFixture, "bbrv3": newBBRPathFixture} {
		for _, id := range []protocol.PathID{0, 1} {
			t.Run(fmt.Sprintf("%s/path %d", name, id), func(t *testing.T) {
				nativeOrdinaryTest(t, func(t *testing.T) {
					f := newFixture(t, protocol.PerspectiveClient)
					f.c.pathCredit.selectPrimaryPrivate(id)
					f.write(t, 1000)
					f.pass(t)
					require.Equal(t, 1000, reliableBytes(f.parseWrites(t, id)))

					f.exhaust(t, id)
					f.pass(t)

					writes := f.parseWrites(t, 1-id)
					require.Equal(t, 1000, reliableBytes(writes))
					require.Len(t, f.socket.writes, len(writes), "nothing leaves on the path without a CID")
				})
			})
		}
	}
}

func TestPathPolicyZeroWithoutCIDHoldsAlone(t *testing.T) {
	for _, announced := range []bool{false, true} {
		t.Run(fmt.Sprintf("announced=%t", announced), func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := &reliableFixture{admissionFixture: newAdmissionFixture(t, protocol.PerspectiveClient)}
				f.stream = reliableStream(t, f.c)
				f.supplyPeerCIDs(t)
				f.pass(t)
				f.exhaust(t, 0)

				f.write(t, 1000)
				f.pass(t)
				require.Empty(t, f.socket.writes)

				if !announced {
					f.closeLocally(t, "path zero has no CID")
					require.Empty(t, f.socket.writes)
					return
				}
				next := f.newCID(0, 3, 2)
				require.NoError(t, creditIngress(t, f.tc, monotime.Now(), next))
				f.pass(t)
				require.Equal(t, 1000, reliableBytes(f.parseWrites(t, 0)))
				require.Equal(t, next.ConnectionID.Bytes(), f.socket.writes[0].data[1:1+next.ConnectionID.Len()])
			})
		})
	}
}

// Path zero can't send an overdue ACK without a CID, so its alarm must not keep waking
// the run loop.
func TestPathPolicyZeroWithoutCIDLeavesAckAlarm(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := &reliableFixture{admissionFixture: newAdmissionFixture(t, protocol.PerspectiveClient)}
		f.supplyPeerCIDs(t)
		f.pass(t)
		f.exhaust(t, 0)
		f.peerSends(t, 0, 1)
		alarm := f.c.receivedPacketHandler.GetAlarmTimeout()
		require.NotZero(t, alarm)
		time.Sleep(time.Until(alarm.ToTime()) + time.Millisecond)
		f.pass(t)
		require.Empty(t, f.socket.writes)
		require.Equal(t, alarm, f.c.receivedPacketHandler.GetAlarmTimeout(), "the ACK is still owed")

		f.c.timer = time.NewTimer(time.Hour)
		defer f.c.timer.Stop()
		f.c.maybeResetTimer()
		select {
		case <-f.c.timer.C:
			t.Fatal("the overdue alarm woke the run loop at once")
		case <-time.After(time.Millisecond):
		}
	})
}

func TestPathPolicyLocalResultsDoNotCountTowardSuspicion(t *testing.T) {
	for name, nativeError := range map[string]error{"timeout": os.ErrDeadlineExceeded, "capacity": syscall.ENOBUFS} {
		t.Run(name, func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := newReliableFixture(t, protocol.PerspectiveServer)
				p := f.c.pathCredit
				source := f.observed()

				// One accepted flight qualifies one attempt, though packets from it stay
				// outstanding for later PTOs. Everything sent after it stays local.
				f.write(t, 8000)
				f.pass(t)
				f.socket.result = func([]byte) (int, error) { return 0, nativeError }
				for range suspectPTOAttempts + 2 {
					// Service local retry readiness before advancing the recovery-only test
					// clock; the real run loop drains this wake independently of a PTO.
					time.Sleep(endpointRetry)
					f.pass(t)
					f.policyPTO(t, 0)
				}
				require.Equal(t, 1, p.members[0].attempts)
				require.False(t, p.members[0].suspect)
				require.Zero(t, p.primary)
				require.Same(t, source, f.observed())
				require.NoError(t, f.c.emission.consumeLocal())
			})
		})
	}
}

func TestPathPolicyCrossPathAckEstablishesLiveness(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		p := f.c.pathCredit
		f.c.pathCredit.selectPrimaryPrivate(1)
		f.write(t, 1000)
		f.pass(t)
		f.policyPTO(t, 1)
		f.policyPTO(t, 1)
		require.Equal(t, 2, p.members[1].attempts)
		sent := f.parseWrites(t, 1) // the newest is the last probe, still outstanding

		// Unrelated traffic on path zero says nothing about path 1.
		before := p.members[1].livenessAt
		require.True(t, f.receive(t, 0, f.c.RemoteAddr(), 0, &wire.PingFrame{}))
		require.Equal(t, 2, p.members[1].attempts)
		require.Equal(t, before, p.members[1].livenessAt)

		time.Sleep(time.Millisecond)
		f.ackPath(t, 1, 0, sent[len(sent)-1:])
		require.Zero(t, p.members[1].attempts, "the ACK came home on another path")
		require.Greater(t, p.members[1].livenessAt, before)
	})
}

func TestPathPolicyOldTupleEvidenceDoesNotCount(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		p := f.c.pathCredit
		f.c.pathCredit.selectPrimaryPrivate(1)
		f.write(t, 1000)
		f.pass(t)
		sent := f.parseWrites(t, 1)
		f.policyPTO(t, 1)
		require.Equal(t, 1, p.members[1].attempts)

		p.cutTuple(p.members[1])
		require.Zero(t, p.members[1].attempts, "cutover resets the attempts")
		before := p.members[1].livenessAt
		time.Sleep(time.Millisecond)
		f.ackPath(t, 1, 1, sent[:1])
		require.Equal(t, before, p.members[1].livenessAt, "an old-tuple ACK restores nothing")
	})
}

func TestPathPolicyStaleBackupRevalidatesBeforePromotion(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		p := f.c.pathCredit
		time.Sleep(minBackupFreshness + time.Second)
		f.pass(t)
		source := f.observed()
		f.socket.writes = nil

		f.suspectAfterPTOs(t, 0)
		require.Equal(t, noPrimary, p.primary, "a stale backup isn't promoted")
		require.Same(t, source, f.observed(), "with no eligible primary the last observation stays")
		require.Zero(t, reliableBytes(f.parseWrites(t, 1)), "and carries no application data")

		f.queueDatagram(t, 100)
		f.queueDatagram(t, 100)
		f.pass(t)
		require.Nil(t, f.c.datagramQueue.Peek(), "the hold is no eligible carrier")
		require.EqualValues(t, 2, f.c.datagramQueue.sendDrops.Load())
		require.Empty(t, reliableDatagrams(f.parseWrites(t, 0)))
		require.Empty(t, reliableDatagrams(f.parseWrites(t, 1)))

		f.answerChallenge(t, 1)
		require.Equal(t, protocol.PathID(1), p.primary)
		require.Same(t, p.rtt[1], f.observed())
		f.socket.writes = nil
		f.pass(t)
		require.Equal(t, 1000, reliableBytes(f.parseWrites(t, 1)))
	})

	// A PTO pending on the stale backup is still its probe, and carries no DATAGRAM.
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		p := f.c.pathCredit
		p.selectPrimaryPrivate(1)
		f.write(t, 1000)
		f.pass(t)
		p.selectPrimaryPrivate(0)
		time.Sleep(minBackupFreshness + time.Second)
		f.expirePTO(t, 1)
		require.Equal(t, ackhandler.SendPTOAppData, f.recovery(1).SendMode(monotime.Now()))
		p.markSuspect(p.members[0], monotime.Now())
		require.Equal(t, noPrimary, p.primary)

		f.socket.writes = nil
		f.queueDatagram(t, 100)
		f.pass(t)
		require.Nil(t, f.c.datagramQueue.Peek())
		require.EqualValues(t, 1, f.c.datagramQueue.sendDrops.Load())
		require.NotEmpty(t, f.parseWrites(t, 1), "the probe still leaves")
		require.Empty(t, reliableDatagrams(f.parseWrites(t, 1)))
	})
}

func TestPathPolicyAllBackupKeepsTraffic(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		p := f.c.pathCredit
		source := f.observed()
		require.NoError(t, p.setLocalUsePrivate(0, true, monotime.Now()))
		require.Zero(t, p.primary, "all backup keeps the healthy current primary")
		require.Same(t, source, f.observed())

		f.write(t, 1000)
		f.pass(t)
		require.Equal(t, 1000, reliableBytes(f.parseWrites(t, 0)), "backup is no prohibition on useful traffic")

		f.socket.writes = nil
		require.NoError(t, p.setLocalUsePrivate(1, false, monotime.Now()))
		require.Equal(t, protocol.PathID(1), p.primary, "an explicit active path is preferred")
		require.Same(t, source, f.observed(), "path zero stays the observation while it is eligible")
	})
}

func TestPathPolicyRecoveryDemotesWithoutOscillation(t *testing.T) {
	for _, order := range []struct {
		name  string
		acked func(reliableWrite) bool // what an ACK covers before the response; nil sends none
	}{
		{name: "response first"},
		{name: "ack of drained data first", acked: func(write reliableWrite) bool { return len(write.streams) != 0 }},
		{name: "ack of the challenge first", acked: func(write reliableWrite) bool { return len(policyChallenges([]reliableWrite{write})) != 0 }},
	} {
		t.Run(order.name, func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := newReliableFixture(t, protocol.PerspectiveServer)
				p := f.c.pathCredit
				observation := f.c.rttObservation
				f.socket.writes = nil
				f.suspectAfterPTOs(t, 0)
				require.Equal(t, protocol.PathID(1), p.primary)
				require.Same(t, p.rtt[1], f.observed())

				if order.acked != nil {
					f.ackPath(t, 0, 0, slices.DeleteFunc(f.parseWrites(t, 0), func(write reliableWrite) bool { return !order.acked(write) }))
					require.True(t, p.members[0].suspect, "neither ACK is liveness")
				}
				f.answerChallenge(t, 0)
				require.False(t, p.members[0].suspect)
				require.True(t, p.members[0].backup, "a recovered path comes back as a backup, though it was active")
				require.Equal(t, protocol.PathID(1), p.primary, "and leaves the promoted primary alone")
				require.Same(t, f.c.rttStats, f.observed(), "a live, eligible path zero is the legacy observation")
				require.Same(t, observation, f.c.rttObservation)

				// The probes it couldn't send while suspect don't put it ahead of the primary.
				f.socket.writes = nil
				f.write(t, 1000)
				f.pass(t)
				require.Zero(t, reliableBytes(f.parseWrites(t, 0)))
				require.Equal(t, 1000, reliableBytes(f.parseWrites(t, 1)))

				// An explicit choice overrides the demotion.
				require.NoError(t, p.setLocalUsePrivate(0, false, monotime.Now()))
				require.Zero(t, p.primary)
				require.False(t, p.members[0].backup)
			})
		})
	}
}

func TestPathPolicyLivenessKeepsHealthyPathPTO(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		p := f.c.pathCredit
		f.write(t, 1000)
		f.pass(t)
		f.socket.writes = nil
		f.expirePTO(t, 0)
		require.Equal(t, ackhandler.SendPTOAppData, f.recovery(0).SendMode(monotime.Now()))

		// Only suspicion strands probes, so a path that never left the scheduler still owes its own.
		p.noteLiveness(p.members[0], monotime.Now())
		require.Equal(t, ackhandler.SendPTOAppData, f.recovery(0).SendMode(monotime.Now()))
		f.pass(t)
		require.Equal(t, 1000, reliableBytes(f.parseWrites(t, 0)))
	})
}

func TestPathPolicyDestinationErrorMovesToSurvivor(t *testing.T) {
	for _, cause := range []syscall.Errno{syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EACCES, syscall.EPERM} {
		t.Run(cause.Error(), func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := newReliableFixture(t, protocol.PerspectiveServer)
				p := f.c.pathCredit
				f.socket.result = destinationError(cause)
				f.write(t, 1000)
				f.pass(t)
				f.socket.result = nil

				require.True(t, p.members[0].suspect)
				require.False(t, p.members[1].suspect, "only the matching tuple")
				require.Equal(t, protocol.PathID(1), p.primary)
				require.Nil(t, p.terminals[0])
				f.socket.writes = nil
				f.pass(t)
				require.Equal(t, 1000, reliableBytes(f.parseWrites(t, 1)))
			})
		})
	}
}

func TestPathPolicyDestinationErrorWithoutSurvivorRetainsValidation(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		p := f.c.pathCredit
		f.socket.result = destinationError(syscall.EHOSTUNREACH)
		f.write(t, 1000)
		f.pass(t)
		f.c.pathCredit.selectPrimaryPrivate(1)
		f.pass(t)
		require.True(t, p.members[0].suspect)
		require.True(t, p.members[1].suspect)
		require.Equal(t, noPrimary, p.primary)
		source := f.observed()
		f.socket.result = nil

		// Nothing ordinary leaves, and the peer's packets are still acknowledged.
		f.socket.writes = nil
		f.write(t, 500)
		require.True(t, f.receive(t, 0, f.c.RemoteAddr(), 0, &wire.PingFrame{}))
		f.pass(t)
		require.Equal(t, blockModeCongestionLimited, f.c.blocked, "the hold keeps the ACK and loss alarms")
		time.Sleep(time.Until(f.c.receivedPacketHandler.GetAlarmTimeout().ToTime()) + time.Millisecond)
		f.pass(t)
		require.Zero(t, reliableBytes(f.parseWrites(t, 0))+reliableBytes(f.parseWrites(t, 1)))
		acked := false
		for _, write := range f.parseWrites(t, 0) {
			acked = acked || len(write.acks) != 0
		}
		require.True(t, acked)
		require.NoError(t, f.c.emission.consumeLocal(), "this isn't a connection error")
		require.Same(t, source, f.observed())

		f.answerChallenge(t, 1)
		require.Equal(t, protocol.PathID(1), p.primary)
		f.socket.writes = nil
		f.pass(t)
		require.Equal(t, 1500, reliableBytes(f.parseWrites(t, 1)))
	})
}

func TestPathPolicyStaleDestinationResultDoesNotDemote(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		p := f.c.pathCredit
		f.c.pathCredit.selectPrimaryPrivate(1)
		f.socket.hold = func([]byte) bool { return true }
		f.socket.result = destinationError(syscall.ECONNREFUSED)
		f.write(t, 1000)
		f.pass(t)

		// The tuple moves on while the old one's native result is outstanding.
		p.cutTuple(p.members[1])
		f.socket.hold = nil
		close(f.socket.gate)
		synctest.Wait()
		f.socket.result = nil
		require.NoError(t, f.c.emission.consumeLocal())
		require.False(t, p.members[1].suspect)
		require.Equal(t, protocol.PathID(1), p.primary)
	})
}

func TestPathPolicyEndpointFatalStaysWithEndpoint(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		f.socket.result = destinationError(syscall.EBADF)
		f.write(t, 1000)
		synctest.Wait()
		require.NoError(t, f.c.pathCredit.expire(monotime.Now()))
		f.c.triggerSending(monotime.Now())
		synctest.Wait()
		require.Error(t, f.c.emission.consumeLocal(), "a server's paths share its one endpoint, so none survives")
		require.False(t, f.c.pathCredit.members[0].suspect, "and is not a destination failure")
	})
}

func TestPathPolicyPeerStatusIsAdvisory(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		p := f.c.pathCredit
		addr := f.c.RemoteAddr()
		require.True(t, f.receive(t, 0, addr, 0, &wire.PathStatusFrame{PathID: 0, SequenceNumber: 2, Backup: true}))
		require.True(t, p.members[0].peerBackup)
		require.False(t, p.members[0].backup, "the peer can't change local use")
		require.Zero(t, p.primary, "nor move a healthy primary")

		require.True(t, f.receive(t, 0, addr, 0, &wire.PathStatusFrame{PathID: 0, SequenceNumber: 1, Backup: false}))
		require.True(t, p.members[0].peerBackup, "a stale sequence number is ignored")

		// A backup-preferring peer can't hold back the only surviving path.
		require.True(t, f.receive(t, 0, addr, 0, &wire.PathStatusFrame{PathID: 1, SequenceNumber: 3, Backup: true}))
		f.suspectAfterPTOs(t, 0)
		require.Equal(t, protocol.PathID(1), p.primary)
	})
}

// pingTurn drives ACK turns on path id until one carries the periodic PING.
func (f *reliableFixture) pingTurn(t *testing.T, id protocol.PathID) reliableWrite {
	t.Helper()
	for range protocol.MaxNonAckElicitingAcks + 2 {
		f.socket.writes = nil
		f.peerSends(t, id, 2)
		f.pass(t)
		for _, write := range f.parseWrites(t, id) {
			if len(write.frames) != 0 {
				require.IsType(t, &wire.PingFrame{}, write.frames[0])
				return write
			}
		}
	}
	t.Fatalf("no turn on path %d carried a PING", id)
	return reliableWrite{}
}

// queuePayload queues stream data, a retransmission and a DATAGRAM.
func (f *reliableFixture) queuePayload(t *testing.T) {
	t.Helper()
	f.c.peerParams.MaxDatagramFrameSize = wire.MaxDatagramSize
	f.c.retransmissionQueue.addAppData(&wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: 100})
	f.queueDatagram(t, 100)
	f.write(t, 500)
}

// A PTO off the designated primary on a path holding only PINGs and acknowledgments
// sends both probes as bare PINGs, so queued payload stays for the primary. The
// designated primary, and a path holding outstanding data, keep today's probes.
func TestPathPolicyBarePingProbe(t *testing.T) {
	t.Run("backup holding a turn PING", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newReliableFixture(t, protocol.PerspectiveServer)
			f.pingTurn(t, 1)
			f.socket.writes = nil
			f.queuePayload(t)
			f.expirePTO(t, 1)
			f.sendOnce(t)

			onOne := f.parseWrites(t, 1)
			require.Len(t, onOne, 2, "both probes of the PTO leave on path 1")
			for _, probe := range onOne {
				require.Empty(t, probe.streams)
				require.Empty(t, probe.datagrams)
				require.Len(t, probe.frames, 1)
				require.IsType(t, &wire.PingFrame{}, probe.frames[0])
			}
			onZero := f.parseWrites(t, 0)
			require.Equal(t, 500, reliableBytes(onZero), "queued data leaves on the primary")
			require.Equal(t, 1, len(slices.DeleteFunc(slices.Clone(onZero), func(w reliableWrite) bool { return len(w.datagrams) == 0 })))
			require.False(t, f.c.retransmissionQueue.HasData(protocol.Encryption1RTT))
		})
	})
	t.Run("designated primary holding only a PING", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newReliableFixture(t, protocol.PerspectiveServer)
			f.c.pathCredit.selectPrimaryPrivate(1)
			f.pingTurn(t, 0)
			f.c.pathCredit.selectPrimaryPrivate(0)
			f.socket.writes = nil
			f.queuePayload(t)
			f.expirePTO(t, 0)
			f.sendOnce(t)
			require.Positive(t, reliableBytes(f.parseWrites(t, 0)), "its probes may carry data")
		})
	})
	t.Run("backup holding stream data", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newReliableFixture(t, protocol.PerspectiveServer)
			f.c.pathCredit.selectPrimaryPrivate(1)
			f.write(t, 1000)
			f.pass(t)
			require.Equal(t, 1000, reliableBytes(f.parseWrites(t, 1)))
			f.c.pathCredit.selectPrimaryPrivate(0)
			f.socket.writes = nil
			f.expirePTO(t, 1)
			f.sendOnce(t)
			require.Positive(t, reliableBytes(f.parseWrites(t, 1)), "its probe retransmits that data")
		})
	})
}

// A turn's PING on a backup the peer sends on is ordinary current-tuple evidence
// under the existing policy: its acknowledgment is liveness that keeps the backup
// fresh for promotion, and its unanswered PTOs make the backup suspect.
func TestPathPolicyBackupPingEvidence(t *testing.T) {
	t.Run("acknowledged PING keeps the backup fresh", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newReliableFixture(t, protocol.PerspectiveServer)
			p := f.c.pathCredit
			m := p.members[1]
			time.Sleep(9 * time.Second)
			ping := f.pingTurn(t, 1)
			m.attempts = 1
			f.ackPath(t, 1, 1, []reliableWrite{ping})
			require.Zero(t, m.attempts, "attempts clear")
			require.Equal(t, monotime.Now(), m.livenessAt, "liveness refreshes")

			// Long after activation, the backup is still fresh, so the primary's failure
			// promotes it without revalidating it first.
			time.Sleep(4 * time.Second)
			f.socket.writes = nil
			f.suspectAfterPTOs(t, 0)
			require.Equal(t, protocol.PathID(1), p.primary)
			require.Nil(t, m.candidate, "no revalidation")
			require.Empty(t, policyChallenges(f.parseWrites(t, 1)))
		})
	})
	t.Run("unacknowledged PINGs make the backup suspect", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newReliableFixture(t, protocol.PerspectiveServer)
			p := f.c.pathCredit
			m := p.members[1]
			f.pingTurn(t, 1)
			f.socket.writes = nil
			for range suspectPTOAttempts {
				require.False(t, m.suspect)
				f.policyPTO(t, 1)
			}
			require.True(t, m.suspect)
			require.Zero(t, p.primary, "the healthy primary stays")
			require.NotNil(t, m.candidate, "revalidation starts")
			for _, probe := range f.parseWrites(t, 1) {
				require.Empty(t, probe.streams, "probes stay bare")
			}
			require.NotEmpty(t, policyChallenges(f.parseWrites(t, 1)))
			var acks ackhandler.AckCarriage
			p.holdHomes(&acks)
			require.False(t, acks.Holds(1), "its targets are released")
			challenges := f.socket.writes
			f.socket.writes = nil
			f.peerSends(t, 1, 2)
			f.pass(t)
			require.Equal(t, 1, acksFor(f.parseWrites(t, 0), 1))
			require.Zero(t, acksFor(f.parseWrites(t, 1), 1))

			f.socket.writes = challenges
			f.answerChallenge(t, 1)
			require.False(t, m.suspect)
			require.True(t, m.backup, "it recovers as a backup")
			require.Zero(t, p.primary)
		})
	})
	t.Run("peer goes idle after a PING turn", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newReliableFixture(t, protocol.PerspectiveServer)
			m := f.c.pathCredit.members[1]
			ping := f.pingTurn(t, 1)
			f.socket.writes = nil
			for range 3 {
				time.Sleep(protocol.MaxAckDelay)
				f.pass(t)
			}
			require.Empty(t, f.parseWrites(t, 1), "no further turn or PING")
			time.Sleep(50 * time.Millisecond)
			f.ackPath(t, 1, 1, []reliableWrite{ping})
			require.Equal(t, monotime.Now(), m.livenessAt, "a late acknowledgment is liveness")
		})
	})
}
