//go:build darwin || linux || freebsd

package quic

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// destination is the CID ordinary packets on a path carry now.
func (f *admissionFixture) destination(t *testing.T, id protocol.PathID) protocol.ConnectionID {
	t.Helper()
	cid, _, ok := f.c.connIDManager.pathDestination(id, false)
	require.True(t, ok)
	return cid
}

// replaceCID has the peer supply sequence 2 on a path and retire everything below it.
func (f *admissionFixture) replaceCID(t *testing.T, id protocol.PathID) protocol.ConnectionID {
	t.Helper()
	next := f.newCID(id, 2, 2)
	require.NoError(t, creditIngress(t, f.tc, monotime.Now(), next))
	require.Equal(t, next.ConnectionID, f.destination(t, id))
	return next.ConnectionID
}

// unblock lets the held native call return and every later write proceed.
func (s *nativeProbeSocket) unblock() {
	s.hold = nil
	s.release()
	synctest.Wait()
}

// settle runs passes until paced work has left, well before any PTO.
func (f *reliableFixture) settle(t *testing.T) {
	t.Helper()
	for range 5 {
		time.Sleep(time.Millisecond)
		f.pass(t)
	}
}

// passWhileWoken runs a pass, then another each time something would wake the run loop.
// It never advances time, so work that needs a timer stays undone.
func (f *reliableFixture) passWhileWoken(t *testing.T) {
	t.Helper()
	for range 10 {
		f.admissionFixture.pass(t)
		select {
		case <-f.c.sendingScheduled:
		case <-f.c.emission.localWakeup():
		default:
			return
		}
	}
	t.Fatal("the run loop never rests")
}

// addressedTo counts the writes that carry cid as their destination.
func addressedTo(writes []nativeProbeWrite, cid protocol.ConnectionID) int {
	count := 0
	for _, write := range writes {
		if bytes.Equal(write.data[1:1+cid.Len()], cid.Bytes()) {
			count++
		}
	}
	return count
}

// parsedOn decodes writes for one path without disturbing the socket's record.
func (f *reliableFixture) parsedOn(t *testing.T, id protocol.PathID, writes []nativeProbeWrite) (parsed []reliableWrite) {
	t.Helper()
	f.on(&nativeProbeSocket{writes: writes}, func() { parsed = f.parseWrites(t, id) })
	return parsed
}

// newZeroCID is newCID for path zero, announced in the ordinary frame.
func (f *admissionFixture) newZeroCID(seq, retirePrior uint64) *wire.NewConnectionIDFrame {
	next := f.newCID(0, seq, retirePrior)
	return &wire.NewConnectionIDFrame{SequenceNumber: seq, RetirePriorTo: retirePrior, ConnectionID: next.ConnectionID, StatelessResetToken: next.StatelessResetToken}
}

// requireStreamOnce checks that the writes carry stream bytes [0, n), each exactly
// once, and that no path reuses a packet number.
func (f *reliableFixture) requireStreamOnce(t *testing.T, writes []nativeProbeWrite, n int) {
	t.Helper()
	var ranges [][2]int
	for _, id := range []protocol.PathID{0, 1} {
		numbers := make(map[protocol.PacketNumber]bool)
		for _, write := range f.parsedOn(t, id, writes) {
			require.False(t, numbers[write.pn], "path %d reused packet number %d", id, write.pn)
			numbers[write.pn] = true
			for _, frame := range write.streams {
				ranges = append(ranges, [2]int{int(frame.Offset), int(frame.Offset) + len(frame.Data)})
			}
		}
	}
	slices.SortFunc(ranges, func(a, b [2]int) int { return a[0] - b[0] })
	next := 0
	for _, r := range ranges {
		require.Equal(t, next, r[0], "stream ranges %v", ranges)
		next = r[1]
	}
	require.Equal(t, n, next, "stream ranges %v", ranges)
}

// The socket records a write before it blocks, so the first recorded write proves that
// native call began before the retirement. Every later write began after it.
func TestRetiredPathCIDStopsQueuedWrites(t *testing.T) {
	const size = 6000
	const (
		replaced  = iota // the path moves to a new CID
		exhausted        // the path has no live CID left
		kept             // nothing retires
	)
	retirements := []struct {
		name    string
		outcome int
		paths   []protocol.PathID
		retire  func(*testing.T, *reliableFixture, protocol.PathID)
	}{
		{"replacement", replaced, []protocol.PathID{0, 1}, func(t *testing.T, f *reliableFixture, id protocol.PathID) {
			f.replaceCID(t, id)
		}},
		{"replacement in NEW_CONNECTION_ID", replaced, []protocol.PathID{0}, func(t *testing.T, f *reliableFixture, _ protocol.PathID) {
			require.NoError(t, creditIngress(t, f.tc, monotime.Now(), f.newZeroCID(2, 2)))
		}},
		{"last live CID", exhausted, []protocol.PathID{0, 1}, func(t *testing.T, f *reliableFixture, id protocol.PathID) {
			f.exhaust(t, id)
		}},
		{"last live CID in NEW_CONNECTION_ID", exhausted, []protocol.PathID{0}, func(t *testing.T, f *reliableFixture, _ protocol.PathID) {
			f.exhaustWith(t, 0, f.newZeroCID(2, 2))
		}},
		{"announcement alone", kept, []protocol.PathID{0, 1}, func(t *testing.T, f *reliableFixture, id protocol.PathID) {
			require.NoError(t, creditIngress(t, f.tc, monotime.Now(), f.newCID(id, 2, 0)))
		}},
	}
	for _, retirement := range retirements {
		for _, requests := range []int{1, 3} { // later members of the claimed request, or requests queued behind it
			for _, id := range retirement.paths {
				t.Run(fmt.Sprintf("%s/%d requests/path %d", retirement.name, requests, id), func(t *testing.T) {
					nativeOrdinaryTest(t, func(t *testing.T) {
						f := newReliableFixture(t, protocol.PerspectiveClient)
						f.c.pathCredit.selectPrimaryPrivate(id)
						old, lost := f.destination(t, id), f.c.connStats.PacketsLost.Load()
						f.socket.hold = nativeProbeHoldAll
						for range requests {
							f.write(t, size/requests)
							f.admissionFixture.pass(t)
						}
						held := slices.Clone(f.socket.writes)
						require.Len(t, held, 1, "only the first write has entered the socket")
						require.Equal(t, 1, addressedTo(held, old))

						planned, _ := f.c.pathCredit.recoveryOn(id).PeekPacketNumber(protocol.Encryption1RTT)
						retirement.retire(t, f, id)
						f.socket.writes = nil
						f.socket.unblock()
						if retirement.outcome == kept {
							require.Equal(t, 5, addressedTo(f.socket.writes, old), "a live CID keeps its queued traffic")
						}
						f.settle(t)
						later := f.socket.writes
						switch retirement.outcome {
						case replaced:
							require.Zero(t, addressedTo(later, old), "no write starts under the retired CID")
							for _, write := range f.parsedOn(t, id, later) {
								require.GreaterOrEqual(t, write.pn, planned, "a refused packet's number stays spent")
							}
							f.requireStreamOnce(t, append(held, later...), size)
						case exhausted:
							require.Zero(t, addressedTo(later, old), "no write starts under the retired CID")
							require.Empty(t, f.parseWrites(t, id), "the path stays silent")
							// The survivor also repairs the held packet, which the path no longer can.
							f.requireStreamOnce(t, later, size)
						case kept:
							f.requireStreamOnce(t, append(held, later...), size)
						}
						require.Equal(t, lost, f.c.connStats.PacketsLost.Load(), "a local refusal is not network loss")
					})
				})
			}
		}
	}
}

// Refused requests return to their owner while the blocked write is still inside the
// socket, so a path on another endpoint carries their data without waiting for it.
func TestRetiredPathCIDReturnsQueuedDataBehindBlockedWrite(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f, survivor := newTargetPathFixture(t)
		f.socket.hold = nativeProbeHoldAll
		for range 3 {
			f.write(t, 1000)
			f.admissionFixture.pass(t)
		}
		require.Len(t, f.socket.writes, 1, "only the first write has entered the socket")
		require.Equal(t, 1000, reliableBytes(f.parseWrites(t, 0)))
		sender := f.c.emission.local.(*nativeOrdinarySender)
		require.Nil(t, sender.stagedHead(sender.participant), "the endpoint owns the later requests")

		f.passWhileWoken(t) // leaves no earlier wake to credit
		f.exhaust(t, 0)
		f.passWhileWoken(t)
		require.Equal(t, 2000, f.targetBytes(t, survivor, 1), "the queued requests come back; the held one is still borrowed")

		f.socket.unblock()
		f.settle(t)
		require.Empty(t, f.socket.writes, "the path stays silent")
		require.Equal(t, 3000, f.targetBytes(t, survivor, 1), "the survivor also repairs the held packet")
	})
}

// The connection ends when its last path has no room to store another CID. The refused
// announcement still retires what it covers, so the shutdown can't use those CIDs either.
func TestRetiredPathCIDStopsShutdownWritesWithFullStore(t *testing.T) {
	const full = maxPathCIDRecords // the first sequence number without room
	for _, test := range []struct {
		name        string
		retirePrior uint64
		closeFirst  bool // the connection closes before the held write returns
		writes      int
	}{
		{"kept, writer first", full - 1, false, 6}, // five data packets and the close
		{"kept, close first", full - 1, true, 1},   // the close alone, as it ends queued data
		{"retired, writer first", full, false, 0},
		{"retired, close first", full, true, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := &reliableFixture{admissionFixture: newAdmissionFixture(t, protocol.PerspectiveClient)}
				f.stream = reliableStream(t, f.c)
				for seq := uint64(1); seq < full; seq++ {
					require.NoError(t, creditIngress(t, f.tc, monotime.Now(), f.newCID(0, seq, seq)))
				}
				f.settle(t)
				last := f.destination(t, 0)
				f.socket.writes = nil
				f.socket.hold = nativeProbeHoldAll
				f.write(t, 6000)
				f.admissionFixture.pass(t)
				require.Len(t, f.socket.writes, 1, "only the first write has entered the socket")
				f.socket.writes = nil

				err := creditIngress(t, f.tc, monotime.Now(), f.newCID(0, full, test.retirePrior))
				var transportErr *qerr.TransportError
				require.ErrorAs(t, err, &transportErr)
				require.Equal(t, qerr.InternalError, transportErr.ErrorCode)
				require.Len(t, f.c.connIDManager.pathCIDs[0].records, full, "the store stays bounded")

				if !test.closeFirst {
					f.socket.unblock()
				}
				f.c.sentFirstPacket = true // the fixture has no Initial flight
				f.c.handleCloseError(&closeError{err: err})
				f.c.emission.local.Close()
				if test.closeFirst {
					f.socket.unblock()
				}
				synctest.Wait()
				require.Equal(t, test.writes, addressedTo(f.socket.writes, last))
				require.Len(t, f.socket.writes, test.writes)
			})
		})
	}
}

// Both paths use one endpoint and CIDs with the same sequence number. Retiring path
// zero's settles its staged request and leaves path one's behind it.
func TestRetiredPathCIDSettlesOnlyItsStagedRequest(t *testing.T) {
	for _, test := range []struct {
		name   string
		settle func(*testing.T, *nativeOrdinarySender)
	}{
		{"by the run loop", func(t *testing.T, sender *nativeOrdinarySender) {
			require.NoError(t, sender.consume())
		}},
		// The run loop settles revoked requests before it offers any. The endpoint must
		// still not take one it is offered for the end of the participant.
		{"by the endpoint", func(_ *testing.T, sender *nativeOrdinarySender) {
			sender.participant.ready <- 0
			sender.serviceParticipant(sender.participant)
		}},
	} {
		t.Run(test.name, func(t *testing.T) { testRetiredPathCIDStagedRequest(t, test.settle) })
	}
}

func testRetiredPathCIDStagedRequest(t *testing.T, settle func(*testing.T, *nativeOrdinarySender)) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveClient)
		sender := f.c.emission.local.(*nativeOrdinarySender)
		f.c.peerParams.MaxDatagramFrameSize = wire.MaxDatagramSize
		old, other := f.destination(t, 0), f.destination(t, 1)
		f.socket.hold = nativeProbeHoldAll
		for range 4 { // fills the participant, so later requests stay staged
			require.NoError(t, sender.endpoint.offer(sender.participant, nativeProbeLane, endpointTestRequest(sender.participant.id, "occupy native")))
		}
		synctest.Wait()
		f.write(t, 1000)
		f.queueDatagram(t, 100)
		f.admissionFixture.pass(t)
		first := sender.stagedHead(sender.participant)
		require.NotNil(t, first)
		require.Zero(t, first.identity.path)
		require.True(t, first.offered, "the endpoint refused the request for capacity")
		f.c.pathCredit.selectPrimaryPrivate(1)
		f.write(t, 700)
		f.admissionFixture.pass(t)
		var second *ordinaryLocalRecord
		for i := range sender.records {
			if r := &sender.records[i]; r.state == ordinaryStaged && r.identity.path == 1 {
				second = r
			}
		}
		require.NotNil(t, second)
		require.Equal(t, first.request.connIDPermit.sequence, second.request.connIDPermit.sequence)
		refused, kept := first.request.members[0].buffer, second.request.members[0].buffer

		f.replaceCID(t, 0)
		require.Equal(t, ordinaryStaged, first.state, "the retirement itself settles nothing")
		settle(t, sender)
		require.Zero(t, refused.refCount, "the refused request releases its storage")
		require.Equal(t, ordinaryStaged, second.state)
		require.Equal(t, 1, kept.refCount, "a refusal costs no other request")
		require.EqualValues(t, 1, sender.droppedDatagrams)

		f.socket.writes = nil
		f.socket.unblock()
		f.settle(t)
		require.Zero(t, addressedTo(f.socket.writes, old))
		require.NotZero(t, addressedTo(f.socket.writes, other), "the same sequence stays usable on its own path")
		f.requireStreamOnce(t, f.socket.writes, 1700)
		require.Empty(t, reliableDatagrams(append(f.parseWrites(t, 0), f.parseWrites(t, 1)...)), "an unreliable DATAGRAM is never replayed")
		require.EqualValues(t, 1, sender.droppedDatagrams)
	})
}

// A validation probe can carry a CID the path's ordinary traffic doesn't use. Only its
// own path's retirement stops it.
func TestRetiredPathCIDStopsQueuedProbe(t *testing.T) {
	for _, retired := range []protocol.PathID{0, 1} {
		t.Run(fmt.Sprintf("path %d retires", retired), func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := newAdmissionFixture(t, protocol.PerspectiveClient)
				f.supplyPeerCIDs(t)
				f.pass(t)
				sender := f.c.emission.local.(*nativeOrdinarySender)
				f.socket.writes = nil
				f.socket.hold = nativeProbeHoldAll
				require.NoError(t, sender.endpoint.offer(sender.participant, nativeProbeLane, endpointTestRequest(sender.participant.id, "occupy native")))
				synctest.Wait()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel() // so a failed check doesn't leave the operation blocked
				errs := f.openAsync(ctx, nil, admissionTupleA)
				f.pass(t)
				candidate := f.c.pathCredit.members[1].candidate
				old := candidate.connID
				require.True(t, sender.probesPending(nil, &candidate.probe.probeEpoch), "the probe waits behind the held write")
				require.Len(t, f.socket.writes, 1)

				// A validation retry needs a CID the path has not used, so the peer adds a spare.
				require.NoError(t, creditIngress(t, f.tc, monotime.Now(), f.newCID(1, 3, 0)))
				f.replaceCID(t, retired)
				f.socket.writes = nil
				f.socket.unblock()
				if retired == 0 {
					require.Equal(t, 1, addressedTo(f.socket.writes, old), "path one's CID is still live")
				} else {
					require.Zero(t, addressedTo(f.socket.writes, old))
					time.Sleep(250 * time.Millisecond) // past the retry interval, short of the validation deadline
					f.pass(t)
					require.Zero(t, addressedTo(f.socket.writes, old))
					require.Len(t, admissionChallenges(f.peerWrites(t, 1)), 1, "validation retries on a live CID")
				}
				cancel()
				f.pass(t)
				require.ErrorIs(t, <-errs, context.Canceled)
			})
		})
	}
}

// A migration probes with a CID the path's ordinary traffic doesn't use yet, so the peer
// can retire the current one and leave the probe's alone.
func TestRetiredPathCIDFollowsMigrationProbe(t *testing.T) {
	for _, retired := range []bool{false, true} {
		t.Run(fmt.Sprintf("probe's CID retired=%t", retired), func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := newAdmissionFixture(t, protocol.PerspectiveClient)
				f.supplyPeerCIDs(t)
				f.pass(t)
				target, socket := migrationTarget(t, f)
				socket.hold = nativeProbeHoldAll
				sender := f.c.emission.local.(*nativeOrdinarySender)
				ready, err := sender.probeTargetReady(target)
				require.NoError(t, err)
				require.True(t, ready)
				participant := sender.targets[0]
				require.NoError(t, participant.endpoint.offer(participant, nativeProbeLane, endpointTestRequest(participant.id, "occupy native")))
				synctest.Wait()

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel() // so a failed check doesn't leave the operation blocked
				errs := migrateAsync(ctx, f, 0, target)
				f.pass(t)
				candidate := f.c.pathCredit.members[0].candidate
				current, probed := f.destination(t, 0), candidate.connID
				require.Equal(t, current, f.c.connIDManager.pathCIDs[0].records[0].ConnectionID)
				require.Equal(t, probed, f.c.connIDManager.pathCIDs[0].records[1].ConnectionID)
				require.True(t, sender.probesPending(target, &candidate.probe.probeEpoch), "the probe waits behind the held write")
				require.Len(t, socket.writes, 1)

				retirePrior, sent := uint64(1), 1 // only the current CID's sequence number, 0
				if retired {
					retirePrior, sent = 2, 0
				}
				require.NoError(t, creditIngress(t, f.tc, monotime.Now(), f.newCID(0, 2, retirePrior)))
				require.NotEqual(t, current, f.destination(t, 0))
				socket.writes = nil
				socket.unblock()
				require.Equal(t, sent, addressedTo(socket.writes, probed))
				cancel()
				f.pass(t)
				require.ErrorIs(t, <-errs, context.Canceled)
			})
		})
	}
}

// An answer uses the path's current CID. A server's preferred address can repeat its first
// ID, so the bytes alone don't tell which sequence number an answer was built with.
func TestRetiredPathCIDStopsQueuedAnswer(t *testing.T) {
	for _, tt := range []struct {
		name        string
		repeated    bool
		retirePrior uint64
		sent        int
	}{
		{"live", false, 0, 1},
		{"retired", false, 1, 0},
		{"live, issued twice", true, 0, 1},
		{"retired, issued twice", true, 1, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := newAdmissionFixtureUnactivated(t)
				f.c.handshakeConfirmed = true // so 1-RTT packets leave without the crypto setup
				if tt.repeated {
					require.NoError(t, f.c.connIDManager.AddFromPreferredAddress(f.tc.destConnID, protocol.StatelessResetToken{1}))
				}
				_, err := f.c.enableMultipathCredit(2, 1, 4)
				require.NoError(t, err)
				f.pass(t)
				sender := f.c.emission.local.(*nativeOrdinarySender)
				f.socket.writes = nil
				f.socket.hold = nativeProbeHoldAll
				require.NoError(t, sender.endpoint.offer(sender.participant, nativeProbeLane, endpointTestRequest(sender.participant.id, "occupy native")))
				synctest.Wait()
				require.True(t, f.receive(t, 0, f.c.RemoteAddr(), 0, &wire.PathChallengeFrame{Data: [8]byte{1}}))
				f.pass(t)
				require.Nil(t, f.c.pathCredit.members[0].response, "the answer was built")
				require.True(t, sender.probesPending(nil, &f.c.pathCredit.members[0].established.probeEpoch), "the answer waits behind the held write")
				require.Len(t, f.socket.writes, 1)

				require.NoError(t, creditIngress(t, f.tc, monotime.Now(), f.newCID(0, 2, tt.retirePrior)))
				f.socket.writes = nil
				f.socket.unblock()
				require.Equal(t, tt.sent, addressedTo(f.socket.writes, f.tc.destConnID))
			})
		})
	}
}

// An answer to a validated address the path doesn't use now has its own CID, which can
// outlive the path's current one.
func TestRetiredPathCIDFollowsStandbyAnswer(t *testing.T) {
	for _, retired := range []bool{false, true} {
		t.Run(fmt.Sprintf("answer's CID retired=%t", retired), func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := newAdmissionFixture(t, protocol.PerspectiveServer)
				f.supplyPeerCIDs(t)
				zero := f.c.pathCredit.members[0]
				require.True(t, f.receive(t, 0, admissionTupleB, 1200, &wire.PathChallengeFrame{Data: [8]byte{1}}))
				f.pass(t)
				challenges := admissionChallenges(f.peerWrites(t, 0))
				require.Len(t, challenges, 1)
				require.True(t, f.receive(t, 0, admissionTupleB, 1200, &wire.PathResponseFrame{Data: challenges[0]}))
				f.pass(t)
				require.NotNil(t, zero.standby)
				current, answering := f.destination(t, 0), zero.standby.connID
				require.NotEqual(t, current, answering)

				sender := f.c.emission.local.(*nativeOrdinarySender)
				f.socket.writes = nil
				f.socket.hold = nativeProbeHoldAll
				require.NoError(t, sender.endpoint.offer(sender.participant, nativeProbeLane, endpointTestRequest(sender.participant.id, "occupy native")))
				synctest.Wait()
				require.True(t, f.receive(t, 0, admissionTupleB, 100, &wire.PathChallengeFrame{Data: [8]byte{2}}))
				f.pass(t)
				require.Nil(t, zero.response, "the answer was built")
				require.True(t, sender.probesPending(nil, &zero.established.probeEpoch), "the answer waits behind the held write")
				require.Len(t, f.socket.writes, 1)

				retirePrior, sent := uint64(1), 1 // only the current CID's sequence number, 0
				if retired {
					retirePrior, sent = 2, 0
				}
				require.NoError(t, creditIngress(t, f.tc, monotime.Now(), f.newCID(0, 2, retirePrior)))
				require.NotEqual(t, current, f.destination(t, 0))
				f.socket.writes = nil
				f.socket.unblock()
				require.Equal(t, sent, addressedTo(f.socket.writes, answering))
			})
		})
	}
}

// Path zero can still have packets queued from before activation when the first
// retirement arrives.
func TestRetiredPathCIDCoversPacketsBeforeActivation(t *testing.T) {
	for _, retired := range []bool{false, true} {
		t.Run(fmt.Sprintf("retired=%t", retired), func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := &reliableFixture{admissionFixture: newAdmissionFixtureUnactivated(t)}
				f.c.handshakeConfirmed = true // so 1-RTT packets leave without the crypto setup
				f.stream = reliableStream(t, f.c)
				old := f.tc.destConnID
				f.socket.hold = nativeProbeHoldAll
				f.write(t, 3000)
				for retry := true; retry; {
					result := f.c.triggerSending(monotime.Now())
					require.NoError(t, result.err)
					retry = result.retry
				}
				synctest.Wait()
				held := slices.Clone(f.socket.writes)
				require.Len(t, held, 1)

				_, err := f.c.enableMultipathCredit(2, 1, 4)
				require.NoError(t, err)
				retirePrior := uint64(0)
				if retired {
					retirePrior = 2
				}
				require.NoError(t, creditIngress(t, f.tc, monotime.Now(), f.newCID(0, 2, retirePrior)))
				f.socket.writes = nil
				f.socket.unblock()
				if retired {
					require.Zero(t, addressedTo(f.socket.writes, old))
				} else {
					require.Equal(t, 2, addressedTo(f.socket.writes, old), "activation alone refuses nothing")
				}
				f.settle(t)
				if retired {
					require.Zero(t, addressedTo(f.socket.writes, old))
				}
				f.requireStreamOnce(t, append(held, f.socket.writes...), 3000)
			})
		})
	}
}
