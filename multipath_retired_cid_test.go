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
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// destination is the CID ordinary packets on a path carry now.
func (f *admissionFixture) destination(t *testing.T, id protocol.PathID) protocol.ConnectionID {
	t.Helper()
	cid, ok := f.c.connIDManager.pathDestination(id, false)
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
func (f *reliableFixture) parsedOn(t *testing.T, id protocol.PathID, writes []nativeProbeWrite) []reliableWrite {
	t.Helper()
	current := f.socket.writes
	defer func() { f.socket.writes = current }()
	f.socket.writes = writes
	return f.parseWrites(t, id)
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
			next := f.newCID(0, 2, 2)
			require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.NewConnectionIDFrame{SequenceNumber: 2, RetirePriorTo: 2, ConnectionID: next.ConnectionID, StatelessResetToken: next.StatelessResetToken}))
		}},
		{"last live CID", exhausted, []protocol.PathID{0, 1}, func(t *testing.T, f *reliableFixture, id protocol.PathID) {
			f.exhaust(t, id)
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

		now := monotime.Now()
		f.exhaust(t, 0)
		f.pass(t) // the endpoint returns the refused requests, whose results schedule the next turn
		require.NotEmpty(t, f.c.sendingScheduled)
		f.pass(t)
		require.Equal(t, now, monotime.Now(), "no deadline or timer was needed")
		require.Equal(t, 2000, f.targetBytes(t, survivor, 1), "the queued requests come back; the held one is still borrowed")

		f.socket.unblock()
		f.settle(t)
		require.Empty(t, f.socket.writes, "the path stays silent")
		require.Equal(t, 3000, f.targetBytes(t, survivor, 1), "the survivor also repairs the held packet")
	})
}

// Both paths use one endpoint and CIDs with the same sequence number. Retiring path
// zero's settles its staged request and leaves path one's behind it.
func TestRetiredPathCIDSettlesOnlyItsStagedRequest(t *testing.T) {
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

		// Offer the head before the next consume would settle it, as a finished builder does.
		f.replaceCID(t, 0)
		sender.participant.ready <- 0
		sender.serviceParticipant(sender.participant)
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
				errs := f.openAsync(ctx, nil, admissionTupleA)
				f.pass(t)
				candidate := f.c.pathCredit.members[1].candidate
				old := candidate.connID
				require.True(t, sender.probesPending(nil, &candidate.probe.probeEpoch), "the probe waits behind the held write")
				require.Len(t, f.socket.writes, 1)

				// A validation retry needs a CID the path has not used, so the peer adds a spare.
				spare := f.newCID(1, 3, 0)
				require.NoError(t, creditIngress(t, f.tc, monotime.Now(), spare))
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
					require.Equal(t, 1, addressedTo(f.socket.writes, spare.ConnectionID), "validation retries on a live CID")
				}
				cancel()
				f.pass(t)
				require.ErrorIs(t, <-errs, context.Canceled)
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
				for f.c.triggerSending(monotime.Now()).retry {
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
					require.Empty(t, f.socket.writes)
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
