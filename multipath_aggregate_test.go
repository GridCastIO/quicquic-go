//go:build darwin || linux || freebsd

package quic

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/congestion"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

// aggregate sets this test fixture's registry scheduler directly and makes path 1 active beside
// path zero, as SetLocalUseV1("active") would.
func (f *reliableFixture) aggregate(t *testing.T, scheduler pathScheduler) {
	t.Helper()
	f.c.pathCredit.scheduler = scheduler
	require.NoError(t, f.c.pathCredit.setLocalUsePrivate(1, false, monotime.Now()))
}

func (f *reliableFixture) view(id protocol.PathID) pathView {
	return f.c.pathCredit.viewOf(f.c.pathCredit.members[id], monotime.Now())
}

// fillWindow sends until path id's recovery allows less than one packet of size.
func (f *reliableFixture) fillWindow(t *testing.T, id protocol.PathID, size protocol.ByteCount) {
	t.Helper()
	for range 256 {
		f.pass(t)
		if _, allowance := f.recovery(id).(boundedRecovery).SendAllowance(monotime.Now()); allowance < size {
			return
		}
		if deadline := f.c.pacingDeadline; deadline != 0 && deadline != deadlineSendImmediately {
			time.Sleep(time.Until(deadline.ToTime()) + time.Microsecond)
		}
	}
	t.Fatal("the window never filled")
}

// A path whose BBR window holds less than a whole packet can't carry the DATAGRAM
// only it fits, so steering leaves it alone and the primary keeps sending. The
// message waits for that path's ACK.
func TestBBRPathDatagramHeldWhileFittingPathCongested(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newBBRPathFixture(t, protocol.PerspectiveServer)
		f.setPathMTU(0, 1400)
		f.write(t, 1<<20)
		f.fillWindow(t, 0, 1400)
		mode, allowance := f.recovery(0).(boundedRecovery).SendAllowance(monotime.Now())
		require.Equal(t, ackhandler.SendAny, mode, "the window isn't full")
		require.Positive(t, allowance)
		require.False(t, f.view(0).ready, "but it can't take a whole packet")
		congested := f.parseWrites(t, 0)
		f.socket.writes = nil

		f.c.pathCredit.selectPrimaryPrivate(1)
		f.queueDatagram(t, 1300)
		f.drain(t)
		require.Positive(t, reliableBytes(f.parseWrites(t, 1)), "the primary keeps sending")
		require.NotNil(t, f.c.datagramQueue.Peek(), "and the message is held")
		require.Zero(t, f.c.datagramQueue.sendDrops.Load())
		f.socket.writes = nil

		f.ackPath(t, 0, 0, congested)
		f.drain(t)
		require.Equal(t, []int{1300}, reliableDatagrams(f.parseWrites(t, 0)))
		require.Nil(t, f.c.datagramQueue.Peek())
	})
}

// BBR aggregation uses paced byte round-robin before and after valid samples.
// Each path retains its own pacing and delivery sampler.
func TestAggregateBBRBeforeAndAfterSamples(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newBBRPathFixture(t, protocol.PerspectiveServer)
		require.Len(t, f.c.pathCredit.members, 2)
		for _, m := range f.c.pathCredit.members {
			require.Zero(t, m.scheduled, "fresh admitted members have no aggregate service debt")
		}
		f.aggregate(t, scheduleAggregate)
		e := &f.c.emission
		e.bbr.supplyGap = congestion.SendUnknown
		require.Zero(t, e.bbr.controller.DeliveryRateEstimate())
		require.Zero(t, f.bbrPath(1).controller.DeliveryRateEstimate())
		start := monotime.Now()

		f.write(t, 12000)
		f.drain(t)
		zero, one := f.parseWrites(t, 0), f.parseWrites(t, 1)
		require.Equal(t, 12000, reliableBytes(zero)+reliableBytes(one))
		require.GreaterOrEqual(t, reliableBytes(zero), 4000, "round-robin shares the bytes")
		require.GreaterOrEqual(t, reliableBytes(one), 4000)
		require.Greater(t, e.bbr.refilledAt, start, "path zero's pacing paid for its share")
		require.Greater(t, f.bbrPath(1).refilledAt, start, "and path 1's for its own")

		time.Sleep(20 * time.Millisecond)
		f.ackPath(t, 0, 0, zero)
		f.ackPath(t, 1, 1, one)
		for _, id := range []protocol.PathID{0, 1} {
			policy := e.bbr
			if id != 0 {
				policy = f.bbrPath(id)
			}
			require.Positive(t, policy.controller.DeliveryRateEstimate(), "path %d's own samples give it a rate", id)
			require.Positive(t, f.c.pathCredit.rttOf(id).SmoothedRTT(), "and a path-local RTT")
		}
		// Unequal valid samples must not outrank the byte ledger. The old arrival
		// estimator favored path 1 here despite path zero's unserved turn.
		f.c.pathCredit.rttOf(0).UpdateRTT(time.Second, 0)
		time.Sleep(20 * time.Millisecond)
		f.prefer(0)
		f.socket.writes = nil
		f.write(t, 1200)
		f.pass(t)
		require.Positive(t, reliableBytes(f.parseWrites(t, 0)))
		require.Zero(t, reliableBytes(f.parseWrites(t, 1)))
	})
}

// The private fixture can also exercise Reno selection, which allocates nothing
// and installs no sampling store. Public Reno aggregation remains unsupported.
func TestAggregateRenoWithoutEstimator(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		f.aggregate(t, scheduleAggregate)
		// Reno's opportunity sends its burst on one route; pacing then hands the
		// next opportunity to the other.
		f.write(t, 40000)
		f.drain(t)
		zero, one := f.parseWrites(t, 0), f.parseWrites(t, 1)
		require.Equal(t, 40000, reliableBytes(zero)+reliableBytes(one))
		require.Positive(t, reliableBytes(zero), "both paths carry data")
		require.Positive(t, reliableBytes(one))

		time.Sleep(20 * time.Millisecond)
		f.ackPath(t, 0, 0, zero)
		f.ackPath(t, 1, 1, one)
		for _, id := range []protocol.PathID{0, 1} {
			require.Positive(t, f.c.pathCredit.rttOf(id).SmoothedRTT())
			require.Equal(t, congestion.DeliveryStats{}, f.recovery(id).(deliveryProbe).DeliveryStats(), "and no sampling store")
		}
		now := monotime.Now()
		require.Zero(t, testing.AllocsPerRun(10, func() { f.c.pathCredit.selectRoute(now) }))
	})
}

// Selection precedes destructive packing: while no candidate can take a whole
// packet, nothing is popped, and the DATAGRAM leaves on the first path an ACK frees.
func TestAggregateNoDestructivePopBeforeSelection(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newBBRPathFixture(t, protocol.PerspectiveServer)
		f.aggregate(t, scheduleAggregate)
		f.write(t, 1<<20)
		for f.view(0).ready || f.view(1).ready {
			f.fillWindow(t, 0, protocol.MinInitialPacketSize)
			f.fillWindow(t, 1, protocol.MinInitialPacketSize)
		}
		onOne := f.parseWrites(t, 1)
		f.socket.writes = nil

		f.queueDatagram(t, 100)
		f.drain(t)
		require.Zero(t, reliableBytes(f.parseWrites(t, 0)))
		require.Zero(t, reliableBytes(f.parseWrites(t, 1)))
		require.NotNil(t, f.c.datagramQueue.Peek(), "nothing took the message")

		f.ackPath(t, 1, 1, onOne)
		f.pass(t)
		require.Equal(t, []int{100}, reliableDatagrams(f.parseWrites(t, 1)), "it leaves on the path the ACK freed")
		require.Empty(t, reliableDatagrams(f.parseWrites(t, 0)))
		require.Zero(t, reliableBytes(f.parseWrites(t, 0)))
	})
}

// gsoCapableConn reports segmentation offload over a socket that lacks it.
type gsoCapableConn struct{ sendConn }

func (c gsoCapableConn) capabilities() connCapabilities {
	capabilities := c.sendConn.capabilities()
	capabilities.GSO = true
	return capabilities
}

// prefer makes byte round-robin choose path id while both are ready.
func (f *reliableFixture) prefer(id protocol.PathID) {
	for other, m := range f.c.pathCredit.members {
		m.scheduled = 0
		if other != id {
			m.scheduled = 1 << 20
		}
	}
}

// A BBR path is ready only when its local credit admits the reservation its own
// opportunity plan takes: the credit limit at the controller's current rate, a
// whole GSO batch, and a due MTU probe's isolated reservation. A path that would
// be refused leaves the other path sending, and its turn returns with its credit.
func TestAggregateReadinessMatchesCreditReservation(t *testing.T) {
	t.Run("limit and pacing at the current rate", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newBBRPathFixture(t, protocol.PerspectiveServer)
			f.aggregate(t, scheduleAggregate)
			f.write(t, 12000)
			f.drain(t)
			one := f.parseWrites(t, 1)
			time.Sleep(20 * time.Millisecond)
			f.ackPath(t, 1, 1, one)

			p := f.bbrPath(1)
			now := monotime.Now()
			p.tokens, p.updated = 0, now // path 1's pacing credit is spent
			cached := p.rate
			rate := p.controller.PacingRate()
			require.NotEqual(t, cached, rate/100*99+rate%100*99/100, "feedback moved the rate since path 1 last sent")
			view := f.view(1)
			require.Equal(t, cached, p.rate, "the view changes nothing")
			require.Zero(t, p.tokens)

			size := f.c.pathCredit.members[1].route.mtu.CurrentSize()
			p.update(rate, size, now) // what the opportunity enforces
			require.Equal(t, p.deadline(size, now), view.sendAt)

			// A stale, larger quantum would admit bytes the current rate's limit refuses.
			p.quantum, p.tokens, p.updated = 65536, 65536*1e9, now
			projected := p.projected(size, now)
			require.Less(t, projected.creditLimit(), p.creditLimit())
			held := p.credit.reserve(projected.creditLimit()-size+1, p.creditLimit(), false, false)
			require.NotNil(t, held)
			t.Cleanup(held.completeLocal)
			require.True(t, p.credit.admits(size, p.creditLimit(), true, false), "the stale limit admits a packet")
			require.False(t, f.view(1).ready, "the current limit doesn't")

			f.socket.writes = nil
			f.prefer(1)
			f.write(t, 6000)
			f.pass(t)
			require.Positive(t, reliableBytes(f.parseWrites(t, 0)), "path zero keeps sending")
			require.Zero(t, reliableBytes(f.parseWrites(t, 1)))
		})
	})
	t.Run("a GSO batch", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newBBRPathFixture(t, protocol.PerspectiveServer)
			f.aggregate(t, scheduleAggregate)
			e := &f.c.emission
			// Path zero plans GSO batches; the endpoint still writes each segment.
			native := f.c.conn.(*nativeOrdinaryConn)
			native.sendConn = gsoCapableConn{native.sendConn}
			e.local.(*nativeOrdinarySender).nativeGSO = false
			require.True(t, e.boundedGSOOn(nil), "path zero segments")
			time.Sleep(10 * time.Millisecond) // pacing refills a whole quantum: a batch of two packets
			now := monotime.Now()
			size := e.packetSizeOn(nil)
			projected := e.bbr.projected(size, now)
			limit := projected.creditLimit()
			held := e.bbr.credit.reserve(limit-size, limit, false, false) // still with the worker
			require.NotNil(t, held)
			require.True(t, e.bbr.credit.admits(size, limit, true, false), "one packet would fit")
			require.False(t, f.view(0).ready, "but path zero's opportunity reserves a batch")

			f.prefer(0)
			f.write(t, 6000)
			f.pass(t)
			require.Positive(t, reliableBytes(f.parseWrites(t, 1)), "path 1 keeps sending")
			require.Zero(t, reliableBytes(f.parseWrites(t, 0)))
			f.socket.writes = nil

			held.completeLocal()
			f.prefer(0)
			f.drain(t)
			require.Positive(t, reliableBytes(f.parseWrites(t, 0)), "path zero's turn returns with its credit")
		})
	})
	t.Run("a due MTU probe", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newBBRPathFixture(t, protocol.PerspectiveServer)
			f.aggregate(t, scheduleAggregate)
			e := &f.c.emission
			route := &f.c.pathCredit.members[1].route
			route.mtu.init(protocol.MinInitialPacketSize, 1400)
			route.mtu.Start(monotime.Now())
			time.Sleep(time.Until(route.mtu.NextProbeTime().ToTime()))
			now := monotime.Now()
			require.NotNil(t, e.dueMTU(route, now))
			p := f.bbrPath(1)
			size := route.mtu.CurrentSize()
			projected := p.projected(size, now)
			limit := projected.creditLimit()
			held := p.credit.reserve(size, limit, false, false)
			require.NotNil(t, held)
			require.True(t, p.credit.admits(size, limit, true, false), "an ordinary packet would fit")
			require.False(t, f.view(1).ready, "but the probe needs path 1's credit to itself")

			f.prefer(1)
			f.write(t, 6000)
			f.pass(t)
			require.Positive(t, reliableBytes(f.parseWrites(t, 0)), "path zero keeps sending")
			require.Zero(t, reliableBytes(f.parseWrites(t, 1)))

			held.completeLocal()
			f.prefer(1)
			f.pass(t)
			require.NotEqual(t, protocol.InvalidByteCount, route.mtu.inFlight, "the probe leaves once the credit is its own")
		})
	})
}

// A path is ready only when its route's native endpoint would give the connection
// construction capacity. With path zero's socket stalled and its records held, path
// 1 on an independent endpoint keeps sending.
func TestAggregateReadinessMatchesConstructionCapacity(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newAdmissionFixture(t, protocol.PerspectiveClient)
		f.supplyPeerCIDs(t)
		target, socket, _ := newTargetTransport(t, f)
		t.Cleanup(socket.release)
		openOnTarget(t, f, target, socket)
		p := f.c.pathCredit
		p.scheduler = scheduleAggregate
		require.NoError(t, p.setLocalUsePrivate(1, false, monotime.Now()))
		s := targetStream(t, f)
		sender := f.c.emission.local.(*nativeOrdinarySender)
		f.socket.hold = func([]byte) bool { return true }
		t.Cleanup(f.socket.release)

		prefer := func() { p.members[0].scheduled, p.members[1].scheduled = 0, 1<<20 }
		prefer()
		writeAsync(t, s, 1<<20)
		// Each paced opportunity on path zero stages its own record behind the stall.
		for range 32 {
			prefer()
			f.pass(t)
			if !sender.canConstruct(nil) {
				break
			}
			if deadline := f.c.pacingDeadline; deadline != 0 && deadline != deadlineSendImmediately {
				time.Sleep(time.Until(deadline.ToTime()) + time.Microsecond)
			}
		}
		require.False(t, sender.canConstruct(nil), "path zero's endpoint holds this connection's records")
		require.True(t, sender.canConstruct(&p.members[1].route), "path 1's endpoint has one")

		// Path zero's window and pacing would send now; only its endpoint refuses.
		zero := f.c.sentPacketHandler
		time.Sleep(time.Until(zero.TimeUntilSend().ToTime()) + time.Microsecond)
		require.Equal(t, ackhandler.SendAny, zero.SendMode(monotime.Now()))
		require.False(t, p.viewOf(p.members[0], monotime.Now()).ready, "so it isn't ready")
		socket.writes = nil
		prefer()
		f.pass(t)
		require.NotEmpty(t, socket.writes, "path 1 keeps sending through its own endpoint")
	})
}

// A nonzero route can disable GSO asynchronously after planning and reservation.
// boundedDatagrams must recheck the live route fallback before committing a
// segmented buffer, while an eligible nonzero route continues to batch and the
// opportunity's connection capability snapshot stays single-query.
func TestBBRNonzeroRouteLiveGSOFallbackBeforeConstruction(t *testing.T) {
	runCase := func(t *testing.T, disableAfterPlan bool) (registrations, datagrams int, gsoSize uint16, packets, writes, maxWriteLen, capQueries int) {
		t.Helper()
		f := newBBRPathFixture(t, protocol.PerspectiveServer)
		f.aggregate(t, scheduleAggregate)
		e := &f.c.emission
		native := f.c.conn.(*nativeOrdinaryConn)
		caps := native.sendConn.capabilities()
		caps.GSO = true
		counter := &countingCapabilitiesConn{sendConn: native.sendConn, caps: caps}
		native.sendConn = counter
		sender := e.local.(*nativeOrdinarySender)
		sender.nativeGSO = false

		f.write(t, 12000)
		route := &f.c.pathCredit.members[1].route
		e.useRoute(route)
		p := f.bbrPath(1)
		time.Sleep(10 * time.Millisecond)
		now := monotime.Now()
		size := e.packetSize()
		recovery := e.selected().(boundedRecovery)
		recovery.PrepareBBRSend(now)
		p.controller.SetMaxDatagramSize(size)
		p.update(p.controller.PacingRate(), size, now)
		p.budget(now)
		p.quantum = max(2*size, protocol.ByteCount(min(uint64(65536), p.rate/1000)))
		p.tokens = min(p.tokens, int64(p.quantum)*1e9)
		mode, allowance := recovery.SendAllowance(now)
		require.Equal(t, ackhandler.SendAny, mode)
		require.GreaterOrEqual(t, allowance, 2*size)

		e.inOpportunity = true
		defer func() { e.inOpportunity, e.capsTaken = false, false }()
		counter.queries = 0
		plan := e.planBounded(route, p, mode, allowance, size, nil, false, true, now)
		require.Equal(t, stepSend, plan.step)
		require.True(t, plan.segmented)
		require.GreaterOrEqual(t, plan.request, 2*size)
		require.True(t, e.reserveLocal(plan.request, true, false, now))

		if disableAfterPlan {
			route.writeState.gsoDisabled.Store(true)
		}
		f.socket.writes = nil
		res := e.boundedDatagrams(now, size, plan.request, plan.segmented)
		require.NoError(t, res.err)
		require.True(t, res.progress)

		require.NotNil(t, sender.pending)
		require.Len(t, sender.pending.request.members, 1)
		require.Same(t, &route.writeState, sender.pending.request.members[0].writeState)
		registrations = sender.pending.count
		datagrams = sender.pending.datagrams
		gsoSize = sender.pending.request.members[0].gsoSize

		e.local.finish()
		synctest.Wait()

		parsed := f.parseWrites(t, 1)
		for _, w := range f.socket.writes {
			maxWriteLen = max(maxWriteLen, len(w.data))
		}
		return registrations, datagrams, gsoSize, len(parsed), len(f.socket.writes), maxWriteLen, counter.queries
	}

	t.Run("disabled after planning commits one unsegmented packet", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			registrations, datagrams, gsoSize, packets, writes, maxWriteLen, capQueries := runCase(t, true)
			require.Equal(t, 1, registrations)
			require.Equal(t, 1, datagrams)
			require.Zero(t, gsoSize)
			require.Equal(t, 1, packets)
			require.Equal(t, 1, writes)
			require.LessOrEqual(t, maxWriteLen, int(protocol.MinInitialPacketSize))
			require.Equal(t, 1, capQueries)
		})
	})
	t.Run("unchanged eligible route still batches", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			registrations, datagrams, gsoSize, packets, writes, _, capQueries := runCase(t, false)
			require.GreaterOrEqual(t, registrations, 2)
			require.Equal(t, registrations, datagrams)
			require.Equal(t, uint16(protocol.MinInitialPacketSize), gsoSize)
			require.GreaterOrEqual(t, packets, 2)
			require.GreaterOrEqual(t, writes, 2)
			require.Equal(t, 1, capQueries)
		})
	})
}
