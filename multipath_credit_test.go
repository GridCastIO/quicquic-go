package quic

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

func newCreditTestOwners(t *testing.T) (*testConnection, *packetHandlerMap) {
	t.Helper()
	tc := newEmissionTestConnection(t, true)
	c := tc.conn
	c.connIDManager.ChangeInitialConnID(tc.destConnID)
	route := &packetHandlerMap{connIDLen: tc.srcConnID.Len(), handlers: make(map[protocol.ConnectionID]packetHandlerEntry), resetTokens: make(map[protocol.StatelessResetToken]packetHandler), logger: utils.DefaultLogger}
	require.True(t, route.Add(tc.srcConnID, c))
	c.connIDGenerator.initialClientDestConnID = nil // the private fixture is past handshake confirmation
	c.connIDGenerator.generator = &protocol.DefaultConnectionIDGenerator{ConnLen: tc.srcConnID.Len()}
	c.connIDGenerator.connRunners = connRunners{route: connectionRunnerCallbacks(route, c)}
	c.connIDManager.addStatelessResetToken = func(token protocol.StatelessResetToken) { route.AddResetToken(token, c) }
	c.connIDManager.removeStatelessResetToken = route.RemoveResetToken
	t.Cleanup(func() {
		q := c.emission.queue.(*sendQueue)
		for len(q.queue) > 0 {
			(<-q.queue).release()
		}
	})
	return tc, route
}

func newCreditTestConnection(t *testing.T, cap int, peerMax protocol.PathID) (*testConnection, *packetHandlerMap, *wire.TransportParameters) {
	t.Helper()
	tc, route := newCreditTestOwners(t)
	peerCIDLimit := uint64(4)
	if cap == 1 {
		peerCIDLimit = 2
	}
	params, err := tc.conn.enableMultipathCredit(cap, peerMax, peerCIDLimit)
	require.NoError(t, err)
	return tc, route, params
}

func TestMultipathCreditLateRunnerInheritsRetirement(t *testing.T) {
	tc, origin := newCreditTestOwners(t)
	g := tc.conn.connIDGenerator
	require.NoError(t, g.SetMaxActiveConnIDs(2))
	retiring := g.activeSrcConnIDs[1]
	require.NoError(t, g.Retire(1, tc.srcConnID, monotime.Now().Add(time.Second)))

	_, err := tc.conn.enableMultipathCredit(2, 1, 4)
	require.NoError(t, err)
	target := newTestPacketHandlerMap(tc.srcConnID.Len())
	require.NoError(t, g.addPathRunner(target, connectionRunnerCallbacks(target, tc.conn), nil, tc.conn))
	require.Same(t, tc.conn, target.handlers[retiring].handler)
	require.Zero(t, target.handlers[retiring].pathID)
	require.Equal(t, origin.handlers, target.handlers)
	// The map alone would hide a second copy of path zero's active IDs.
	require.ElementsMatch(t, slices.Collect(maps.Keys(origin.handlers)), g.routedCIDs())

	g.RemoveAll()
	require.Empty(t, target.handlers)
	require.Empty(t, origin.handlers)
}

func creditIngress(t *testing.T, tc *testConnection, now monotime.Time, frames ...wire.Frame) error {
	t.Helper()
	var data []byte
	for _, f := range frames {
		var err error
		data, err = f.Append(data, protocol.Version1)
		require.NoError(t, err)
	}
	_, _, _, err := tc.conn.handleFrames(data, tc.srcConnID, protocol.Encryption1RTT, nil, now)
	return err
}

func creditDatagramFrames(t *testing.T, tc *testConnection, e queueEntry) []wire.Frame {
	t.Helper()
	var frames []wire.Frame
	var hasAbandonment bool
	require.Zero(t, e.gsoSize)
	hdrLen, _, _, _, err := wire.ParseShortHeader(e.buf.Data, tc.conn.connIDManager.Get().Len())
	require.NoError(t, err)
	payload := e.buf.Data[hdrLen : len(e.buf.Data)-7]
	parser := wire.NewFrameParser(true, false, false)
	parser.EnableMultipath()
	for len(payload) > 0 {
		typ, n, err := parser.ParseType(payload, protocol.Encryption1RTT)
		require.NoError(t, err)
		payload = payload[n:]
		if typ == 0 {
			continue
		}
		f, n, err := parser.ParseLessCommonFrame(typ, payload, protocol.Version1)
		require.NoError(t, err)
		payload = payload[n:]
		frames = append(frames, f)
		if _, ok := f.(*wire.PathAbandonFrame); ok {
			hasAbandonment = true
		}
	}
	require.Equal(t, hasAbandonment, e.metadata.hasTerminalReceipt(), "receipt metadata follows the actual typed packed abandonment")
	return frames
}

func packedCreditFrames(t *testing.T, tc *testConnection) []wire.Frame {
	t.Helper()
	require.NoError(t, tc.conn.triggerSending(monotime.Now()).err)
	q := tc.conn.emission.queue.(*sendQueue)
	var frames []wire.Frame
	for len(q.queue) > 0 {
		e := <-q.queue
		frames = append(frames, creditDatagramFrames(t, tc, e)...)
		e.release()
	}
	return frames
}

func TestMultipathCreditInitialWindow(t *testing.T) {
	tc, route, params := newCreditTestConnection(t, 2, 1)
	require.Equal(t, protocol.PathID(1), *params.InitialMaxPathID)
	require.EqualValues(t, 4, params.ActiveConnectionIDLimit)
	frames := packedCreditFrames(t, tc)
	counts := map[protocol.PathID]int{}
	for _, frame := range frames {
		if f, ok := frame.(*wire.PathNewConnectionIDFrame); ok {
			counts[f.PathID]++
		}
	}
	require.Equal(t, map[protocol.PathID]int{0: 1, 1: 2}, counts)
	require.Len(t, route.handlers, 4)
	require.NoError(t, creditIngress(t, tc, monotime.Now(), &wire.MaxPathIDFrame{MaximumPathID: protocol.MaxPathID}, &wire.PathsBlockedFrame{MaximumPathID: 1}))
	require.Empty(t, packedCreditFrames(t, tc), "larger peer grants cannot create replacement credit or another unused window")
	require.Len(t, route.handlers, 4)
	require.NoError(t, creditIngress(t, tc, monotime.Now(), &wire.PathCIDsBlockedFrame{PathID: 1, NextSequenceNumber: 2}))
	additional := packedCreditFrames(t, tc)
	require.Len(t, additional, 1)
	require.EqualValues(t, 2, additional[0].(*wire.PathNewConnectionIDFrame).SequenceNumber)
	require.NoError(t, creditIngress(t, tc, monotime.Now(), &wire.PathCIDsBlockedFrame{PathID: 1, NextSequenceNumber: 2}))
	require.Empty(t, packedCreditFrames(t, tc), "duplicate CID requests do not consume additional records")
	require.NoError(t, creditIngress(t, tc, monotime.Now(), &wire.PathRetireConnectionIDFrame{PathID: 1, SequenceNumber: 2}))
	replacement := packedCreditFrames(t, tc)
	require.Len(t, replacement, 1, "retirement preserves the expanded three-CID window")
	require.EqualValues(t, 3, replacement[0].(*wire.PathNewConnectionIDFrame).SequenceNumber)
	require.Len(t, tc.conn.connIDGenerator.pathCIDs[1].active, 3)
}

func TestMultipathCreditAsymmetricAndConsumed(t *testing.T) {
	tc, route, params := newCreditTestConnection(t, 2, 0)
	require.Equal(t, protocol.PathID(1), *params.InitialMaxPathID)
	require.Len(t, packedCreditFrames(t, tc), 1)
	require.Len(t, route.handlers, 2)
	require.NoError(t, creditIngress(t, tc, monotime.Now(), receivedCreditCID(1, 0, 0)), "our grant admits peer metadata before their independent grant")
	require.Empty(t, packedCreditFrames(t, tc))
	require.Len(t, route.handlers, 2, "peer metadata does not authorize local issuance")
	require.False(t, tc.conn.pathCredit.consume(1))
	require.NoError(t, creditIngress(t, tc, monotime.Now(), &wire.MaxPathIDFrame{MaximumPathID: protocol.MaxPathID}))
	require.Len(t, packedCreditFrames(t, tc), 2)
	require.True(t, tc.conn.pathCredit.consume(1))
	require.False(t, tc.conn.pathCredit.consume(1), "consumed IDs cannot be reused")
	require.False(t, tc.conn.pathCredit.consume(protocol.MaxPathID))
	require.NoError(t, creditIngress(t, tc, monotime.Now(), &wire.MaxPathIDFrame{MaximumPathID: 0}, &wire.PathsBlockedFrame{MaximumPathID: 1}))
	require.Empty(t, packedCreditFrames(t, tc), "charged slots, including pending retirement, do not replenish credit")
	require.Len(t, route.handlers, 4)

	abandoned, abandonedRoute, _ := newCreditTestConnection(t, 2, 0)
	packedCreditFrames(t, abandoned)
	require.NoError(t, creditIngress(t, abandoned, monotime.Now(), &wire.PathAbandonFrame{PathID: 1}, &wire.MaxPathIDFrame{MaximumPathID: 1}))
	for _, frame := range packedCreditFrames(t, abandoned) {
		_, issued := frame.(*wire.PathNewConnectionIDFrame)
		require.False(t, issued, "a late peer grant cannot revive an abandoned ID")
	}
	require.Len(t, abandonedRoute.handlers, 2)
	require.False(t, abandoned.conn.pathCredit.consume(1))
}

func TestMultipathCreditZeroAndSparse(t *testing.T) {
	tc, route, params := newCreditTestConnection(t, 1, protocol.MaxPathID)
	require.Zero(t, *params.InitialMaxPathID)
	require.Len(t, packedCreditFrames(t, tc), 1)
	require.NoError(t, creditIngress(t, tc, monotime.Now(), &wire.PathCIDsBlockedFrame{PathID: 0, NextSequenceNumber: 2}))
	require.Empty(t, packedCreditFrames(t, tc), "saturated peer credit waits for retirement without a local-capacity error")
	require.Nil(t, tc.conn.closeErr.Load())
	err := creditIngress(t, tc, monotime.Now(), &wire.PathNewConnectionIDFrame{PathID: protocol.MaxPathID, ConnectionID: protocol.ParseConnectionID([]byte{1})})
	var transportError *qerr.TransportError
	require.ErrorAs(t, err, &transportError)
	require.Equal(t, qerr.ProtocolViolation, transportError.ErrorCode)
	require.Len(t, route.handlers, 2)
}

func TestMultipathCreditUnusedAbandonRetention(t *testing.T) {
	tc, route, _ := newCreditTestConnection(t, 2, 1)
	packedCreditFrames(t, tc)
	tc.conn.observedRTT().UpdateRTT(2*time.Second, 0)
	tc.conn.observedRTT().SetMaxAckDelay(500 * time.Millisecond)
	now := monotime.Now()
	require.NoError(t, creditIngress(t, tc, now, &wire.PathAbandonFrame{PathID: 1}))
	frames := packedCreditFrames(t, tc)
	require.Len(t, frames, 1)
	require.Equal(t, &wire.PathAbandonFrame{PathID: 1}, frames[0])
	require.Len(t, route.handlers, 4)
	delay := 3 * tc.conn.observedRTT().PTO(true)
	require.NoError(t, tc.conn.pathCredit.expire(now.Add(delay-1)))
	require.Len(t, route.handlers, 4)
	require.NoError(t, creditIngress(t, tc, now.Add(delay-1), &wire.PathAbandonFrame{PathID: 1}))
	require.Empty(t, packedCreditFrames(t, tc))
	require.NoError(t, tc.conn.pathCredit.expire(now.Add(delay)))
	require.Len(t, route.handlers, 2)
	require.NoError(t, creditIngress(t, tc, now.Add(delay+1), &wire.PathAbandonFrame{PathID: 1}, &wire.PathCIDsBlockedFrame{PathID: 1, NextSequenceNumber: 2}))
	require.Empty(t, packedCreditFrames(t, tc))
	require.False(t, tc.conn.pathCredit.consume(1))
	require.Len(t, route.handlers, 2)
}

func receivedCreditCID(id protocol.PathID, seq, prior uint64) *wire.PathNewConnectionIDFrame {
	return &wire.PathNewConnectionIDFrame{PathID: id, SequenceNumber: seq, RetirePriorTo: prior, ConnectionID: protocol.ParseConnectionID([]byte{0xa0, byte(id), byte(seq)}), StatelessResetToken: protocol.StatelessResetToken{byte(id), byte(seq + 1)}}
}

func TestMultipathCreditPeerActiveCIDLimit(t *testing.T) {
	tc, route, _ := newCreditTestConnection(t, 2, 1)
	now := monotime.Now()
	for seq := range uint64(4) {
		require.NoError(t, creditIngress(t, tc, now, receivedCreditCID(1, seq, 0)))
	}
	err := creditIngress(t, tc, now, receivedCreditCID(1, 4, 0))
	var transportError *qerr.TransportError
	require.ErrorAs(t, err, &transportError)
	require.Equal(t, qerr.ConnectionIDLimitError, transportError.ErrorCode)
	require.Len(t, tc.conn.connIDManager.pathCIDs[1].records, 4, "reject a limit violation before storing a fifth CID")
	require.Empty(t, route.resetTokens, "unused CIDs have no reset-detection authority")
}

// forgetRetiredCID retires a received CID locally, then outlives its record. Only then
// does a repeated announcement depend on what the path remembers.
func forgetRetiredCID(t *testing.T, tc *testConnection, id protocol.PathID, seq uint64, now monotime.Time) monotime.Time {
	t.Helper()
	m := tc.conn.connIDManager
	expiry := now.Add(3 * tc.conn.observedRTT().PTO(false))
	m.retirePathDestination(id, receivedCreditCID(id, seq, 0).ConnectionID, expiry)
	require.True(t, m.pathCIDs[id].records[seq].retired)
	late := expiry.Add(time.Millisecond)
	require.NoError(t, tc.conn.pathCredit.expire(late))
	require.NotContains(t, m.pathCIDs[id].records, seq)
	return late
}

func TestRetiredPathCIDStaysRetiredAfterExpiry(t *testing.T) {
	tc, route, _ := newCreditTestConnection(t, 2, 1)
	packedCreditFrames(t, tc)
	now := monotime.Now()
	retired, spare := receivedCreditCID(1, 1, 0), receivedCreditCID(1, 2, 0)
	require.NoError(t, creditIngress(t, tc, now, receivedCreditCID(1, 0, 0), retired, spare))
	late := forgetRetiredCID(t, tc, 1, 1, now)

	require.NoError(t, creditIngress(t, tc, late, retired))

	m := tc.conn.connIDManager
	cid, _, ok := m.pathDestination(1, true)
	require.True(t, ok)
	require.Equal(t, spare.ConnectionID, cid, "the live spare, not the retired CID")
	m.notePathProbe(1, cid)
	require.Contains(t, route.resetTokens, spare.StatelessResetToken)
	require.NotContains(t, route.resetTokens, retired.StatelessResetToken)
}

func TestRetiredPathCIDStaysRetiredAfterEarlierRetirement(t *testing.T) {
	tc, _, _ := newCreditTestConnection(t, 2, 1)
	now := monotime.Now()
	earlier, later := receivedCreditCID(1, 1, 0), receivedCreditCID(1, 2, 0)
	require.NoError(t, creditIngress(t, tc, now, receivedCreditCID(1, 0, 0), earlier, later))
	now = forgetRetiredCID(t, tc, 1, 2, now)
	now = forgetRetiredCID(t, tc, 1, 1, now)

	require.NoError(t, creditIngress(t, tc, now, later))

	cid, _, ok := tc.conn.connIDManager.pathDestination(1, true)
	require.False(t, ok, "selected %s", cid)
}

func TestRetiredPathCIDRepeatIsNotLimitViolation(t *testing.T) {
	tc, _, _ := newCreditTestConnection(t, 2, 1)
	packedCreditFrames(t, tc)
	now := monotime.Now()
	retired := receivedCreditCID(1, 1, 0)
	require.NoError(t, creditIngress(t, tc, now, receivedCreditCID(1, 0, 0), retired))
	late := forgetRetiredCID(t, tc, 1, 1, now)
	for seq := uint64(2); seq <= 4; seq++ {
		require.NoError(t, creditIngress(t, tc, late, receivedCreditCID(1, seq, 0)))
	}

	require.NoError(t, creditIngress(t, tc, late, retired), "a repeat beside four active CIDs")
}

func TestRetiredPathZeroCIDStaysRetiredAfterExpiry(t *testing.T) {
	tc, _, _ := newCreditTestConnection(t, 2, 1)
	packedCreditFrames(t, tc)
	now := monotime.Now()
	f := receivedCreditCID(0, 1, 0)
	frame := &wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: f.ConnectionID, StatelessResetToken: f.StatelessResetToken}
	require.NoError(t, creditIngress(t, tc, now, frame))
	late := forgetRetiredCID(t, tc, 0, 1, now)

	require.NoError(t, creditIngress(t, tc, late, frame))

	_, _, ok := tc.conn.connIDManager.pathDestination(0, true)
	require.False(t, ok)
}

func TestRetiredPathCIDRepeatNeedsNoRecord(t *testing.T) {
	tc, _, _ := newCreditTestConnection(t, 2, 1)
	now := monotime.Now()
	retired := receivedCreditCID(1, 1, 0)
	require.NoError(t, creditIngress(t, tc, now, receivedCreditCID(1, 0, 0), retired))
	late := forgetRetiredCID(t, tc, 1, 1, now)
	m := tc.conn.connIDManager
	for seq := uint64(2); seq <= 16; seq++ {
		f := receivedCreditCID(1, seq, 0)
		require.NoError(t, creditIngress(t, tc, late, f))
		m.retirePathDestination(1, f.ConnectionID, late.Add(time.Second))
	}
	require.Len(t, m.pathCIDs[1].records, 16, "the store is full of unexpired records")
	packedCreditFrames(t, tc)

	require.NoError(t, creditIngress(t, tc, late, retired))

	require.Equal(t, []wire.Frame{&wire.PathRetireConnectionIDFrame{PathID: 1, SequenceNumber: 1}}, packedCreditFrames(t, tc), "the path is not abandoned for capacity")
}

// A path can't tell a repeat from an announcement it never saw, so it retires either one
// and the peer can replace it.
func TestRetiredPathCIDDeclinesUnseenEarlierCID(t *testing.T) {
	tc, _, _ := newCreditTestConnection(t, 2, 1)
	now := monotime.Now()
	require.NoError(t, creditIngress(t, tc, now, receivedCreditCID(1, 0, 0), receivedCreditCID(1, 2, 0)))
	late := forgetRetiredCID(t, tc, 1, 2, now)
	packedCreditFrames(t, tc)

	require.NoError(t, creditIngress(t, tc, late, receivedCreditCID(1, 1, 0)))

	_, _, ok := tc.conn.connIDManager.pathDestination(1, true)
	require.False(t, ok)
	require.Equal(t, []wire.Frame{&wire.PathRetireConnectionIDFrame{PathID: 1, SequenceNumber: 1}}, packedCreditFrames(t, tc))
}

func TestRetiredPathCIDKeepsEarlierLiveCIDs(t *testing.T) {
	tc, _, _ := newCreditTestConnection(t, 2, 1)
	now := monotime.Now()
	active, spare := receivedCreditCID(1, 0, 0), receivedCreditCID(1, 1, 0)
	require.NoError(t, creditIngress(t, tc, now, active, spare, receivedCreditCID(1, 2, 0)))
	late := forgetRetiredCID(t, tc, 1, 2, now)
	packedCreditFrames(t, tc)

	require.NoError(t, creditIngress(t, tc, late, active, spare, receivedCreditCID(1, 3, 0)))

	m := tc.conn.connIDManager
	cid, _, ok := m.pathDestination(1, false)
	require.True(t, ok)
	require.Equal(t, active.ConnectionID, cid)
	cid, _, ok = m.pathDestination(1, true)
	require.True(t, ok)
	require.Equal(t, spare.ConnectionID, cid)
	require.Empty(t, packedCreditFrames(t, tc), "nothing live is retired")
}

func TestRetiredPathCIDRepeatCannotReuseLiveCID(t *testing.T) {
	tc, _, _ := newCreditTestConnection(t, 2, 1)
	packedCreditFrames(t, tc)
	now := monotime.Now()
	live := receivedCreditCID(1, 2, 0)
	require.NoError(t, creditIngress(t, tc, now, receivedCreditCID(1, 0, 0), receivedCreditCID(1, 1, 0), live))
	late := forgetRetiredCID(t, tc, 1, 1, now)

	conflicting := receivedCreditCID(1, 1, 0)
	conflicting.ConnectionID = live.ConnectionID
	var transportError *qerr.TransportError
	require.ErrorAs(t, creditIngress(t, tc, late, conflicting), &transportError)
	require.Equal(t, qerr.ProtocolViolation, transportError.ErrorCode)
}

// A declined announcement can still retire the current CID. Path zero then moves to its
// lowest live CID, though that one's sequence is higher than the declined one.
func TestRetiredPathCIDRepeatStillRetiresPrior(t *testing.T) {
	tc, _, _ := newCreditTestConnection(t, 2, 1)
	m, now := tc.conn.connIDManager, monotime.Now()
	_, initial, ok := m.pathDestination(0, false)
	require.True(t, ok)
	next, spare := receivedCreditCID(0, 2, 0), receivedCreditCID(0, 3, 0)
	require.NoError(t, creditIngress(t, tc, now, receivedCreditCID(0, 1, 0), next, spare))
	late := forgetRetiredCID(t, tc, 0, 1, now)
	packedCreditFrames(t, tc)

	require.NoError(t, creditIngress(t, tc, late, receivedCreditCID(0, 1, 1)))

	cid, ok := m.currentDestConnID()
	require.True(t, ok)
	require.Equal(t, next.ConnectionID, cid)
	cid, _, ok = m.pathDestination(0, true)
	require.True(t, ok)
	require.Equal(t, spare.ConnectionID, cid)
	require.False(t, m.pathDestinationUsable(0, initial))
	require.ElementsMatch(t, []wire.Frame{
		&wire.PathRetireConnectionIDFrame{SequenceNumber: 0},
		&wire.PathRetireConnectionIDFrame{SequenceNumber: 1},
	}, packedCreditFrames(t, tc), "the packer shuffles frames")
}

// The repeat can also arrive while the retired record is still held.
func TestRetiredPathCIDHeldRepeatLeavesNoLiveCID(t *testing.T) {
	tc, _, _ := newCreditTestConnection(t, 2, 1)
	now := monotime.Now()
	retired := receivedCreditCID(0, 1, 0)
	require.NoError(t, creditIngress(t, tc, now, retired))
	m := tc.conn.connIDManager
	m.retirePathDestination(0, retired.ConnectionID, now.Add(time.Second))

	require.NoError(t, creditIngress(t, tc, now, receivedCreditCID(0, 1, 1)))

	cid, ok := m.currentDestConnID()
	require.False(t, ok, "path zero went back to %s", cid)
}

func TestMultipathCreditReceivedCIDChurnDeclines(t *testing.T) {
	tc, route, _ := newCreditTestConnection(t, 2, 1)
	packedCreditFrames(t, tc)
	now := monotime.Now()
	for seq := range uint64(17) {
		require.NoError(t, creditIngress(t, tc, now, receivedCreditCID(1, seq, seq)))
	}
	require.Len(t, tc.conn.connIDManager.pathCIDs[1].records, 16, "retain every admitted token; refuse the new CID at the bounded store")
	for _, entry := range tc.conn.connIDManager.pathCIDs[1].records {
		require.True(t, entry.hasToken)
		require.False(t, tc.conn.connIDManager.IsActiveStatelessResetToken(entry.StatelessResetToken))
	}
	require.Empty(t, route.resetTokens, "stored unused and retired evidence cannot authorize reset detection")
	var abandonment *wire.PathAbandonFrame
	for _, f := range packedCreditFrames(t, tc) {
		if a, ok := f.(*wire.PathAbandonFrame); ok {
			abandonment = a
		}
	}
	require.Equal(t, &wire.PathAbandonFrame{PathID: 1, ErrorCode: 0x3e75}, abandonment)
	require.Len(t, route.handlers, 4)
	require.NoError(t, creditIngress(t, tc, now, &wire.PathAbandonFrame{PathID: 1}))
	require.Len(t, tc.conn.connIDManager.pathCIDs[1].records, 16)
	require.NoError(t, tc.conn.pathCredit.expire(now.Add(3*tc.conn.observedRTT().PTO(false))))
	require.Empty(t, route.resetTokens)
	require.Len(t, route.handlers, 2)
}

func TestMultipathCreditIssuedCIDChurnDeclines(t *testing.T) {
	tc, route, _ := newCreditTestConnection(t, 2, 1)
	packedCreditFrames(t, tc)
	now := monotime.Now()
	for seq := range uint64(15) {
		require.NoError(t, creditIngress(t, tc, now, &wire.PathRetireConnectionIDFrame{PathID: 1, SequenceNumber: seq}))
	}
	require.Len(t, route.handlers, 18, "two path-zero CIDs plus the bounded 16-record path-one store")
	var abandonment *wire.PathAbandonFrame
	for _, f := range packedCreditFrames(t, tc) {
		if a, ok := f.(*wire.PathAbandonFrame); ok {
			abandonment = a
		}
	}
	require.Equal(t, &wire.PathAbandonFrame{PathID: 1, ErrorCode: 0x3e75}, abandonment)
	require.NoError(t, tc.conn.pathCredit.expire(now.Add(3*tc.conn.observedRTT().PTO(false))))
	require.Len(t, route.handlers, 18, "unanswered local decline cannot discard routing evidence")
	require.NoError(t, creditIngress(t, tc, now, &wire.PathAbandonFrame{PathID: 1}))
	require.NoError(t, tc.conn.pathCredit.expire(now.Add(3*tc.conn.observedRTT().PTO(false))))
	require.Len(t, route.handlers, 2)
}

func TestMultipathCreditLastPathResourceExhaustion(t *testing.T) {
	tc, route, _ := newCreditTestConnection(t, 2, 1)
	now := monotime.Now()
	for seq := uint64(1); seq <= 16; seq++ {
		f := receivedCreditCID(0, seq, seq)
		err := creditIngress(t, tc, now, &wire.NewConnectionIDFrame{SequenceNumber: seq, RetirePriorTo: seq, ConnectionID: f.ConnectionID, StatelessResetToken: f.StatelessResetToken})
		if seq < 16 {
			require.NoError(t, err)
		} else {
			var transportError *qerr.TransportError
			require.ErrorAs(t, err, &transportError)
			require.Equal(t, qerr.InternalError, transportError.ErrorCode)
		}
	}
	require.Len(t, tc.conn.connIDManager.pathCIDs[0].records, 16, "retain admitted CID/token evidence when the last path exhausts local capacity")
	require.Empty(t, route.resetTokens)
}

func TestMultipathCreditOrdinaryCIDAliasAndConflict(t *testing.T) {
	tc, route, _ := newCreditTestConnection(t, 2, 1)
	f := receivedCreditCID(0, 1, 1)
	now := monotime.Now()
	require.NoError(t, creditIngress(t, tc, now, &wire.NewConnectionIDFrame{SequenceNumber: 1, RetirePriorTo: 1, ConnectionID: f.ConnectionID, StatelessResetToken: f.StatelessResetToken}, f))
	require.Equal(t, f.ConnectionID, tc.conn.connIDManager.Get())
	require.Empty(t, route.resetTokens)
	require.False(t, tc.conn.connIDManager.IsActiveStatelessResetToken(f.StatelessResetToken), "selection alone does not establish use")
	tc.conn.connIDManager.SentPacket()
	require.True(t, tc.conn.connIDManager.IsActiveStatelessResetToken(f.StatelessResetToken))
	require.Len(t, route.resetTokens, 1)
	f.StatelessResetToken[15] = 1
	var transportError *qerr.TransportError
	require.ErrorAs(t, creditIngress(t, tc, now, f), &transportError)
	require.Equal(t, qerr.ProtocolViolation, transportError.ErrorCode)
	require.Len(t, route.resetTokens, 1)
	f.StatelessResetToken[15] = 0
	next := receivedCreditCID(0, 2, 2)
	require.NoError(t, creditIngress(t, tc, now, next))
	require.False(t, tc.conn.connIDManager.IsActiveStatelessResetToken(f.StatelessResetToken))
	require.Empty(t, route.resetTokens, "retirement disarms both reset-detection consumers")
	require.True(t, tc.conn.connIDManager.pathCIDs[0].records[1].hasToken, "retirement retains token evidence")
	tc.conn.connIDManager.SentPacket()
	require.True(t, tc.conn.connIDManager.IsActiveStatelessResetToken(next.StatelessResetToken))
	require.Contains(t, route.resetTokens, next.StatelessResetToken)
}

func declineCreditPath(t *testing.T, tc *testConnection, now monotime.Time) {
	t.Helper()
	for seq := range uint64(17) {
		require.NoError(t, creditIngress(t, tc, now, receivedCreditCID(1, seq, seq)))
	}
}

func TestMultipathCreditAcceptedReceiptStartsTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc, _, _ := newCreditTestConnection(t, 2, 1)
		packedCreditFrames(t, tc)
		c := tc.conn
		c.observedRTT().UpdateRTT(10*time.Second, 0)
		c.observedRTT().SetMaxAckDelay(2 * time.Second)
		duration := 3 * c.observedRTT().PTO(true)
		declineCreditPath(t, tc, monotime.Now())
		require.NoError(t, c.triggerSending(monotime.Now()).err)
		require.NoError(t, c.pathCredit.expire(monotime.Now().Add(time.Hour)), "registration and enqueue do not establish acceptance")
		q := c.emission.queue.(*sendQueue)
		require.Len(t, q.queue, 1)
		entry := <-q.queue
		require.True(t, entry.metadata.hasTerminalReceipt())
		creditDatagramFrames(t, tc, entry)
		q.queue <- entry
		release := make(chan struct{})
		q.conn = &fakeBatchSendConn{writeErr: func(_ int, _ []byte) error { <-release; return nil }}
		q.authorized = nil
		select {
		case <-c.sendingScheduled:
		default:
		}
		done := make(chan error, 1)
		go func() { done <- q.Run() }()
		synctest.Wait()
		time.Sleep(20 * time.Second)
		require.NoError(t, c.pathCredit.expire(monotime.Now()))
		accepted := monotime.Now()
		close(release)
		synctest.Wait()
		q.Close()
		require.NoError(t, <-done)
		require.Len(t, c.sendingScheduled, 1, "the worker wakes the existing connection owner")
		require.NoError(t, c.pathCredit.expire(accepted))
		deadline := accepted.Add(duration)
		require.Equal(t, deadline, c.pathCredit.nextExpiry())
		c.observedRTT().UpdateRTT(time.Second, 0)
		c.observedRTT().SetMaxAckDelay(0)
		require.NoError(t, c.pathCredit.expire(deadline.Add(-1)))
		require.Equal(t, deadline, c.pathCredit.nextExpiry(), "later RTT changes cannot restart or shorten the chosen deadline")
		var transportError *qerr.TransportError
		require.ErrorAs(t, c.pathCredit.expire(deadline), &transportError)
		require.Equal(t, qerr.InternalError, transportError.ErrorCode)
	})
}

func TestMultipathCreditDuplicateAndReciprocalReceipt(t *testing.T) {
	tc, route, _ := newCreditTestConnection(t, 2, 1)
	packedCreditFrames(t, tc)
	declineCreditPath(t, tc, monotime.Now())
	require.NoError(t, tc.conn.triggerSending(monotime.Now()).err)
	q := tc.conn.emission.queue.(*sendQueue)
	require.Len(t, q.queue, 1)
	entry := <-q.queue
	receipt := entry.metadata.terminalReceipts[0]
	require.NotNil(t, receipt)
	q.queue <- entry
	q.conn, q.authorized = &fakeBatchSendConn{}, nil
	close(q.closeCalled)
	require.NoError(t, q.Run())
	accepted := receipt.acceptedAt()
	require.NotZero(t, accepted)
	require.NoError(t, tc.conn.pathCredit.expire(accepted))
	receipt.publish(accepted.Add(time.Hour))
	require.Equal(t, accepted.Add(30*time.Second), tc.conn.pathCredit.nextExpiry())
	delay := 3 * tc.conn.observedRTT().PTO(true)
	received := accepted.Add(30*time.Second - delay/2)
	require.NoError(t, creditIngress(t, tc, received, &wire.PathAbandonFrame{PathID: 1}))
	require.NoError(t, tc.conn.pathCredit.expire(accepted.Add(30*time.Second)))
	require.Len(t, route.handlers, 4)
	expiry := received.Add(delay)
	require.NoError(t, tc.conn.pathCredit.expire(expiry))
	require.Len(t, route.handlers, 2)
	receipt.publish(expiry.Add(time.Hour))
	require.NoError(t, tc.conn.pathCredit.expire(expiry.Add(time.Hour)))
	require.Zero(t, tc.conn.pathCredit.nextExpiry())
}

func TestMultipathCreditCloseCleanup(t *testing.T) {
	tc, route, _ := newCreditTestConnection(t, 2, 1)
	active := receivedCreditCID(0, 1, 1)
	require.NoError(t, creditIngress(t, tc, monotime.Now(), active))
	tc.conn.connIDManager.SentPacket()
	require.Contains(t, route.resetTokens, active.StatelessResetToken)
	require.NoError(t, creditIngress(t, tc, monotime.Now(), receivedCreditCID(1, 0, 0)))
	declineCreditPath(t, tc, monotime.Now())
	require.NoError(t, tc.conn.triggerSending(monotime.Now()).err)
	q := tc.conn.emission.queue.(*sendQueue)
	entry := <-q.queue
	receipt := entry.metadata.terminalReceipts[0]
	require.NotNil(t, receipt)
	entry.release()
	var closingIDs []protocol.ConnectionID
	callbacks := tc.conn.connIDGenerator.connRunners[route]
	callbacks.ReplaceWithClosed = func(ids []protocol.ConnectionID, _ []byte, _ time.Duration) { closingIDs = ids }
	tc.conn.connIDGenerator.connRunners[route] = callbacks
	tc.conn.connIDGenerator.ReplaceWithClosed(nil, time.Second)
	var routedIDs []protocol.ConnectionID
	for cid := range route.handlers {
		routedIDs = append(routedIDs, cid)
	}
	require.ElementsMatch(t, routedIDs, closingIDs, "graceful close inherits every active and retained routing obligation")
	tc.conn.pathCredit.close()
	tc.conn.connIDGenerator.RemoveAll()
	tc.conn.connIDManager.Close()
	receipt.publish(monotime.Now())
	require.Zero(t, receipt.acceptedAt(), "a disposed terminal cannot acquire late acceptance")
	require.Empty(t, route.handlers)
	require.Empty(t, route.resetTokens)
	require.NoError(t, tc.conn.pathCredit.expire(monotime.Now().Add(time.Hour)))
	require.Zero(t, tc.conn.pathCredit.nextExpiry())
}

func TestMultipathCreditDefaultDisabledAndFresh(t *testing.T) {
	tc := newEmissionTestConnection(t, false)
	err := creditIngress(t, tc, monotime.Now(), &wire.PathsBlockedFrame{MaximumPathID: 0})
	var transportError *qerr.TransportError
	require.ErrorAs(t, err, &transportError)
	require.Equal(t, qerr.FrameEncodingError, transportError.ErrorCode)
	params, err := tc.conn.enableMultipathCredit(0, 1, 4)
	require.Error(t, err)
	require.Nil(t, params)
	require.Nil(t, tc.conn.pathCredit)
	tc.conn.srcConnIDLen = 0
	params, err = tc.conn.enableMultipathCredit(2, 1, 4)
	require.Error(t, err)
	require.Nil(t, params)
	require.Nil(t, tc.conn.pathCredit)
	fresh, route, params := newCreditTestConnection(t, 1, 0)
	require.Zero(t, *params.InitialMaxPathID)
	require.Len(t, packedCreditFrames(t, fresh), 1)
	_, ok := fresh.conn.connIDManager.GetConnIDForPath(1)
	require.False(t, ok, "private multipath credit cannot allocate a legacy migration CID")
	require.Error(t, fresh.conn.connIDGenerator.AddConnRunner(&packetHandlerMap{}, connRunnerCallbacks{}))
	require.NoError(t, fresh.conn.connIDGenerator.SetMaxActiveConnIDs(4))
	require.Len(t, route.handlers, 2, "legacy limit calls cannot expand the fixed initial window")

	failed, partialRoute := newCreditTestOwners(t)
	callbacks := failed.conn.connIDGenerator.connRunners[partialRoute]
	register := callbacks.AddPathConnectionID
	callbacks.AddPathConnectionID = func(cid protocol.ConnectionID, path protocol.PathID) error {
		if path != 0 {
			return errConnIDRegistrationFailed
		}
		return register(cid, path)
	}
	failed.conn.connIDGenerator.connRunners[partialRoute] = callbacks
	params, err = failed.conn.enableMultipathCredit(2, 1, 4)
	require.Error(t, err)
	require.Nil(t, params)
	require.True(t, failed.conn.pathCredit.closed)
	require.NotNil(t, failed.conn.closeErr.Load(), "partial publication fences activation through the normal close owner")
	require.Len(t, partialRoute.handlers, 2, "published routes survive until close cleanup")
	failed.conn.connIDGenerator.RemoveAll()
	failed.conn.connIDManager.Close()
	require.Empty(t, partialRoute.handlers)

	rotated, rotatedRoute := newCreditTestOwners(t)
	h := rotated.conn.connIDManager
	initialToken := protocol.StatelessResetToken{10}
	h.SentPacket() // confirmed handshake already used this CID
	h.SetStatelessResetToken(initialToken)
	h.activeSequenceNumber, h.horizon = 10, 10
	h.peerRetirePriorTo.Store(10)
	h.handshakeComplete, h.packetsPerConnectionID = true, protocol.PacketsPerConnectionID
	for seq := uint64(11); seq <= 13; seq++ {
		f := receivedCreditCID(0, seq, 0)
		require.NoError(t, h.Add(&wire.NewConnectionIDFrame{SequenceNumber: seq, ConnectionID: f.ConnectionID, StatelessResetToken: f.StatelessResetToken}))
	}
	_, err = rotated.conn.enableMultipathCredit(2, 1, 4)
	require.NoError(t, err)
	require.True(t, h.IsActiveStatelessResetToken(initialToken))
	require.Contains(t, rotatedRoute.resetTokens, initialToken, "activation preserves an already-used active CID's detection authority")
	stale := receivedCreditCID(0, 9, 0)
	require.NoError(t, creditIngress(t, rotated, monotime.Now(), &wire.NewConnectionIDFrame{SequenceNumber: 9, ConnectionID: stale.ConnectionID, StatelessResetToken: stale.StatelessResetToken}))
	require.Len(t, h.pathCIDs[0].records, 4, "activation preserves the legacy retirement watermark")
	require.NotContains(t, h.pathCIDs[0].records, uint64(9))
	require.NotContains(t, rotatedRoute.resetTokens, stale.StatelessResetToken)
	require.Contains(t, packedCreditFrames(t, rotated), &wire.PathRetireConnectionIDFrame{SequenceNumber: 9})

	// Activation rejects an ordinary connIDManager whose active CID is withdrawn or
	// that still holds a live displaced lease.
	withdrawn, _ := newCreditTestOwners(t)
	withdrawn.conn.connIDManager.peerRetirePriorTo.Store(1)
	_, err = withdrawn.conn.enableMultipathCredit(2, 1, 4)
	require.Error(t, err)
	withdrawn.conn.connIDManager.Close()

	displaced, _ := newCreditTestOwners(t)
	displaced.conn.connIDManager.displaced = map[displacedCIDID]displacedConnID{1: {seq: 0}}
	_, err = displaced.conn.enableMultipathCredit(2, 1, 4)
	require.Error(t, err)
	displaced.conn.connIDManager.Close()

	for _, selectBeforeActivation := range []bool{false, true} {
		unused, unusedRoute := newCreditTestOwners(t)
		manager := unused.conn.connIDManager
		original := manager.activeConnectionID
		if selectBeforeActivation {
			unused.conn.noteEmissionRegistration() // use of the old identity cannot transfer through rotation
		}
		manager.SetStatelessResetToken(initialToken)
		manager.SetHandshakeComplete()
		next := receivedCreditCID(0, 1, 0)
		require.NoError(t, manager.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: next.ConnectionID, StatelessResetToken: next.StatelessResetToken}))
		current, token := original, initialToken
		if selectBeforeActivation {
			current, token = next.ConnectionID, next.StatelessResetToken
			require.Equal(t, current, manager.Get())
			require.Contains(t, unusedRoute.resetTokens, token, "ordinary selection preserves legacy registration")
		}
		_, err = unused.conn.enableMultipathCredit(2, 1, 4)
		require.NoError(t, err)
		require.Equal(t, current, manager.Get(), "activation does not rotate the current CID")
		require.Empty(t, unusedRoute.resetTokens, "activation disarms a selected but unused CID")
		require.False(t, manager.IsActiveStatelessResetToken(initialToken))
		require.False(t, manager.IsActiveStatelessResetToken(next.StatelessResetToken))
		unused.conn.noteEmissionRegistration()
		require.True(t, manager.IsActiveStatelessResetToken(token))
		require.Contains(t, unusedRoute.resetTokens, token)
		require.Len(t, unusedRoute.resetTokens, 1, "use arms only the current CID")
		manager.Close()
		require.Empty(t, unusedRoute.resetTokens)
		require.False(t, manager.IsActiveStatelessResetToken(token))
		_, err = unused.conn.enableMultipathCredit(2, 1, 4)
		require.Error(t, err)
	}

	for _, replaceIdentity := range []bool{false, true} {
		replaced, replacedRoute := newCreditTestOwners(t)
		manager := replaced.conn.connIDManager
		replaced.conn.noteEmissionRegistration()
		manager.SetStatelessResetToken(initialToken)
		current := manager.Get()
		if replaceIdentity {
			current = protocol.ParseConnectionID([]byte{9, 8, 7, 6, 5, 4, 3, 2})
		}
		manager.ChangeInitialConnID(current)
		_, err = replaced.conn.enableMultipathCredit(2, 1, 4)
		require.NoError(t, err)
		require.Equal(t, !replaceIdentity, manager.IsActiveStatelessResetToken(initialToken), "use belongs to the actual CID identity")
		require.Equal(t, !replaceIdentity, replacedRoute.resetTokens[initialToken] != nil)
		replaced.conn.noteEmissionRegistration()
		require.True(t, manager.IsActiveStatelessResetToken(initialToken))
		require.Contains(t, replacedRoute.resetTokens, initialToken)
		manager.Close()
		require.Empty(t, replacedRoute.resetTokens)
	}

	closed, _ := newCreditTestOwners(t)
	closed.conn.connIDManager.Close()
	_, err = closed.conn.enableMultipathCredit(2, 1, 4)
	require.Error(t, err, "a closed CID owner cannot activate private state")
}

func TestMultipathPublicSchedulerActivation(t *testing.T) {
	for _, scheduler := range []pathScheduler{schedulePrimaryBackup, scheduleAggregate} {
		t.Run(fmt.Sprint(scheduler), func(t *testing.T) {
			tc, _ := newCreditTestOwners(t)
			conf := tc.conn.config.Clone()
			require.NoError(t, conf.SetCongestionControlV1("bbrv3"))
			policy := "primary-backup"
			if scheduler == scheduleAggregate {
				policy = "aggregate"
			}
			require.NoError(t, conf.ConfigureMultipathV1(true, 2, policy))
			tc.conn.config = populateConfig(conf)
			require.NoError(t, conf.ConfigureMultipathV1(true, 2, "primary-backup"))
			_, err := tc.conn.enableMultipathCredit(2, 1, 4)
			require.NoError(t, err)
			require.Equal(t, scheduler, tc.conn.pathCredit.scheduler)
			require.NoError(t, tc.conn.config.ConfigureMultipathV1(true, 2, "primary-backup"))
			require.Equal(t, scheduler, tc.conn.pathCredit.scheduler, "activation captures the copied choice once")
		})
	}
}

// Activation already populated the fixture with generated CIDs. Choose a free
// candidate from the requested prefix so scripted outcomes are deterministic.
func unusedCreditTestCID(route *packetHandlerMap, prefix byte) protocol.ConnectionID {
	b := make([]byte, route.connIDLen)
	b[0] = prefix
	for {
		cid := protocol.ParseConnectionID(b)
		if _, used := route.handlers[cid]; !used {
			return cid
		}
		b[len(b)-1]++
	}
}

func TestMultipathIssuePathCIDsMultiTransportRollback(t *testing.T) {
	t.Run("partial registration", func(t *testing.T) { testMultipathRegistrationRollback(t, false) })
	t.Run("reassigned route", func(t *testing.T) { testMultipathRegistrationRollback(t, true) })
}

func testMultipathRegistrationRollback(t *testing.T, reassigned bool) {
	t.Helper()
	tc, routeA, _ := newCreditTestConnection(t, 2, 1)
	_ = packedCreditFrames(t, tc) // drain initial activation frames

	routeB := newTestPacketHandlerMap(tc.srcConnID.Len())
	require.NoError(t, tc.conn.connIDGenerator.addPathRunner(routeB, connectionRunnerCallbacks(routeB, tc.conn), nil, tc.conn))

	set := tc.conn.connIDGenerator.pathCIDs[1]
	earlierCIDs := make([]protocol.ConnectionID, 0, len(set.active))
	for _, cid := range set.active {
		earlierCIDs = append(earlierCIDs, cid)
	}
	seqBefore := set.next

	firstNew := unusedCreditTestCID(routeA, 0xa1)
	colliding := unusedCreditTestCID(routeA, 0xb1)
	incumbent := &mockPacketHandler{}

	var firstAccepted, declining *packetHandlerMap
	wrap := func(r *packetHandlerMap) connRunnerCallbacks {
		cb := connectionRunnerCallbacks(r, tc.conn)
		baseAddPath := cb.AddPathConnectionID
		cb.AddPathConnectionID = func(cid protocol.ConnectionID, path protocol.PathID) error {
			if cid == colliding && declining == nil {
				if firstAccepted == nil {
					firstAccepted = r
				} else {
					declining = r
					require.True(t, r.AddPath(colliding, path, incumbent))
					if reassigned {
						firstAccepted.Remove(cid)
						require.True(t, firstAccepted.AddPath(cid, 0, incumbent))
					}
				}
			}
			return baseAddPath(cid, path)
		}
		return cb
	}
	tc.conn.connIDGenerator.connRunners[routeA] = wrap(routeA)
	tc.conn.connIDGenerator.connRunners[routeB] = wrap(routeB)
	generator := &scriptedConnIDGenerator{
		connLen: tc.srcConnID.Len(),
		next: func(call int) (protocol.ConnectionID, error) {
			if call == 1 {
				return firstNew, nil
			}
			return colliding, nil
		},
	}

	tc.conn.connIDGenerator.generator = generator
	err := tc.conn.connIDGenerator.issuePathCIDs(1, uint64(len(set.active))+2)
	require.ErrorContains(t, err, "cannot register path 1 connection ID")
	require.Equal(t, 1+maxConnIDRegistrationAttempts, generator.calls)
	require.NotNil(t, firstAccepted)
	require.NotNil(t, declining)
	require.NotSame(t, firstAccepted, declining)

	frames := packedCreditFrames(t, tc)
	require.Len(t, frames, 1, "only the fully registered CID may be advertised")
	pncid, ok := frames[0].(*wire.PathNewConnectionIDFrame)
	require.True(t, ok)
	require.Equal(t, protocol.PathID(1), pncid.PathID)
	require.Equal(t, seqBefore, pncid.SequenceNumber)
	require.Equal(t, firstNew, pncid.ConnectionID)

	require.Equal(t, seqBefore+1, set.next, "refused candidate must not advance sequence")
	require.Equal(t, firstNew, set.active[seqBefore])
	require.NotContains(t, set.active, seqBefore+1)

	h, ok := firstAccepted.Get(colliding)
	if reassigned {
		require.True(t, ok, "rollback must preserve the replacement route")
		require.Same(t, incumbent, h)
	} else {
		require.False(t, ok, "partial registration on first transport must be rolled back")
	}
	h, ok = declining.Get(colliding)
	require.True(t, ok)
	require.Same(t, incumbent, h, "incumbent route on declining transport must stay intact")

	for _, r := range []*packetHandlerMap{routeA, routeB} {
		for _, cid := range append(earlierCIDs, firstNew) {
			h, ok = r.Get(cid)
			require.True(t, ok, "earlier successful CID %s must remain routable", cid)
			require.Same(t, tc.conn, h)
		}
	}
}

func TestMultipathPathCIDRetriesCollision(t *testing.T) {
	tc, route, _ := newCreditTestConnection(t, 2, 1)
	_ = packedCreditFrames(t, tc)
	set := tc.conn.connIDGenerator.pathCIDs[1]
	seq := set.next
	fresh := unusedCreditTestCID(route, 1)
	generator := &scriptedConnIDGenerator{
		connLen: tc.srcConnID.Len(),
		next: func(call int) (protocol.ConnectionID, error) {
			if call == 1 {
				return tc.srcConnID, nil // already registered on path zero
			}
			return fresh, nil
		},
	}
	tc.conn.connIDGenerator.generator = generator
	request := &wire.PathCIDsBlockedFrame{PathID: 1, NextSequenceNumber: seq}
	require.NoError(t, creditIngress(t, tc, monotime.Now(), request))
	require.Equal(t, 2, generator.calls)
	require.Equal(t, packetHandlerEntry{handler: tc.conn}, route.handlers[tc.srcConnID])
	require.Equal(t, packetHandlerEntry{handler: tc.conn, pathID: 1}, route.handlers[fresh])
	frames := packedCreditFrames(t, tc)
	require.Len(t, frames, 1)
	frame := frames[0].(*wire.PathNewConnectionIDFrame)
	require.Equal(t, fresh, frame.ConnectionID)
	require.Equal(t, seq, frame.SequenceNumber)
	require.EqualValues(t, 1, frame.PathID)
	require.Equal(t, seq+1, set.next)
	require.NoError(t, creditIngress(t, tc, monotime.Now(), request))
	require.Empty(t, packedCreditFrames(t, tc))
	require.Nil(t, tc.conn.closeErr.Load())
}

func TestMultipathActivationKeepsRunnerShutdownCause(t *testing.T) {
	tc, route := newCreditTestOwners(t)
	cause := &errTransportClosed{err: fmt.Errorf("transport stopped during activation")}
	generator := &scriptedConnIDGenerator{
		connLen: tc.srcConnID.Len(),
		next: func(int) (protocol.ConnectionID, error) {
			// Transport.close has recorded its cause, but has yet to destroy handlers.
			route.mutex.Lock()
			route.transportClosed, route.closeErr = true, cause
			route.mutex.Unlock()
			return tc.srcConnID, nil
		},
	}
	tc.conn.connIDGenerator.generator = generator
	_, err := tc.conn.enableMultipathCredit(2, 1, 4)
	require.Error(t, err)
	closeErr := tc.conn.closeErr.Load()
	require.NotNil(t, closeErr)
	require.Same(t, cause, closeErr.err)
	require.True(t, closeErr.immediate)
	require.Equal(t, 1, generator.calls)
	require.True(t, tc.conn.pathCredit.closed)
}
