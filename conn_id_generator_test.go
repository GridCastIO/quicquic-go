package quic

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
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

func TestConnIDGeneratorIssueAndRetire(t *testing.T) {
	t.Run("with initial client destination connection ID", func(t *testing.T) {
		testConnIDGeneratorIssueAndRetire(t, true)
	})
	t.Run("without initial client destination connection ID", func(t *testing.T) {
		testConnIDGeneratorIssueAndRetire(t, false)
	})
}

func testConnIDGeneratorIssueAndRetire(t *testing.T, hasInitialClientDestConnID bool) {
	var (
		added   []protocol.ConnectionID
		removed []protocol.ConnectionID
	)
	var queuedFrames []wire.Frame
	sr := newStatelessResetter(&StatelessResetKey{1, 2, 3, 4})
	var initialClientDestConnID *protocol.ConnectionID
	if hasInitialClientDestConnID {
		connID := protocol.ParseConnectionID([]byte{2, 2, 2, 2})
		initialClientDestConnID = &connID
	}
	g := newConnIDGenerator(
		&packetHandlerMap{},
		protocol.ParseConnectionID([]byte{1, 1, 1, 1}),
		initialClientDestConnID,
		sr,
		connRunnerCallbacks{
			AddConnectionID:    func(c protocol.ConnectionID) error { added = append(added, c); return nil },
			RemoveConnectionID: func(c protocol.ConnectionID) { removed = append(removed, c) },
			ReplaceWithClosed:  func([]protocol.ConnectionID, []byte, time.Duration) {},
		},
		func(f wire.Frame) { queuedFrames = append(queuedFrames, f) },
		&protocol.DefaultConnectionIDGenerator{ConnLen: 5},
	)

	require.Empty(t, added)
	require.NoError(t, g.SetMaxActiveConnIDs(4))
	require.Len(t, added, 3)
	require.Len(t, queuedFrames, 3)
	require.Empty(t, removed)
	connIDs := make(map[uint64]protocol.ConnectionID)
	// connection IDs 1, 2 and 3 were issued
	for i, f := range queuedFrames {
		ncid := f.(*wire.NewConnectionIDFrame)
		require.EqualValues(t, i+1, ncid.SequenceNumber)
		require.Equal(t, ncid.ConnectionID, added[i])
		require.Equal(t, ncid.StatelessResetToken, sr.GetStatelessResetToken(ncid.ConnectionID))
		connIDs[ncid.SequenceNumber] = ncid.ConnectionID
	}

	// completing the handshake retires the initial client destination connection ID
	added = added[:0]
	queuedFrames = queuedFrames[:0]
	now := monotime.Now()
	g.SetHandshakeComplete(now)
	require.Empty(t, added)
	require.Empty(t, queuedFrames)
	require.Empty(t, removed)
	g.RemoveRetiredConnIDs(now)
	if hasInitialClientDestConnID {
		require.Equal(t, []protocol.ConnectionID{*initialClientDestConnID}, removed)
		removed = removed[:0]
	} else {
		require.Empty(t, removed)
	}

	// it's invalid to retire a connection ID that hasn't been issued yet
	err := g.Retire(4, protocol.ParseConnectionID([]byte{3, 3, 3, 3}), monotime.Now())
	require.ErrorIs(t, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation}, err)
	require.ErrorContains(t, err, "retired connection ID 4 (highest issued: 3)")
	// it's invalid to retire a connection ID in a packet that uses that connection ID
	err = g.Retire(3, connIDs[3], monotime.Now())
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation})
	require.ErrorContains(t, err, "was used as the Destination Connection ID on this packet")

	// retiring a connection ID makes us issue a new one
	require.NoError(t, g.Retire(2, protocol.ParseConnectionID([]byte{3, 3, 3, 3}), monotime.Now()))
	g.RemoveRetiredConnIDs(monotime.Now())
	require.Equal(t, []protocol.ConnectionID{connIDs[2]}, removed)
	require.Len(t, queuedFrames, 1)
	require.EqualValues(t, 4, queuedFrames[0].(*wire.NewConnectionIDFrame).SequenceNumber)
	queuedFrames = queuedFrames[:0]
	removed = removed[:0]

	// duplicate retirements don't do anything
	require.NoError(t, g.Retire(2, protocol.ParseConnectionID([]byte{3, 3, 3, 3}), monotime.Now()))
	g.RemoveRetiredConnIDs(monotime.Now())
	require.Empty(t, queuedFrames)
	require.Empty(t, removed)
}

func TestConnIDGeneratorRetiring(t *testing.T) {
	initialConnID := protocol.ParseConnectionID([]byte{2, 2, 2, 2})
	var added, removed []protocol.ConnectionID
	g := newConnIDGenerator(
		&packetHandlerMap{},
		protocol.ParseConnectionID([]byte{1, 1, 1, 1}),
		&initialConnID,
		newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
		connRunnerCallbacks{
			AddConnectionID:    func(c protocol.ConnectionID) error { added = append(added, c); return nil },
			RemoveConnectionID: func(c protocol.ConnectionID) { removed = append(removed, c) },
			ReplaceWithClosed:  func([]protocol.ConnectionID, []byte, time.Duration) {},
		},
		func(f wire.Frame) {},
		&protocol.DefaultConnectionIDGenerator{ConnLen: 5},
	)
	require.NoError(t, g.SetMaxActiveConnIDs(6))
	require.Empty(t, removed)
	require.Len(t, added, 5)

	now := monotime.Now()

	retirements := map[protocol.ConnectionID]monotime.Time{}
	t1 := now.Add(time.Duration(rand.IntN(1000)) * time.Millisecond)
	retirements[initialConnID] = t1
	g.SetHandshakeComplete(t1)
	for i := range 5 {
		t2 := now.Add(time.Duration(rand.IntN(1000)) * time.Millisecond)
		require.NoError(t, g.Retire(uint64(i+1), protocol.ParseConnectionID([]byte{9, 9, 9, 9}), t2))
		retirements[added[i]] = t2

		if rand.IntN(2) == 0 {
			now = now.Add(time.Duration(rand.IntN(500)) * time.Millisecond)
			g.RemoveRetiredConnIDs(now)
			for _, r := range removed {
				require.Contains(t, retirements, r)
				require.LessOrEqual(t, retirements[r], now)
				delete(retirements, r)
			}
			removed = removed[:0]
			for _, r := range retirements {
				require.Greater(t, r, now)
			}
		}
	}
}

func TestConnIDGeneratorRetiredConnIDLimit(t *testing.T) {
	require.Equal(t, 48, maxConnIDsToRetire)
	var added, removed []protocol.ConnectionID
	g := newConnIDGenerator(
		&packetHandlerMap{},
		protocol.ParseConnectionID([]byte{1, 1, 1, 1}),
		nil,
		newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
		connRunnerCallbacks{
			AddConnectionID:    func(c protocol.ConnectionID) error { added = append(added, c); return nil },
			RemoveConnectionID: func(c protocol.ConnectionID) { removed = append(removed, c) },
			ReplaceWithClosed:  func([]protocol.ConnectionID, []byte, time.Duration) {},
		},
		func(wire.Frame) {},
		&protocol.DefaultConnectionIDGenerator{ConnLen: 5},
	)
	require.NoError(t, g.SetMaxActiveConnIDs(2))
	require.Len(t, added, 1)

	now := monotime.Now()
	// Retired first, but expires last.
	require.NoError(t, g.Retire(0, protocol.ParseConnectionID([]byte{9, 9, 9, 9}), now.Add(time.Hour)))
	// Retire maxConnIDsToRetire+1 more CIDs expiring at now: the first two of those (added[0], added[1]) expire earliest and are evicted.
	for seq := range uint64(maxConnIDsToRetire + 1) {
		require.NoError(t, g.Retire(seq+1, protocol.ParseConnectionID([]byte{9, 9, 9, 9}), now))
	}
	require.Equal(t, []protocol.ConnectionID{added[0], added[1]}, removed)

	// Retiring a CID with an expiry earlier than every retained entry evicts that newly retired CID immediately.
	earlierCID := added[maxConnIDsToRetire+1]
	require.NoError(t, g.Retire(uint64(maxConnIDsToRetire+2), protocol.ParseConnectionID([]byte{9, 9, 9, 9}), now.Add(-time.Second)))
	require.Equal(t, []protocol.ConnectionID{added[0], added[1], earlierCID}, removed)

	// Remaining maxConnIDsToRetire entries expire normally at their scheduled times.
	removed = removed[:0]
	g.RemoveRetiredConnIDs(now)
	require.Equal(t, added[2:maxConnIDsToRetire+1], removed)
	removed = removed[:0]
	g.RemoveRetiredConnIDs(now.Add(time.Hour))
	require.Equal(t, []protocol.ConnectionID{protocol.ParseConnectionID([]byte{1, 1, 1, 1})}, removed)
}

func TestConnIDGeneratorRemoveAll(t *testing.T) {
	t.Run("with initial client destination connection ID", func(t *testing.T) {
		testConnIDGeneratorRemoveAll(t, true)
	})
	t.Run("without initial client destination connection ID", func(t *testing.T) {
		testConnIDGeneratorRemoveAll(t, false)
	})
}

func testConnIDGeneratorRemoveAll(t *testing.T, hasInitialClientDestConnID bool) {
	var initialClientDestConnID *protocol.ConnectionID
	if hasInitialClientDestConnID {
		connID := protocol.ParseConnectionID([]byte{2, 2, 2, 2})
		initialClientDestConnID = &connID
	}
	var (
		added   []protocol.ConnectionID
		removed []protocol.ConnectionID
	)
	g := newConnIDGenerator(
		&packetHandlerMap{},
		protocol.ParseConnectionID([]byte{1, 1, 1, 1}),
		initialClientDestConnID,
		newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
		connRunnerCallbacks{
			AddConnectionID:    func(c protocol.ConnectionID) error { added = append(added, c); return nil },
			RemoveConnectionID: func(c protocol.ConnectionID) { removed = append(removed, c) },
			ReplaceWithClosed:  func([]protocol.ConnectionID, []byte, time.Duration) {},
		},
		func(f wire.Frame) {},
		&protocol.DefaultConnectionIDGenerator{ConnLen: 5},
	)

	require.NoError(t, g.SetMaxActiveConnIDs(1000))
	require.Len(t, added, protocol.MaxIssuedConnectionIDs-1)

	g.RemoveAll()
	if hasInitialClientDestConnID {
		require.Len(t, removed, protocol.MaxIssuedConnectionIDs+1)
		require.Contains(t, removed, *initialClientDestConnID)
	} else {
		require.Len(t, removed, protocol.MaxIssuedConnectionIDs)
	}
	for _, id := range added {
		require.Contains(t, removed, id)
	}
	require.Contains(t, removed, protocol.ParseConnectionID([]byte{1, 1, 1, 1}))
}

func TestConnIDGeneratorReplaceWithClosed(t *testing.T) {
	t.Run("with initial client destination connection ID", func(t *testing.T) {
		testConnIDGeneratorReplaceWithClosed(t, true)
	})
	t.Run("without initial client destination connection ID", func(t *testing.T) {
		testConnIDGeneratorReplaceWithClosed(t, false)
	})
}

func testConnIDGeneratorReplaceWithClosed(t *testing.T, hasInitialClientDestConnID bool) {
	var initialClientDestConnID *protocol.ConnectionID
	if hasInitialClientDestConnID {
		connID := protocol.ParseConnectionID([]byte{2, 2, 2, 2})
		initialClientDestConnID = &connID
	}
	var (
		added        []protocol.ConnectionID
		replaced     []protocol.ConnectionID
		replacedWith []byte
	)
	g := newConnIDGenerator(
		&packetHandlerMap{},
		protocol.ParseConnectionID([]byte{1, 1, 1, 1}),
		initialClientDestConnID,
		newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
		connRunnerCallbacks{
			AddConnectionID:    func(c protocol.ConnectionID) error { added = append(added, c); return nil },
			RemoveConnectionID: func(c protocol.ConnectionID) { t.Fatal("didn't expect conn ID removals") },
			ReplaceWithClosed: func(connIDs []protocol.ConnectionID, b []byte, _ time.Duration) {
				replaced = connIDs
				replacedWith = b
			},
		},
		func(f wire.Frame) {},
		&protocol.DefaultConnectionIDGenerator{ConnLen: 5},
	)

	require.NoError(t, g.SetMaxActiveConnIDs(1000))
	require.Len(t, added, protocol.MaxIssuedConnectionIDs-1)
	// Retire two of these connection ID.
	// This makes us issue two more connection IDs.
	require.NoError(t, g.Retire(3, protocol.ParseConnectionID([]byte{1, 1, 1, 1}), monotime.Now()))
	require.NoError(t, g.Retire(4, protocol.ParseConnectionID([]byte{1, 1, 1, 1}), monotime.Now()))
	require.Len(t, added, protocol.MaxIssuedConnectionIDs+1)

	g.ReplaceWithClosed([]byte("foobar"), time.Second)
	if hasInitialClientDestConnID {
		require.Len(t, replaced, protocol.MaxIssuedConnectionIDs+3)
		require.Contains(t, replaced, *initialClientDestConnID)
	} else {
		require.Len(t, replaced, protocol.MaxIssuedConnectionIDs+2)
	}
	for _, id := range added {
		require.Contains(t, replaced, id)
	}
	require.Contains(t, replaced, protocol.ParseConnectionID([]byte{1, 1, 1, 1}))
	require.Equal(t, []byte("foobar"), replacedWith)
}

func TestConnIDGeneratorAddConnRunner(t *testing.T) {
	initialConnID := protocol.ParseConnectionID([]byte{1, 1, 1, 1})
	clientDestConnID := protocol.ParseConnectionID([]byte{2, 2, 2, 2})

	type connIDTracker struct {
		added, removed, replaced []protocol.ConnectionID
	}

	var tracker1, tracker2, tracker3 connIDTracker
	runner1 := connRunnerCallbacks{
		AddConnectionID:    func(c protocol.ConnectionID) error { tracker1.added = append(tracker1.added, c); return nil },
		RemoveConnectionID: func(c protocol.ConnectionID) { tracker1.removed = append(tracker1.removed, c) },
		ReplaceWithClosed: func(connIDs []protocol.ConnectionID, _ []byte, _ time.Duration) {
			tracker1.replaced = append(tracker1.replaced, connIDs...)
		},
	}
	runner2 := connRunnerCallbacks{
		AddConnectionID:    func(c protocol.ConnectionID) error { tracker2.added = append(tracker2.added, c); return nil },
		RemoveConnectionID: func(c protocol.ConnectionID) { tracker2.removed = append(tracker2.removed, c) },
		ReplaceWithClosed: func(connIDs []protocol.ConnectionID, _ []byte, _ time.Duration) {
			tracker2.replaced = append(tracker2.replaced, connIDs...)
		},
	}
	runner3 := connRunnerCallbacks{
		AddConnectionID:    func(c protocol.ConnectionID) error { tracker3.added = append(tracker3.added, c); return nil },
		RemoveConnectionID: func(c protocol.ConnectionID) { tracker3.removed = append(tracker3.removed, c) },
		ReplaceWithClosed: func(connIDs []protocol.ConnectionID, _ []byte, _ time.Duration) {
			tracker3.replaced = append(tracker3.replaced, connIDs...)
		},
	}

	sr := newStatelessResetter(&StatelessResetKey{1, 2, 3, 4})
	var queuedFrames []wire.Frame

	tr := &packetHandlerMap{}
	g := newConnIDGenerator(
		tr,
		initialConnID,
		&clientDestConnID,
		sr,
		runner1,
		func(f wire.Frame) { queuedFrames = append(queuedFrames, f) },
		&protocol.DefaultConnectionIDGenerator{ConnLen: 5},
	)
	require.NoError(t, g.SetMaxActiveConnIDs(3))
	require.Len(t, tracker1.added, 2)

	// add the second runner - it should get all existing connection IDs
	g.AddConnRunner(&packetHandlerMap{}, runner2)
	require.Len(t, tracker1.added, 2) // unchanged
	require.Len(t, tracker2.added, 4)
	require.Contains(t, tracker2.added, initialConnID)
	require.Contains(t, tracker2.added, clientDestConnID)
	require.Contains(t, tracker2.added, tracker1.added[0])
	require.Contains(t, tracker2.added, tracker1.added[1])

	// adding the same transport again doesn't do anything
	trCopy := tr
	g.AddConnRunner(trCopy, runner3)
	require.Empty(t, tracker3.added)

	var connIDToRetire protocol.ConnectionID
	var seqToRetire uint64
	ncid := queuedFrames[0].(*wire.NewConnectionIDFrame)
	connIDToRetire = ncid.ConnectionID
	seqToRetire = ncid.SequenceNumber

	require.NoError(t, g.Retire(seqToRetire, protocol.ParseConnectionID([]byte{3, 3, 3, 3}), monotime.Now()))
	g.RemoveRetiredConnIDs(monotime.Now())
	require.Equal(t, []protocol.ConnectionID{connIDToRetire}, tracker1.removed)
	require.Equal(t, []protocol.ConnectionID{connIDToRetire}, tracker2.removed)

	tracker1.removed = nil
	tracker2.removed = nil
	g.SetHandshakeComplete(monotime.Now())
	g.RemoveRetiredConnIDs(monotime.Now())
	require.Equal(t, []protocol.ConnectionID{clientDestConnID}, tracker1.removed)
	require.Equal(t, []protocol.ConnectionID{clientDestConnID}, tracker2.removed)

	g.ReplaceWithClosed([]byte("connection closed"), time.Second)
	require.True(t, len(tracker1.replaced) > 0)
	require.Equal(t, tracker1.replaced, tracker2.replaced)

	tracker1.removed = nil
	tracker2.removed = nil
	g.RemoveAll()
	require.NotEmpty(t, tracker1.removed)
	require.Equal(t, tracker1.removed, tracker2.removed)
}

type scriptedConnIDGenerator struct {
	connLen int
	calls   int
	next    func(call int) (protocol.ConnectionID, error)
}

func (g *scriptedConnIDGenerator) ConnectionIDLen() int { return g.connLen }

func (g *scriptedConnIDGenerator) GenerateConnectionID() (protocol.ConnectionID, error) {
	g.calls++
	return g.next(g.calls)
}

func newTestPacketHandlerMap(connIDLen int) *packetHandlerMap {
	return &packetHandlerMap{
		connIDLen:   connIDLen,
		handlers:    make(map[protocol.ConnectionID]packetHandlerEntry),
		resetTokens: make(map[protocol.StatelessResetToken]packetHandler),
		logger:      utils.DefaultLogger,
	}
}

func TestConnIDGeneratorRetriesDeclinedCandidate(t *testing.T) {
	initial := protocol.ParseConnectionID([]byte{1, 1, 1, 1})
	colliding := protocol.ParseConnectionID([]byte{2, 2, 2, 2})
	accepted := protocol.ParseConnectionID([]byte{3, 3, 3, 3})

	route := newTestPacketHandlerMap(4)
	owner := &mockPacketHandler{}
	incumbent := &mockPacketHandler{}
	require.True(t, route.Add(initial, owner))
	require.True(t, route.Add(colliding, incumbent))

	gen := &scriptedConnIDGenerator{
		connLen: 4,
		next: func(call int) (protocol.ConnectionID, error) {
			if call == 1 {
				return colliding, nil
			}
			return accepted, nil
		},
	}
	var queued []wire.Frame
	g := newConnIDGenerator(
		route,
		initial,
		nil,
		newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
		connRunnerCallbacks{
			AddConnectionID:    func(c protocol.ConnectionID) error { return route.add(c, 0, owner, false) },
			RemoveConnectionID: route.Remove,
			ReplaceWithClosed:  route.ReplaceWithClosed,
		},
		func(f wire.Frame) { queued = append(queued, f) },
		gen,
	)

	require.NoError(t, g.SetMaxActiveConnIDs(2))
	require.Equal(t, 2, gen.calls)
	require.Len(t, queued, 1)
	ncid := queued[0].(*wire.NewConnectionIDFrame)
	require.EqualValues(t, 1, ncid.SequenceNumber)
	require.Equal(t, accepted, ncid.ConnectionID)
	require.EqualValues(t, 1, g.highestSeq)
	require.Equal(t, map[uint64]protocol.ConnectionID{0: initial, 1: accepted}, g.activeSrcConnIDs)

	h, ok := route.Get(colliding)
	require.True(t, ok)
	require.Same(t, incumbent, h, "declining transport's incumbent route must remain intact")
	h, ok = route.Get(accepted)
	require.True(t, ok)
	require.Same(t, owner, h)
}

func TestConnIDGeneratorRollsBackPartialRegistrationAcrossTransports(t *testing.T) {
	initial := protocol.ParseConnectionID([]byte{1, 1, 1, 1})
	colliding := protocol.ParseConnectionID([]byte{2, 2, 2, 2})
	accepted := protocol.ParseConnectionID([]byte{3, 3, 3, 3})

	routeA := newTestPacketHandlerMap(4)
	routeB := newTestPacketHandlerMap(4)
	owner := &mockPacketHandler{}
	incumbent := &mockPacketHandler{}
	require.True(t, routeA.Add(initial, owner))

	var firstAccepted, declining *packetHandlerMap
	wrap := func(r *packetHandlerMap) connRunnerCallbacks {
		return connRunnerCallbacks{
			AddConnectionID: func(c protocol.ConnectionID) error {
				if c == colliding {
					if firstAccepted == nil {
						firstAccepted = r
					} else {
						declining = r
						require.True(t, r.Add(colliding, incumbent))
					}
				}
				return r.add(c, 0, owner, false)
			},
			RemoveConnectionID: r.Remove,
			ReplaceWithClosed:  r.ReplaceWithClosed,
		}
	}

	var queued []wire.Frame
	gen := &scriptedConnIDGenerator{
		connLen: 4,
		next: func(call int) (protocol.ConnectionID, error) {
			if call == 1 {
				return colliding, nil
			}
			return accepted, nil
		},
	}
	g := newConnIDGenerator(
		routeA,
		initial,
		nil,
		newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
		wrap(routeA),
		func(f wire.Frame) { queued = append(queued, f) },
		gen,
	)
	require.NoError(t, g.AddConnRunner(routeB, wrap(routeB)))

	require.NoError(t, g.SetMaxActiveConnIDs(2))
	require.NotNil(t, firstAccepted)
	require.NotNil(t, declining)
	require.NotSame(t, firstAccepted, declining)
	require.Len(t, queued, 1)
	require.Equal(t, accepted, queued[0].(*wire.NewConnectionIDFrame).ConnectionID)

	_, ok := firstAccepted.Get(colliding)
	require.False(t, ok, "successful partial registration on first transport must be rolled back")
	h, ok := declining.Get(colliding)
	require.True(t, ok)
	require.Same(t, incumbent, h, "incumbent route on declining transport must stay intact")
	for _, r := range []*packetHandlerMap{routeA, routeB} {
		h, ok = r.Get(accepted)
		require.True(t, ok)
		require.Same(t, owner, h)
	}
}

func TestConnIDGeneratorExhaustsPersistentRefusal(t *testing.T) {
	initial := protocol.ParseConnectionID([]byte{1, 1, 1, 1})
	colliding := protocol.ParseConnectionID([]byte{2, 2, 2, 2})

	route := newTestPacketHandlerMap(4)
	owner := &mockPacketHandler{}
	incumbent := &mockPacketHandler{}
	require.True(t, route.Add(initial, owner))
	require.True(t, route.Add(colliding, incumbent))

	gen := &scriptedConnIDGenerator{
		connLen: 4,
		next:    func(int) (protocol.ConnectionID, error) { return colliding, nil },
	}
	var queued []wire.Frame
	g := newConnIDGenerator(
		route,
		initial,
		nil,
		newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
		connRunnerCallbacks{
			AddConnectionID:    func(c protocol.ConnectionID) error { return route.add(c, 0, owner, false) },
			RemoveConnectionID: route.Remove,
			ReplaceWithClosed:  route.ReplaceWithClosed,
		},
		func(f wire.Frame) { queued = append(queued, f) },
		gen,
	)

	err := g.SetMaxActiveConnIDs(2)
	require.Error(t, err)
	require.Equal(t, maxConnIDRegistrationAttempts, gen.calls)
	require.Empty(t, queued)
	require.Zero(t, g.highestSeq)
	require.Equal(t, map[uint64]protocol.ConnectionID{0: initial}, g.activeSrcConnIDs)
	h, ok := route.Get(colliding)
	require.True(t, ok)
	require.Same(t, incumbent, h)
}

func TestConnIDGeneratorPropagatesGeneratorError(t *testing.T) {
	initial := protocol.ParseConnectionID([]byte{1, 1, 1, 1})
	wantErr := errors.New("rng unavailable")
	gen := &scriptedConnIDGenerator{
		connLen: 4,
		next:    func(int) (protocol.ConnectionID, error) { return protocol.ConnectionID{}, wantErr },
	}
	var queued []wire.Frame
	g := newConnIDGenerator(
		&packetHandlerMap{},
		initial,
		nil,
		newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
		connRunnerCallbacks{
			AddConnectionID: func(protocol.ConnectionID) error {
				t.Fatal("should not register on generator error")
				return errConnIDRegistrationFailed
			},
			RemoveConnectionID: func(protocol.ConnectionID) {},
			ReplaceWithClosed:  func([]protocol.ConnectionID, []byte, time.Duration) {},
		},
		func(f wire.Frame) { queued = append(queued, f) },
		gen,
	)

	require.ErrorIs(t, g.SetMaxActiveConnIDs(2), wantErr)
	require.Equal(t, 1, gen.calls)
	require.Empty(t, queued)
	require.Zero(t, g.highestSeq)
}

func TestConnIDGeneratorAddConnRunnerRollbackPreservesIncumbent(t *testing.T) {
	initial := protocol.ParseConnectionID([]byte{1, 1, 1, 1})
	second := protocol.ParseConnectionID([]byte{2, 2, 2, 2})

	routeA := newTestPacketHandlerMap(4)
	routeB := newTestPacketHandlerMap(4)
	owner := &mockPacketHandler{}
	incumbent := &mockPacketHandler{}
	require.True(t, routeA.Add(initial, owner))
	require.True(t, routeB.Add(second, incumbent))

	g := newConnIDGenerator(
		routeA,
		initial,
		nil,
		newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
		connRunnerCallbacks{
			AddConnectionID:    func(c protocol.ConnectionID) error { return routeA.add(c, 0, owner, false) },
			RemoveConnectionID: routeA.Remove,
			ReplaceWithClosed:  routeA.ReplaceWithClosed,
		},
		func(wire.Frame) {},
		&scriptedConnIDGenerator{
			connLen: 4,
			next:    func(int) (protocol.ConnectionID, error) { return second, nil },
		},
	)
	require.NoError(t, g.SetMaxActiveConnIDs(2))

	err := g.AddConnRunner(routeB, connRunnerCallbacks{
		AddConnectionID:    func(c protocol.ConnectionID) error { return routeB.add(c, 0, owner, false) },
		RemoveConnectionID: routeB.Remove,
		ReplaceWithClosed:  routeB.ReplaceWithClosed,
	})
	require.Error(t, err)
	require.NotContains(t, g.connRunners, routeB, "failed runner must not be retained")
	_, ok := routeB.Get(initial)
	require.False(t, ok, "partial registration on failed runner must be rolled back")
	h, ok := routeB.Get(second)
	require.True(t, ok)
	require.Same(t, incumbent, h, "incumbent route on failed runner must stay intact")

	g.RemoveAll()
	h, ok = routeB.Get(second)
	require.True(t, ok)
	require.Same(t, incumbent, h, "later teardown must not touch failed runner's incumbent route")
}

func TestConnIDGeneratorScopesRetiringCleanupToOwningRunners(t *testing.T) {
	initial := protocol.ParseConnectionID([]byte{1, 1, 1, 1})
	initialClientDest := protocol.ParseConnectionID([]byte{9, 9, 9, 9, 9, 9, 9, 9})
	retiringActive := protocol.ParseConnectionID([]byte{2, 2, 2, 2})
	replacement := protocol.ParseConnectionID([]byte{3, 3, 3, 3})

	setup := func(t *testing.T) (
		g *connIDGenerator,
		origin, preRunner, postRunner *packetHandlerMap,
		owner, incumbent *mockPacketHandler,
		expiry monotime.Time,
	) {
		t.Helper()
		origin = newTestPacketHandlerMap(4)
		preRunner = newTestPacketHandlerMap(4)
		postRunner = newTestPacketHandlerMap(4)
		owner = &mockPacketHandler{}
		incumbent = &mockPacketHandler{}
		require.True(t, origin.Add(initial, owner))
		require.True(t, origin.Add(initialClientDest, owner))

		callbacksFor := func(r *packetHandlerMap) connRunnerCallbacks {
			return connRunnerCallbacks{
				AddConnectionID:    func(c protocol.ConnectionID) error { return r.add(c, 0, owner, false) },
				RemoveConnectionID: r.Remove,
				ReplaceWithClosed:  r.ReplaceWithClosed,
			}
		}

		clientDestCopy := initialClientDest
		g = newConnIDGenerator(
			origin,
			initial,
			&clientDestCopy,
			newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
			callbacksFor(origin),
			func(wire.Frame) {},
			&scriptedConnIDGenerator{
				connLen: 4,
				next: func(call int) (protocol.ConnectionID, error) {
					if call == 1 {
						return retiringActive, nil
					}
					return replacement, nil
				},
			},
		)
		require.NoError(t, g.SetMaxActiveConnIDs(2))
		// Attach a control runner before retirement begins.
		require.NoError(t, g.AddConnRunner(preRunner, callbacksFor(preRunner)))

		expiry = monotime.Now().Add(time.Second)
		require.NoError(t, g.Retire(1, initial, expiry))
		g.SetHandshakeComplete(expiry)

		// Install unrelated incumbent routes for the retiring CIDs on a later-attached runner.
		require.True(t, postRunner.Add(retiringActive, incumbent))
		require.True(t, postRunner.Add(initialClientDest, incumbent))
		require.NoError(t, g.AddConnRunner(postRunner, callbacksFor(postRunner)))

		// Sanity-check pre-cleanup ownership.
		for _, r := range []*packetHandlerMap{origin, preRunner} {
			for _, cid := range []protocol.ConnectionID{initial, retiringActive, initialClientDest, replacement} {
				h, ok := r.Get(cid)
				require.True(t, ok)
				require.Same(t, owner, h)
			}
		}
		for _, cid := range []protocol.ConnectionID{retiringActive, initialClientDest} {
			h, ok := postRunner.Get(cid)
			require.True(t, ok)
			require.Same(t, incumbent, h)
		}
		for _, cid := range []protocol.ConnectionID{initial, replacement} {
			h, ok := postRunner.Get(cid)
			require.True(t, ok)
			require.Same(t, owner, h)
		}
		return g, origin, preRunner, postRunner, owner, incumbent, expiry
	}

	t.Run("retirement expiry", func(t *testing.T) {
		g, origin, preRunner, postRunner, owner, incumbent, expiry := setup(t)

		g.RemoveRetiredConnIDs(expiry)

		for _, r := range []*packetHandlerMap{origin, preRunner} {
			for _, cid := range []protocol.ConnectionID{retiringActive, initialClientDest} {
				_, ok := r.Get(cid)
				require.False(t, ok, "expired retiring CID must be removed from owning runner")
			}
			for _, cid := range []protocol.ConnectionID{initial, replacement} {
				h, ok := r.Get(cid)
				require.True(t, ok)
				require.Same(t, owner, h)
			}
		}
		for _, cid := range []protocol.ConnectionID{retiringActive, initialClientDest} {
			h, ok := postRunner.Get(cid)
			require.True(t, ok, "incumbent retiring CID must remain on later-attached runner")
			require.Same(t, incumbent, h)
		}
		for _, cid := range []protocol.ConnectionID{initial, replacement} {
			h, ok := postRunner.Get(cid)
			require.True(t, ok, "active route must stay usable on later-attached runner")
			require.Same(t, owner, h)
		}
	})

	t.Run("immediate teardown", func(t *testing.T) {
		g, origin, preRunner, postRunner, _, incumbent, _ := setup(t)

		g.RemoveAll()

		for _, r := range []*packetHandlerMap{origin, preRunner} {
			for _, cid := range []protocol.ConnectionID{initial, retiringActive, initialClientDest, replacement} {
				_, ok := r.Get(cid)
				require.False(t, ok)
			}
		}
		for _, cid := range []protocol.ConnectionID{initial, replacement} {
			_, ok := postRunner.Get(cid)
			require.False(t, ok, "owned active CIDs must be removed from later-attached runner")
		}
		for _, cid := range []protocol.ConnectionID{retiringActive, initialClientDest} {
			h, ok := postRunner.Get(cid)
			require.True(t, ok, "incumbent retiring CID must survive RemoveAll on later-attached runner")
			require.Same(t, incumbent, h)
		}
	})

	for _, tc := range []struct {
		name        string
		connClose   []byte
		wantHandler packetHandler
		tuple       bool
	}{
		{name: "tuple close with mixed callback support", connClose: []byte("tuple-close"), wantHandler: &closedLocalConn{}, tuple: true},
		{name: "local close with cached packet", connClose: []byte("connection-close"), wantHandler: &closedLocalConn{}},
		{name: "remote close with nil packet", connClose: nil, wantHandler: &closedRemoteConn{}},
	} {
		t.Run("close and drain/"+tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g, origin, preRunner, postRunner, owner, incumbent, _ := setup(t)

				const drainExpiry = time.Second
				if tc.tuple {
					addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
					info := packetInfo{addr: netip.MustParseAddr("192.0.2.2")}
					called := false
					cb := g.connRunners[postRunner]
					cb.ReplaceWithClosedTuple = func(ids []protocol.ConnectionID, packet []byte, remote net.Addr, local packetInfo, expiry time.Duration) {
						called = true
						require.Equal(t, addr, remote)
						require.Equal(t, info, local)
						require.ElementsMatch(t, []protocol.ConnectionID{initial, replacement}, ids)
						postRunner.ReplaceWithClosedTuple(ids, packet, remote, local, expiry)
					}
					g.connRunners[postRunner] = cb
					g.ReplaceWithClosedTuple(tc.connClose, addr, info, drainExpiry)
					require.True(t, called)
				} else {
					g.ReplaceWithClosed(tc.connClose, drainExpiry)
				}

				// Owning runners replace both active and retiring routes with the appropriate closed handler.
				for _, r := range []*packetHandlerMap{origin, preRunner} {
					for _, cid := range []protocol.ConnectionID{initial, retiringActive, initialClientDest, replacement} {
						h, ok := r.Get(cid)
						require.True(t, ok)
						require.NotSame(t, owner, h)
						require.IsType(t, tc.wantHandler, h)
					}
				}
				// Later-attached runner replaces only its owned active routes and preserves incumbents.
				for _, cid := range []protocol.ConnectionID{initial, replacement} {
					h, ok := postRunner.Get(cid)
					require.True(t, ok)
					require.NotSame(t, owner, h)
					require.IsType(t, tc.wantHandler, h)
				}
				for _, cid := range []protocol.ConnectionID{retiringActive, initialClientDest} {
					h, ok := postRunner.Get(cid)
					require.True(t, ok)
					require.Same(t, incumbent, h, "incumbent must survive close installation")
				}

				// Advance past drain expiry: closed entries disappear while incumbents remain intact.
				time.Sleep(2 * drainExpiry)
				synctest.Wait()

				for _, r := range []*packetHandlerMap{origin, preRunner} {
					for _, cid := range []protocol.ConnectionID{initial, retiringActive, initialClientDest, replacement} {
						_, ok := r.Get(cid)
						require.False(t, ok)
					}
				}
				for _, cid := range []protocol.ConnectionID{initial, replacement} {
					_, ok := postRunner.Get(cid)
					require.False(t, ok)
				}
				for _, cid := range []protocol.ConnectionID{retiringActive, initialClientDest} {
					h, ok := postRunner.Get(cid)
					require.True(t, ok)
					require.Same(t, incumbent, h, "incumbent must survive closed-entry expiry")
				}
			})
		})
	}
}

func TestConnIDGeneratorEarlyEvictionScopesToOwningRunners(t *testing.T) {
	initial := protocol.ParseConnectionID([]byte{1, 1, 1, 1})
	initialClientDest := protocol.ParseConnectionID([]byte{9, 9, 9, 9, 9, 9, 9, 9})
	retiringActive := protocol.ParseConnectionID([]byte{2, 2, 2, 2})

	setup := func(t *testing.T) (
		g *connIDGenerator,
		origin, preRunner, postRunner *packetHandlerMap,
		owner, incumbent *mockPacketHandler,
		issued []protocol.ConnectionID,
	) {
		t.Helper()
		origin = newTestPacketHandlerMap(4)
		preRunner = newTestPacketHandlerMap(4)
		postRunner = newTestPacketHandlerMap(4)
		owner = &mockPacketHandler{}
		incumbent = &mockPacketHandler{}
		require.True(t, origin.Add(initial, owner))
		require.True(t, origin.Add(initialClientDest, owner))

		callbacksFor := func(r *packetHandlerMap) connRunnerCallbacks {
			return connRunnerCallbacks{
				AddConnectionID:    func(c protocol.ConnectionID) error { return r.add(c, 0, owner, false) },
				RemoveConnectionID: r.Remove,
				ReplaceWithClosed:  r.ReplaceWithClosed,
			}
		}

		clientDestCopy := initialClientDest
		g = newConnIDGenerator(
			origin,
			initial,
			&clientDestCopy,
			newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
			callbacksFor(origin),
			func(wire.Frame) {},
			&scriptedConnIDGenerator{
				connLen: 4,
				next: func(call int) (protocol.ConnectionID, error) {
					if call == 1 {
						issued = append(issued, retiringActive)
						return retiringActive, nil
					}
					cid := protocol.ParseConnectionID([]byte{0x10, byte(call >> 8), byte(call), 0x01})
					issued = append(issued, cid)
					return cid, nil
				},
			},
		)
		require.NoError(t, g.SetMaxActiveConnIDs(2))
		require.NoError(t, g.AddConnRunner(preRunner, callbacksFor(preRunner)))

		// Retire both an active CID and the initial client DCID with earliest expiries before attaching postRunner.
		now := monotime.Now()
		require.NoError(t, g.Retire(1, initial, now))
		g.SetHandshakeComplete(now.Add(time.Second))

		// Install unrelated incumbent routes for both retiring CIDs on a later-attached runner.
		require.True(t, postRunner.Add(retiringActive, incumbent))
		require.True(t, postRunner.Add(initialClientDest, incumbent))
		require.NoError(t, g.AddConnRunner(postRunner, callbacksFor(postRunner)))

		// Fill connIDsToRetire past maxConnIDsToRetire with later-expiring retirements so both
		// retiringActive and initialClientDest are evicted early.
		for seq := uint64(2); seq < uint64(maxConnIDsToRetire)+2; seq++ {
			require.NoError(t, g.Retire(seq, initial, now.Add(time.Hour)))
		}

		for _, r := range []*packetHandlerMap{origin, preRunner} {
			for _, cid := range []protocol.ConnectionID{retiringActive, initialClientDest} {
				_, ok := r.Get(cid)
				require.False(t, ok, "early-evicted retiring CID must be removed from owning runner")
			}
		}
		for _, cid := range []protocol.ConnectionID{retiringActive, initialClientDest} {
			h, ok := postRunner.Get(cid)
			require.True(t, ok, "incumbent route on later-attached runner must survive early eviction")
			require.Same(t, incumbent, h)
		}
		// Retained retiring CIDs stay routable on all runners that owned them when they retired.
		for _, r := range []*packetHandlerMap{origin, preRunner, postRunner} {
			h, ok := r.Get(issued[1])
			require.True(t, ok, "retained retiring CID must remain routable before expiry")
			require.Same(t, owner, h)
		}
		return g, origin, preRunner, postRunner, owner, incumbent, issued
	}

	t.Run("immediate teardown", func(t *testing.T) {
		g, origin, preRunner, postRunner, _, incumbent, issued := setup(t)
		reused := &mockPacketHandler{}
		require.True(t, origin.Add(retiringActive, reused))
		require.True(t, preRunner.Add(initialClientDest, reused))

		// Teardown removes remaining owned active and retained-retiring routes while preserving
		// postRunner's incumbents and routes re-registered on evicted CIDs.
		g.RemoveAll()
		for _, r := range []*packetHandlerMap{origin, preRunner, postRunner} {
			for _, cid := range []protocol.ConnectionID{initial, issued[1], issued[len(issued)-1]} {
				_, ok := r.Get(cid)
				require.False(t, ok, "remaining owned active and retained retiring CIDs must be removed on teardown")
			}
		}
		for _, cid := range []protocol.ConnectionID{retiringActive, initialClientDest} {
			h, ok := postRunner.Get(cid)
			require.True(t, ok)
			require.Same(t, incumbent, h)
		}
		h, ok := origin.Get(retiringActive)
		require.True(t, ok)
		require.Same(t, reused, h)
		h, ok = preRunner.Get(initialClientDest)
		require.True(t, ok)
		require.Same(t, reused, h)
	})

	t.Run("close and drain", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g, origin, preRunner, postRunner, owner, incumbent, issued := setup(t)
			reused := &mockPacketHandler{}
			require.True(t, origin.Add(retiringActive, reused))

			const drainExpiry = time.Second
			g.ReplaceWithClosed([]byte("connection-close"), drainExpiry)

			for _, r := range []*packetHandlerMap{origin, preRunner, postRunner} {
				for _, cid := range []protocol.ConnectionID{initial, issued[1], issued[len(issued)-1]} {
					h, ok := r.Get(cid)
					require.True(t, ok)
					require.NotSame(t, owner, h)
					require.IsType(t, &closedLocalConn{}, h)
				}
			}
			for _, cid := range []protocol.ConnectionID{retiringActive, initialClientDest} {
				h, ok := postRunner.Get(cid)
				require.True(t, ok)
				require.Same(t, incumbent, h, "incumbent must survive close installation")
			}
			h, ok := origin.Get(retiringActive)
			require.True(t, ok)
			require.Same(t, reused, h, "re-registered route on early-evicted CID must survive close installation")

			time.Sleep(2 * drainExpiry)
			synctest.Wait()
			for _, r := range []*packetHandlerMap{origin, preRunner, postRunner} {
				for _, cid := range []protocol.ConnectionID{initial, issued[1], issued[len(issued)-1]} {
					_, ok := r.Get(cid)
					require.False(t, ok)
				}
			}
			h, ok = origin.Get(retiringActive)
			require.True(t, ok)
			require.Same(t, reused, h)
		})
	})
}

func TestConnIDGeneratorAddConnRunnerPerCIDValidatesConcreteMap(t *testing.T) {
	initial := protocol.ParseConnectionID([]byte{1, 1, 1, 1})
	second := protocol.ParseConnectionID([]byte{2, 2, 2, 2})
	alias8B := protocol.ParseConnectionID([]byte{9, 9, 9, 9, 9, 9, 9, 9})

	origin := newTestPacketHandlerMap(4)
	owner := &mockPacketHandler{}
	incumbent := &mockPacketHandler{}
	require.True(t, origin.Add(initial, owner))
	require.True(t, origin.Add(alias8B, owner))

	perCIDCallbacks := func(r *packetHandlerMap) connRunnerCallbacks {
		return connRunnerCallbacks{
			AddConnectionID:    func(c protocol.ConnectionID) error { return r.add(c, 0, owner, false) },
			RemoveConnectionID: r.Remove,
			ReplaceWithClosed:  r.ReplaceWithClosed,
		}
	}

	aliasCopy := alias8B
	g := newConnIDGenerator(
		origin,
		initial,
		&aliasCopy,
		newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
		perCIDCallbacks(origin),
		func(wire.Frame) {},
		&scriptedConnIDGenerator{
			connLen: 4,
			next:    func(int) (protocol.ConnectionID, error) { return second, nil },
		},
	)
	require.NoError(t, g.SetMaxActiveConnIDs(2))

	// Mismatched concrete map via per-CID callback form returns target rejection, installs zero routes, and preserves incumbent.
	mismatched := newTestPacketHandlerMap(8)
	incCID := protocol.ParseConnectionID([]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22})
	require.True(t, mismatched.AddPath(incCID, 0, incumbent))
	err := g.AddConnRunner(mismatched, perCIDCallbacks(mismatched))
	require.Error(t, err)
	require.True(t, isLegacyTargetRejection(err))
	_, attached := g.connRunners[mismatched]
	require.False(t, attached)
	for _, cid := range []protocol.ConnectionID{initial, second, alias8B} {
		_, ok := mismatched.Get(cid)
		require.False(t, ok)
	}
	h, ok := mismatched.Get(incCID)
	require.True(t, ok)
	require.Same(t, incumbent, h)

	// Closed concrete map via per-CID callback form returns net.ErrClosed target rejection and installs zero routes.
	closedMap := newTestPacketHandlerMap(4)
	(*Transport)(closedMap).transportClosed = true
	err = g.AddConnRunner(closedMap, perCIDCallbacks(closedMap))
	require.ErrorIs(t, err, net.ErrClosed)
	require.True(t, isLegacyTargetRejection(err))
	_, attached = g.connRunners[closedMap]
	require.False(t, attached)
	for _, cid := range []protocol.ConnectionID{initial, second, alias8B} {
		_, ok := closedMap.Get(cid)
		require.False(t, ok)
	}

	// Compatible concrete map via per-CID callback form preserves the 8-byte alias exemption alongside 4-byte local CIDs.
	compatible := newTestPacketHandlerMap(4)
	require.NoError(t, g.AddConnRunner(compatible, perCIDCallbacks(compatible)))
	_, attached = g.connRunners[compatible]
	require.True(t, attached)
	for _, cid := range []protocol.ConnectionID{initial, second, alias8B} {
		h, ok := compatible.Get(cid)
		require.True(t, ok)
		require.Same(t, owner, h)
	}

	// Read failure between per-CID callbacks during enrollment must fail, roll back, and leave no routes or runner membership.
	racingMap := newTestPacketHandlerMap(4)
	destroyed := make(chan error, 4)
	racingOwner := &mockPacketHandler{destruction: destroyed}
	var addCalls int
	err = g.AddConnRunner(racingMap, connRunnerCallbacks{
		AddConnectionID: func(c protocol.ConnectionID) error {
			addCalls++
			if addCalls == 2 {
				(*Transport)(racingMap).close(errors.New("read failed"))
			}
			return racingMap.add(c, 0, racingOwner, false)
		},
		RemoveConnectionID: racingMap.Remove,
		ReplaceWithClosed:  racingMap.ReplaceWithClosed,
	})
	require.ErrorIs(t, err, errConnIDRegistrationFailed)
	_, attached = g.connRunners[racingMap]
	require.False(t, attached)
	for _, cid := range []protocol.ConnectionID{initial, second, alias8B} {
		_, ok := racingMap.Get(cid)
		require.False(t, ok, "route must not survive mid-enrollment read failure")
	}
}

func TestConnIDGeneratorAbortsImmediatelyOnTransportShutdown(t *testing.T) {
	initial := protocol.ParseConnectionID([]byte{1, 1, 1, 1})
	firstIssued := protocol.ParseConnectionID([]byte{2, 2, 2, 2})
	candidate := protocol.ParseConnectionID([]byte{3, 3, 3, 3})

	t.Run("SetMaxActiveConnIDs propagates recorded shutdown cause on first attempt", func(t *testing.T) {
		readErr := errors.New("socket read broken")
		route := newTestPacketHandlerMap(4)
		owner := &mockPacketHandler{}
		require.True(t, route.Add(initial, owner))
		(*Transport)(route).close(readErr)

		gen := &scriptedConnIDGenerator{
			connLen: 4,
			next:    func(int) (protocol.ConnectionID, error) { return candidate, nil },
		}
		var queued []wire.Frame
		g := newConnIDGenerator(
			route,
			initial,
			nil,
			newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
			connRunnerCallbacks{
				AddConnectionID:    func(c protocol.ConnectionID) error { return route.addPath(c, 0, owner) },
				RemoveConnectionID: route.Remove,
				ReplaceWithClosed:  route.ReplaceWithClosed,
			},
			func(f wire.Frame) { queued = append(queued, f) },
			gen,
		)

		err := g.SetMaxActiveConnIDs(2)
		require.ErrorIs(t, err, ErrTransportClosed)
		require.ErrorIs(t, err, net.ErrClosed)
		require.ErrorIs(t, err, readErr)
		require.Equal(t, 1, gen.calls)
		require.Empty(t, queued)
		require.Zero(t, g.highestSeq)
		require.Equal(t, map[uint64]protocol.ConnectionID{0: initial}, g.activeSrcConnIDs)
		_, ok := route.Get(candidate)
		require.False(t, ok)
	})

	t.Run("Retire rolls back partial registration across runners on shutdown refusal", func(t *testing.T) {
		readErr := errors.New("second transport failed")
		routeA := newTestPacketHandlerMap(4)
		routeB := newTestPacketHandlerMap(4)
		owner := &mockPacketHandler{}
		require.True(t, routeA.Add(initial, owner))

		var firstAccepted, closing *packetHandlerMap
		wrap := func(r *packetHandlerMap) connRunnerCallbacks {
			return connRunnerCallbacks{
				AddConnectionID: func(c protocol.ConnectionID) error {
					if c == candidate {
						if firstAccepted == nil {
							firstAccepted = r
						} else {
							closing = r
							(*Transport)(r).close(readErr)
						}
					}
					return r.addPath(c, 0, owner)
				},
				RemoveConnectionID: r.Remove,
				ReplaceWithClosed:  r.ReplaceWithClosed,
			}
		}

		gen := &scriptedConnIDGenerator{
			connLen: 4,
			next: func(call int) (protocol.ConnectionID, error) {
				if call == 1 {
					return firstIssued, nil
				}
				return candidate, nil
			},
		}
		var queued []wire.Frame
		g := newConnIDGenerator(
			routeA,
			initial,
			nil,
			newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
			wrap(routeA),
			func(f wire.Frame) { queued = append(queued, f) },
			gen,
		)
		require.NoError(t, g.SetMaxActiveConnIDs(2))
		require.NoError(t, g.AddConnRunner(routeB, wrap(routeB)))
		queued = queued[:0]
		callsBeforeRetire := gen.calls

		err := g.Retire(1, initial, monotime.Now().Add(time.Second))
		require.ErrorIs(t, err, ErrTransportClosed)
		require.ErrorIs(t, err, net.ErrClosed)
		require.ErrorIs(t, err, readErr)
		require.NotNil(t, firstAccepted)
		require.NotNil(t, closing)
		require.NotSame(t, firstAccepted, closing)
		require.Equal(t, 1, gen.calls-callsBeforeRetire, "shutdown refusal must abort on first attempt without retrying")
		require.Empty(t, queued)
		require.EqualValues(t, 1, g.highestSeq)
		require.NotContains(t, g.activeSrcConnIDs, uint64(2))

		for _, r := range []*packetHandlerMap{firstAccepted, closing} {
			_, ok := r.Get(candidate)
			require.False(t, ok, "partial registration on open runner must be rolled back on shutdown refusal")
		}
	})

	t.Run("synthetic transportClosed without closeErr falls back to ErrTransportClosed", func(t *testing.T) {
		route := newTestPacketHandlerMap(4)
		owner := &mockPacketHandler{}
		require.True(t, route.Add(initial, owner))
		(*Transport)(route).transportClosed = true

		gen := &scriptedConnIDGenerator{
			connLen: 4,
			next:    func(int) (protocol.ConnectionID, error) { return candidate, nil },
		}
		g := newConnIDGenerator(
			route,
			initial,
			nil,
			newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
			connRunnerCallbacks{
				AddConnectionID:    func(c protocol.ConnectionID) error { return route.addPath(c, 0, owner) },
				RemoveConnectionID: route.Remove,
				ReplaceWithClosed:  route.ReplaceWithClosed,
			},
			func(wire.Frame) {},
			gen,
		)

		err := g.SetMaxActiveConnIDs(2)
		require.ErrorIs(t, err, ErrTransportClosed)
		require.ErrorIs(t, err, net.ErrClosed)
		require.Equal(t, 1, gen.calls)
	})

	t.Run("read cause wrapping errConnIDRegistrationFailed aborts on first attempt", func(t *testing.T) {
		wrappedErr := fmt.Errorf("packet adapter failed: %w", errConnIDRegistrationFailed)
		route := newTestPacketHandlerMap(4)
		owner := &mockPacketHandler{}
		require.True(t, route.Add(initial, owner))
		(*Transport)(route).close(wrappedErr)

		gen := &scriptedConnIDGenerator{
			connLen: 4,
			next:    func(int) (protocol.ConnectionID, error) { return candidate, nil },
		}
		var queued []wire.Frame
		g := newConnIDGenerator(
			route,
			initial,
			nil,
			newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
			connRunnerCallbacks{
				AddConnectionID:    func(c protocol.ConnectionID) error { return route.addPath(c, 0, owner) },
				RemoveConnectionID: route.Remove,
				ReplaceWithClosed:  route.ReplaceWithClosed,
			},
			func(f wire.Frame) { queued = append(queued, f) },
			gen,
		)

		err := g.SetMaxActiveConnIDs(2)
		require.ErrorIs(t, err, ErrTransportClosed)
		require.ErrorIs(t, err, net.ErrClosed)
		require.ErrorIs(t, err, wrappedErr)
		require.Equal(t, 1, gen.calls)
		require.Empty(t, queued)
		require.Zero(t, g.highestSeq)
		require.Equal(t, map[uint64]protocol.ConnectionID{0: initial}, g.activeSrcConnIDs)
		_, ok := route.Get(candidate)
		require.False(t, ok)
	})

	t.Run("Retire checks remaining runners for shutdown without publishing refused CID", func(t *testing.T) {
		readErr := errors.New("fourth transport failed")
		routeA := newTestPacketHandlerMap(4)
		routeB := newTestPacketHandlerMap(4)
		routeC := newTestPacketHandlerMap(4)
		routeD := newTestPacketHandlerMap(4)
		owner := &mockPacketHandler{}
		incumbent := &mockPacketHandler{}
		migrating := &mockPacketHandler{}
		require.True(t, routeA.Add(initial, owner))

		var acceptedBefore, colliding, openAfter, closing *packetHandlerMap
		var addStep, shutdownStep int
		wrap := func(r *packetHandlerMap) connRunnerCallbacks {
			return connRunnerCallbacks{
				AddConnectionID: func(c protocol.ConnectionID) error {
					if c == candidate {
						addStep++
						switch addStep {
						case 1:
							acceptedBefore = r
						case 2:
							colliding = r
							require.True(t, r.Add(candidate, incumbent))
						default:
							t.Fatalf("AddConnectionID must not mutate open runners after occupancy collision (step %d)", addStep)
						}
					}
					return r.addPath(c, 0, owner)
				},
				ShutdownError: func() error {
					shutdownStep++
					switch shutdownStep {
					case 1:
						openAfter = r
						// A concurrent legacy migration targeting an open runner visited after
						// a collision must not see the refused candidate published there.
						require.NoError(t, r.attachLegacyRoutes(nil, []protocol.ConnectionID{candidate}, 4, migrating))
					case 2:
						closing = r
						(*Transport)(r).close(readErr)
					}
					return r.shutdownError(owner)
				},
				RemoveConnectionID: r.Remove,
				ReplaceWithClosed:  r.ReplaceWithClosed,
			}
		}

		gen := &scriptedConnIDGenerator{
			connLen: 4,
			next: func(call int) (protocol.ConnectionID, error) {
				if call == 1 {
					return firstIssued, nil
				}
				return candidate, nil
			},
		}
		var queued []wire.Frame
		g := newConnIDGenerator(
			routeA,
			initial,
			nil,
			newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
			wrap(routeA),
			func(f wire.Frame) { queued = append(queued, f) },
			gen,
		)
		require.NoError(t, g.SetMaxActiveConnIDs(2))
		require.NoError(t, g.AddConnRunner(routeB, wrap(routeB)))
		require.NoError(t, g.AddConnRunner(routeC, wrap(routeC)))
		require.NoError(t, g.AddConnRunner(routeD, wrap(routeD)))
		queued = queued[:0]
		callsBeforeRetire := gen.calls

		err := g.Retire(1, initial, monotime.Now().Add(time.Second))
		require.ErrorIs(t, err, ErrTransportClosed)
		require.ErrorIs(t, err, net.ErrClosed)
		require.ErrorIs(t, err, readErr)
		require.NotNil(t, acceptedBefore)
		require.NotNil(t, colliding)
		require.NotNil(t, openAfter)
		require.NotNil(t, closing)
		require.Equal(t, 2, addStep, "only pre-collision runners may call AddConnectionID")
		require.Equal(t, 2, shutdownStep, "remaining runners must use read-only shutdown scan")
		require.Equal(t, 1, gen.calls-callsBeforeRetire, "shutdown on later runner must abort on first attempt")
		require.Empty(t, queued)
		require.EqualValues(t, 1, g.highestSeq)
		require.NotContains(t, g.activeSrcConnIDs, uint64(2))

		_, ok := acceptedBefore.Get(candidate)
		require.False(t, ok, "partial registration before collision must be rolled back")
		h, ok := colliding.Get(candidate)
		require.True(t, ok, "incumbent route on colliding runner must stay intact")
		require.Same(t, incumbent, h)
		h, ok = openAfter.Get(candidate)
		require.True(t, ok, "concurrent migration route on open runner must remain intact")
		require.Same(t, migrating, h)
		_, ok = closing.Get(candidate)
		require.False(t, ok)
	})

	for _, tcCase := range []struct {
		name            string
		shutdownAttempt int
	}{
		{name: "previously visited runner shuts down before collision on attempt 1", shutdownAttempt: 1},
		{name: "previously visited runner shuts down before collision on attempt 16", shutdownAttempt: maxConnIDRegistrationAttempts},
	} {
		t.Run(tcCase.name, func(t *testing.T) {
			readErr := errors.New("earlier runner failed concurrently")
			routeA := newTestPacketHandlerMap(4)
			routeB := newTestPacketHandlerMap(4)
			owner := &mockPacketHandler{}
			incumbent := &mockPacketHandler{}
			require.True(t, routeA.Add(initial, owner))

			var attempt int
			var seenOnAttempt int
			var firstOnAttempt, collidingOnAttempt *packetHandlerMap
			var currentCandidate protocol.ConnectionID
			var shutdownChecks int

			wrap := func(r *packetHandlerMap) connRunnerCallbacks {
				return connRunnerCallbacks{
					AddConnectionID: func(c protocol.ConnectionID) error {
						if attempt > 0 {
							seenOnAttempt++
							switch seenOnAttempt {
							case 1:
								firstOnAttempt = r
							case 2:
								collidingOnAttempt = r
								require.True(t, r.Add(c, incumbent))
								if attempt == tcCase.shutdownAttempt {
									// The first runner already accepted c; it now records terminal
									// shutdown before this second runner reports the collision.
									(*Transport)(firstOnAttempt).close(readErr)
								}
							default:
								t.Fatalf("unexpected AddConnectionID call %d on attempt %d", seenOnAttempt, attempt)
							}
						}
						return r.addPath(c, 0, owner)
					},
					ShutdownError: func() error {
						shutdownChecks++
						// Rollback must have already removed the candidate from the first runner
						// before any read-only shutdown check runs.
						_, stillPresent := firstOnAttempt.Get(currentCandidate)
						require.False(t, stillPresent, "rollback must precede read-only shutdown checks")
						return r.shutdownError(owner)
					},
					RemoveConnectionID: r.Remove,
					ReplaceWithClosed:  r.ReplaceWithClosed,
				}
			}

			gen := &scriptedConnIDGenerator{
				connLen: 4,
				next: func(call int) (protocol.ConnectionID, error) {
					if call == 1 {
						return firstIssued, nil
					}
					attempt = call - 1
					seenOnAttempt = 0
					currentCandidate = protocol.ParseConnectionID([]byte{0x40, 0x00, 0x00, byte(attempt)})
					return currentCandidate, nil
				},
			}
			var queued []wire.Frame
			g := newConnIDGenerator(
				routeA,
				initial,
				nil,
				newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
				wrap(routeA),
				func(f wire.Frame) { queued = append(queued, f) },
				gen,
			)
			require.NoError(t, g.SetMaxActiveConnIDs(2))
			require.NoError(t, g.AddConnRunner(routeB, wrap(routeB)))
			queued = queued[:0]
			callsBeforeRetire := gen.calls

			err := g.Retire(1, initial, monotime.Now().Add(time.Second))
			require.ErrorIs(t, err, ErrTransportClosed)
			require.ErrorIs(t, err, net.ErrClosed)
			require.ErrorIs(t, err, readErr)
			require.Equal(t, tcCase.shutdownAttempt, gen.calls-callsBeforeRetire)
			require.Positive(t, shutdownChecks)
			require.NotNil(t, firstOnAttempt)
			require.NotNil(t, collidingOnAttempt)
			require.NotSame(t, firstOnAttempt, collidingOnAttempt)
			require.Empty(t, queued)
			require.EqualValues(t, 1, g.highestSeq)
			require.NotContains(t, g.activeSrcConnIDs, uint64(2))

			_, ok := firstOnAttempt.Get(currentCandidate)
			require.False(t, ok, "partial registration on closing first runner must be rolled back")
			h, ok := collidingOnAttempt.Get(currentCandidate)
			require.True(t, ok, "incumbent route on colliding second runner must stay intact")
			require.Same(t, incumbent, h)
		})
	}

	t.Run("all open runners exhaust 16 collision attempts with errConnIDRegistrationFailed", func(t *testing.T) {
		routeA := newTestPacketHandlerMap(4)
		routeB := newTestPacketHandlerMap(4)
		owner := &mockPacketHandler{}
		incumbent := &mockPacketHandler{}
		require.True(t, routeA.Add(initial, owner))

		var attempt int
		var seenOnAttempt int
		var candidates []protocol.ConnectionID
		wrap := func(r *packetHandlerMap) connRunnerCallbacks {
			return connRunnerCallbacks{
				AddConnectionID: func(c protocol.ConnectionID) error {
					if attempt > 0 {
						seenOnAttempt++
						if seenOnAttempt == 2 {
							require.True(t, r.Add(c, incumbent))
						}
					}
					return r.addPath(c, 0, owner)
				},
				ShutdownError:      func() error { return r.shutdownError(owner) },
				RemoveConnectionID: r.Remove,
				ReplaceWithClosed:  r.ReplaceWithClosed,
			}
		}

		gen := &scriptedConnIDGenerator{
			connLen: 4,
			next: func(call int) (protocol.ConnectionID, error) {
				if call == 1 {
					return firstIssued, nil
				}
				attempt = call - 1
				seenOnAttempt = 0
				cid := protocol.ParseConnectionID([]byte{0x50, 0x00, 0x00, byte(attempt)})
				candidates = append(candidates, cid)
				return cid, nil
			},
		}
		var queued []wire.Frame
		g := newConnIDGenerator(
			routeA,
			initial,
			nil,
			newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
			wrap(routeA),
			func(f wire.Frame) { queued = append(queued, f) },
			gen,
		)
		require.NoError(t, g.SetMaxActiveConnIDs(2))
		require.NoError(t, g.AddConnRunner(routeB, wrap(routeB)))
		queued = queued[:0]
		callsBeforeRetire := gen.calls

		err := g.Retire(1, initial, monotime.Now().Add(time.Second))
		require.ErrorIs(t, err, errConnIDRegistrationFailed)
		require.NotErrorIs(t, err, ErrTransportClosed)
		require.Equal(t, maxConnIDRegistrationAttempts, gen.calls-callsBeforeRetire)
		require.Empty(t, queued)
		require.EqualValues(t, 1, g.highestSeq)
		require.NotContains(t, g.activeSrcConnIDs, uint64(2))

		for _, cid := range candidates {
			hA, okA := routeA.Get(cid)
			hB, okB := routeB.Get(cid)
			require.True(t, okA != okB, "exactly one runner should hold the incumbent for %s", cid)
			if okA {
				require.Same(t, incumbent, hA)
			} else {
				require.Same(t, incumbent, hB)
			}
		}
	})
}
