package quic

import (
	"crypto/rand"
	"runtime"
	"sync"
	"testing"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// sendAndAckRetireFrames takes all queued RETIRE_CONNECTION_ID frames, and acknowledges them.
func sendAndAckRetireFrames(m *connIDManager) []wire.Frame {
	var frames []wire.Frame
	for {
		f, ok := m.GetRetireConnectionIDFrame(protocol.MaxByteCount, protocol.Version1)
		if !ok {
			return frames
		}
		f.Handler.OnAcked(f.Frame)
		frames = append(frames, f.Frame)
	}
}

func TestConnIDManagerInitialConnID(t *testing.T) {
	m := newConnIDManager(protocol.ParseConnectionID([]byte{1, 2, 3, 4}), nil, nil, nil)
	require.Equal(t, protocol.ParseConnectionID([]byte{1, 2, 3, 4}), m.Get())
	require.Equal(t, protocol.ParseConnectionID([]byte{1, 2, 3, 4}), m.Get())
	m.ChangeInitialConnID(protocol.ParseConnectionID([]byte{5, 6, 7, 8}))
	require.Equal(t, protocol.ParseConnectionID([]byte{5, 6, 7, 8}), m.Get())
}

func TestConnIDManagerAddConnIDs(t *testing.T) {
	m := newConnIDManager(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		nil,
	)
	f1 := &wire.NewConnectionIDFrame{
		SequenceNumber:      1,
		ConnectionID:        protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef}),
		StatelessResetToken: protocol.StatelessResetToken{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe},
	}
	f2 := &wire.NewConnectionIDFrame{
		SequenceNumber:      2,
		ConnectionID:        protocol.ParseConnectionID([]byte{0xba, 0xad, 0xf0, 0x0d}),
		StatelessResetToken: protocol.StatelessResetToken{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe},
	}
	require.NoError(t, m.Add(f2))
	require.NoError(t, m.Add(f1)) // receiving reordered frames is fine
	require.NoError(t, m.Add(f2)) // receiving a duplicate is fine

	require.Equal(t, protocol.ParseConnectionID([]byte{1, 2, 3, 4}), m.Get())
	m.updateConnectionID()
	require.Equal(t, protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef}), m.Get())
	m.updateConnectionID()
	require.Equal(t, protocol.ParseConnectionID([]byte{0xba, 0xad, 0xf0, 0x0d}), m.Get())

	require.NoError(t, m.Add(f2)) // receiving a duplicate for the current connection ID is fine as well
	require.Equal(t, protocol.ParseConnectionID([]byte{0xba, 0xad, 0xf0, 0x0d}), m.Get())

	// receiving mismatching connection IDs is not fine
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      3,
		ConnectionID:        protocol.ParseConnectionID([]byte{1, 2, 3, 4}), // mismatching connection ID
		StatelessResetToken: protocol.StatelessResetToken{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe},
	}))
	errCID := m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      3,
		ConnectionID:        protocol.ParseConnectionID([]byte{2, 3, 4, 5}), // mismatching connection ID
		StatelessResetToken: protocol.StatelessResetToken{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe},
	})
	var terr *qerr.TransportError
	require.ErrorAs(t, errCID, &terr)
	require.Equal(t, qerr.ProtocolViolation, terr.ErrorCode)
	require.Equal(t, "received conflicting connection IDs for sequence number 3", terr.ErrorMessage)
	// receiving mismatching stateless reset tokens is not fine either
	errTok := m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      3,
		ConnectionID:        protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe, 0},
	})
	terr = nil
	require.ErrorAs(t, errTok, &terr)
	require.Equal(t, qerr.ProtocolViolation, terr.ErrorCode)
	require.Equal(t, "received conflicting stateless reset tokens for sequence number 3", terr.ErrorMessage)
}

func TestConnIDManagerLimit(t *testing.T) {
	m := newConnIDManager(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		nil,
	)
	for i := uint8(1); i < protocol.MaxActiveConnectionIDs; i++ {
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      uint64(i),
			ConnectionID:        protocol.ParseConnectionID([]byte{i, i, i, i}),
			StatelessResetToken: protocol.StatelessResetToken{i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i},
		}))
	}
	require.Equal(t, &qerr.TransportError{ErrorCode: qerr.ConnectionIDLimitError}, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      uint64(9999),
		ConnectionID:        protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
	}))
}

func TestConnIDManagerRetiringConnectionIDs(t *testing.T) {
	m := newConnIDManager(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		nil,
	)
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber: 10,
		ConnectionID:   protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
	}))
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber: 13,
		ConnectionID:   protocol.ParseConnectionID([]byte{2, 3, 4, 5}),
	}))
	require.Empty(t, sendAndAckRetireFrames(m))
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		RetirePriorTo:  14,
		SequenceNumber: 17,
		ConnectionID:   protocol.ParseConnectionID([]byte{3, 4, 5, 6}),
	}))
	require.Equal(t, []wire.Frame{
		&wire.RetireConnectionIDFrame{SequenceNumber: 10},
		&wire.RetireConnectionIDFrame{SequenceNumber: 13},
		&wire.RetireConnectionIDFrame{SequenceNumber: 0},
	}, sendAndAckRetireFrames(m))
	require.Equal(t, protocol.ParseConnectionID([]byte{3, 4, 5, 6}), m.Get())

	// a reordered connection ID is immediately retired
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber: 12,
		ConnectionID:   protocol.ParseConnectionID([]byte{5, 6, 7, 8}),
	}))
	require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 12}}, sendAndAckRetireFrames(m))
	require.Equal(t, protocol.ParseConnectionID([]byte{3, 4, 5, 6}), m.Get())
}

func TestConnIDManagerHandshakeCompletion(t *testing.T) {
	var addedTokens, removedTokens []protocol.StatelessResetToken
	m := newConnIDManager(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		func(token protocol.StatelessResetToken) { addedTokens = append(addedTokens, token) },
		func(token protocol.StatelessResetToken) { removedTokens = append(removedTokens, token) },
		nil,
	)
	m.SetStatelessResetToken(protocol.StatelessResetToken{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1})
	require.Equal(t, []protocol.StatelessResetToken{{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}}, addedTokens)
	require.Empty(t, removedTokens)

	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      1,
		ConnectionID:        protocol.ParseConnectionID([]byte{4, 3, 2, 1}),
		StatelessResetToken: protocol.StatelessResetToken{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1},
	}))
	require.Equal(t, protocol.ParseConnectionID([]byte{1, 2, 3, 4}), m.Get())
	m.SetHandshakeComplete()
	require.Equal(t, protocol.ParseConnectionID([]byte{4, 3, 2, 1}), m.Get())
	require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 0}}, sendAndAckRetireFrames(m))
	require.Equal(t, []protocol.StatelessResetToken{{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}}, removedTokens)
}

func TestConnIDManagerConnIDRotation(t *testing.T) {
	toToken := func(connID protocol.ConnectionID) protocol.StatelessResetToken {
		var token protocol.StatelessResetToken
		copy(token[:], connID.Bytes())
		copy(token[connID.Len():], connID.Bytes())
		return token
	}

	var addedTokens, removedTokens []protocol.StatelessResetToken
	m := newConnIDManager(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		func(token protocol.StatelessResetToken) { addedTokens = append(addedTokens, token) },
		func(token protocol.StatelessResetToken) { removedTokens = append(removedTokens, token) },
		nil,
	)
	// the first connection ID is used as soon as the handshake is complete
	m.SetHandshakeComplete()
	firstConnID := protocol.ParseConnectionID([]byte{4, 3, 2, 1})
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      1,
		ConnectionID:        firstConnID,
		StatelessResetToken: toToken(protocol.ParseConnectionID([]byte{4, 3, 2, 1})),
	}))
	require.Equal(t, firstConnID, m.Get())
	sendAndAckRetireFrames(m)
	require.True(t, m.IsActiveStatelessResetToken(toToken(firstConnID)))
	require.Equal(t, addedTokens, []protocol.StatelessResetToken{toToken(firstConnID)})
	addedTokens = addedTokens[:0]

	// Note that we're missing the connection ID with sequence number 2.
	// It will be received later.
	var queuedConnIDs []protocol.ConnectionID
	for i := range protocol.MaxActiveConnectionIDs - 1 {
		b := make([]byte, 4)
		rand.Read(b)
		connID := protocol.ParseConnectionID(b)
		queuedConnIDs = append(queuedConnIDs, connID)
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      uint64(3 + i),
			ConnectionID:        connID,
			StatelessResetToken: toToken(connID),
		}))
		require.False(t, m.IsActiveStatelessResetToken(toToken(connID)))
	}

	var counter int
	for {
		require.Empty(t, sendAndAckRetireFrames(m))
		m.SentPacket()
		counter++
		if connID := m.Get(); connID != firstConnID {
			require.Equal(t, queuedConnIDs[0], m.Get())
			require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 1}}, sendAndAckRetireFrames(m))
			require.Equal(t, removedTokens, []protocol.StatelessResetToken{toToken(firstConnID)})
			require.Equal(t, addedTokens, []protocol.StatelessResetToken{toToken(connID)})
			addedTokens = addedTokens[:0]
			removedTokens = removedTokens[:0]
			require.True(t, m.IsActiveStatelessResetToken(toToken(connID)))
			require.False(t, m.IsActiveStatelessResetToken(toToken(firstConnID)))
			break
		}
		require.True(t, m.IsActiveStatelessResetToken(toToken(firstConnID)))
		require.Empty(t, addedTokens)
	}
	require.GreaterOrEqual(t, counter, protocol.PacketsPerConnectionID/2)
	require.LessOrEqual(t, counter, protocol.PacketsPerConnectionID*3/2)

	// now receive connection ID 2
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber: 2,
		ConnectionID:   protocol.ParseConnectionID([]byte{2, 3, 4, 5}),
	}))
	require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 2}}, sendAndAckRetireFrames(m))
}

func TestConnIDManagerPathMigration(t *testing.T) {
	var addedTokens, removedTokens []protocol.StatelessResetToken
	m := newConnIDManager(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		func(token protocol.StatelessResetToken) { addedTokens = append(addedTokens, token) },
		func(token protocol.StatelessResetToken) { removedTokens = append(removedTokens, token) },
		nil,
	)

	// no connection ID available yet
	_, ok := m.GetConnIDForPath(1)
	require.False(t, ok)

	// add two connection IDs
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      1,
		ConnectionID:        protocol.ParseConnectionID([]byte{4, 3, 2, 1}),
		StatelessResetToken: protocol.StatelessResetToken{4, 3, 2, 1, 4, 3, 2, 1},
	}))
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      2,
		ConnectionID:        protocol.ParseConnectionID([]byte{5, 4, 3, 2}),
		StatelessResetToken: protocol.StatelessResetToken{5, 4, 3, 2, 5, 4, 3, 2},
	}))
	connID, ok := m.GetConnIDForPath(1)
	require.True(t, ok)
	require.Equal(t, protocol.ParseConnectionID([]byte{4, 3, 2, 1}), connID)
	require.Equal(t, []protocol.StatelessResetToken{{4, 3, 2, 1, 4, 3, 2, 1}}, addedTokens)
	require.Empty(t, removedTokens)

	addedTokens = addedTokens[:0]
	require.False(t, m.IsActiveStatelessResetToken(protocol.StatelessResetToken{5, 4, 3, 2, 5, 4, 3, 2}))
	connID, ok = m.GetConnIDForPath(2)
	require.True(t, ok)
	require.Equal(t, protocol.ParseConnectionID([]byte{5, 4, 3, 2}), connID)
	require.Equal(t, []protocol.StatelessResetToken{{5, 4, 3, 2, 5, 4, 3, 2}}, addedTokens)
	require.Empty(t, removedTokens)
	require.True(t, m.IsActiveStatelessResetToken(protocol.StatelessResetToken{5, 4, 3, 2, 5, 4, 3, 2}))

	addedTokens = addedTokens[:0]
	// asking for the connection for path 1 again returns the same connection ID
	connID, ok = m.GetConnIDForPath(1)
	require.True(t, ok)
	require.Equal(t, protocol.ParseConnectionID([]byte{4, 3, 2, 1}), connID)
	require.Empty(t, addedTokens)

	// if the connection ID is retired, the path will use another connection ID
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      3,
		RetirePriorTo:       2,
		ConnectionID:        protocol.ParseConnectionID([]byte{6, 5, 4, 3}),
		StatelessResetToken: protocol.StatelessResetToken{6, 5, 4, 3, 6, 5, 4, 3},
	}))
	require.Len(t, sendAndAckRetireFrames(m), 2)
	require.Equal(t, []protocol.StatelessResetToken{{4, 3, 2, 1, 4, 3, 2, 1}}, removedTokens)
	removedTokens = removedTokens[:0]

	require.Equal(t, protocol.ParseConnectionID([]byte{6, 5, 4, 3}), m.Get())
	require.Equal(t, []protocol.StatelessResetToken{{6, 5, 4, 3, 6, 5, 4, 3}}, addedTokens)
	require.Empty(t, removedTokens)
	addedTokens = addedTokens[:0]

	// the connection ID is not used for new paths
	_, ok = m.GetConnIDForPath(3)
	require.False(t, ok)

	// Manually retiring the connection ID does nothing.
	// Path 1 doesn't have a connection ID anymore.
	m.RetireConnIDForPath(1)
	require.Empty(t, sendAndAckRetireFrames(m))
	_, ok = m.GetConnIDForPath(1)
	require.False(t, ok)
	require.Empty(t, removedTokens)

	// only after a new connection ID is added, it will be used for path 1
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      4,
		ConnectionID:        protocol.ParseConnectionID([]byte{7, 6, 5, 4}),
		StatelessResetToken: protocol.StatelessResetToken{16, 15, 14, 13},
	}))
	connID, ok = m.GetConnIDForPath(1)
	require.True(t, ok)
	require.Equal(t, protocol.ParseConnectionID([]byte{7, 6, 5, 4}), connID)
	require.Equal(t, []protocol.StatelessResetToken{{16, 15, 14, 13}}, addedTokens)
	require.Empty(t, removedTokens)
	require.True(t, m.IsActiveStatelessResetToken(protocol.StatelessResetToken{16, 15, 14, 13}))

	// a RETIRE_CONNECTION_ID frame for path 1 is queued when retiring the connection ID
	m.RetireConnIDForPath(1)
	require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 4}}, sendAndAckRetireFrames(m))
	require.Equal(t, []protocol.StatelessResetToken{{16, 15, 14, 13}}, removedTokens)
	removedTokens = removedTokens[:0]
	require.False(t, m.IsActiveStatelessResetToken(protocol.StatelessResetToken{16, 15, 14, 13}))

	m.Close()
	require.Equal(t, []protocol.StatelessResetToken{
		{6, 5, 4, 3, 6, 5, 4, 3}, // currently active connection ID
		{5, 4, 3, 2, 5, 4, 3, 2}, // path 2
	}, removedTokens)
	m.RetireConnIDForPath(2)
	require.Empty(t, sendAndAckRetireFrames(m))
}

func TestConnIDManagerZeroLengthConnectionID(t *testing.T) {
	m := newConnIDManager(
		protocol.ConnectionID{},
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		nil,
	)
	require.Equal(t, protocol.ConnectionID{}, m.Get())
	for range 5 * protocol.PacketsPerConnectionID {
		m.SentPacket()
		require.Equal(t, protocol.ConnectionID{}, m.Get())
	}

	// for path probing, we don't need to change the connection ID
	for id := pathID(1); id < 10; id++ {
		connID, ok := m.GetConnIDForPath(id)
		require.True(t, ok)
		require.Equal(t, protocol.ConnectionID{}, connID)
	}
	// retiring a connection ID for a path is also a no-op
	for id := pathID(1); id < 20; id++ {
		m.RetireConnIDForPath(id)
	}

	require.ErrorIs(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      1,
		ConnectionID:        protocol.ConnectionID{},
		StatelessResetToken: protocol.StatelessResetToken{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1},
	}), &qerr.TransportError{ErrorCode: qerr.ProtocolViolation})
}

func TestConnIDManagerClose(t *testing.T) {
	var addedTokens, removedTokens []protocol.StatelessResetToken
	m := newConnIDManager(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		func(token protocol.StatelessResetToken) { addedTokens = append(addedTokens, token) },
		func(token protocol.StatelessResetToken) { removedTokens = append(removedTokens, token) },
		nil,
	)
	m.SetStatelessResetToken(protocol.StatelessResetToken{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1})
	require.Equal(t, []protocol.StatelessResetToken{{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}}, addedTokens)
	require.Empty(t, removedTokens)
	m.Close()
	require.Equal(t, []protocol.StatelessResetToken{{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}}, removedTokens)

	require.Panics(t, func() { m.Get() })
	require.Panics(t, func() { m.SetStatelessResetToken(protocol.StatelessResetToken{}) })
}

func BenchmarkConnIDManagerReordered(b *testing.B) {
	benchmarkConnIDManager(b, true)
}

func BenchmarkConnIDManagerInOrder(b *testing.B) {
	benchmarkConnIDManager(b, false)
}

func benchmarkConnIDManager(b *testing.B, reordered bool) {
	m := newConnIDManager(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		nil,
	)
	connIDs := make([]protocol.ConnectionID, 0, protocol.MaxActiveConnectionIDs)
	statelessResetTokens := make([]protocol.StatelessResetToken, 0, protocol.MaxActiveConnectionIDs)
	for range protocol.MaxActiveConnectionIDs {
		b := make([]byte, 8)
		rand.Read(b)
		connIDs = append(connIDs, protocol.ParseConnectionID(b))
		var statelessResetToken protocol.StatelessResetToken
		rand.Read(statelessResetToken[:])
		statelessResetTokens = append(statelessResetTokens, statelessResetToken)
	}

	// 1 -> 3
	// 2 -> 1
	// 3 -> 2
	// 4 -> 4
	offsets := []int{2, -1, -1, 0}

	b.ResetTimer()
	for i := range b.N {
		seq := i
		if reordered {
			seq += offsets[i%len(offsets)]
		}
		m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      uint64(seq),
			ConnectionID:        connIDs[i%len(connIDs)],
			StatelessResetToken: statelessResetTokens[i%len(statelessResetTokens)],
		})
		if i > protocol.MaxActiveConnectionIDs-2 {
			m.updateConnectionID()
		}
		for {
			f, ok := m.GetRetireConnectionIDFrame(protocol.MaxByteCount, protocol.Version1)
			if !ok {
				break
			}
			f.Handler.OnAcked(f.Frame)
		}
	}
}

func TestConnIDManagerCurrentDestConnIDAndCallback(t *testing.T) {
	initial := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	changed := protocol.ParseConnectionID([]byte{5, 6, 7, 8, 9, 10})
	retired := protocol.ParseConnectionID([]byte{11, 12, 13, 14, 15, 16, 17, 18})
	rotated := protocol.ParseConnectionID([]byte{21, 22})

	var observed []protocol.ConnectionID
	m := newConnIDManager(
		initial,
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		func(cid protocol.ConnectionID) { observed = append(observed, cid) },
	)

	cid, ok := m.currentDestConnID()
	require.True(t, ok)
	require.Equal(t, initial, cid)

	// Same initial CID does not fire callback.
	m.ChangeInitialConnID(initial)
	require.Empty(t, observed)

	m.ChangeInitialConnID(changed)
	require.Equal(t, []protocol.ConnectionID{changed}, observed)

	// Queue seq 1 and complete handshake; currentDestConnID must not rotate.
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      1,
		ConnectionID:        rotated,
		StatelessResetToken: protocol.StatelessResetToken{1},
	}))
	m.SetHandshakeComplete()
	cid, ok = m.currentDestConnID()
	require.True(t, ok)
	require.Equal(t, changed, cid)
	require.False(t, m.HasRetireConnectionIDFrame(), "currentDestConnID must not trigger rotation")

	// Get() rotates seq 0 -> seq 1 and fires callback.
	require.Equal(t, rotated, m.Get())
	require.Equal(t, []protocol.ConnectionID{changed, rotated}, observed)

	// RetirePriorTo rotates immediately and fires callback.
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      2,
		RetirePriorTo:       2,
		ConnectionID:        retired,
		StatelessResetToken: protocol.StatelessResetToken{2},
	}))
	require.Equal(t, []protocol.ConnectionID{changed, rotated, retired}, observed)

	// Multipath pathCIDs[0] missing or empty records return false.
	m.enablePathCIDs(nil)
	cid, ok = m.currentDestConnID()
	require.True(t, ok)
	require.Equal(t, retired, cid)

	clear(m.pathCIDs[0].records)
	_, ok = m.currentDestConnID()
	require.False(t, ok, "missing active path-0 record must return false")

	delete(m.pathCIDs, 0)
	_, ok = m.currentDestConnID()
	require.False(t, ok, "nil path-0 set must return false")

	// Closed manager returns false.
	m.Close()
	_, ok = m.currentDestConnID()
	require.False(t, ok, "closed manager must return false")
}

func TestConnIDManagerHasConnIDForPath(t *testing.T) {
	var addedTokens, removedTokens []protocol.StatelessResetToken
	m := newConnIDManager(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		func(token protocol.StatelessResetToken) { addedTokens = append(addedTokens, token) },
		func(token protocol.StatelessResetToken) { removedTokens = append(removedTokens, token) },
		nil,
	)

	// Empty spare queue reports unavailable.
	require.False(t, m.HasConnIDForPath(1))

	// Adding one spare makes HasConnIDForPath true without consuming the spare,
	// arming its reset token, queueing retirements, or advancing horizon.
	spareCID := protocol.ParseConnectionID([]byte{4, 3, 2, 1})
	spareToken := protocol.StatelessResetToken{4, 3, 2, 1}
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      1,
		ConnectionID:        spareCID,
		StatelessResetToken: spareToken,
	}))
	require.True(t, m.HasConnIDForPath(1))
	require.True(t, m.HasConnIDForPath(2))
	require.Empty(t, addedTokens, "availability check must not arm stateless reset token")
	require.Empty(t, removedTokens)
	require.False(t, m.HasRetireConnectionIDFrame())
	require.False(t, m.IsActiveStatelessResetToken(spareToken))
	require.Zero(t, m.horizon)

	// Committing the sole spare to path 1 keeps HasConnIDForPath true for path 1
	// and makes it false for another path.
	gotCID, ok := m.GetConnIDForPath(1)
	require.True(t, ok)
	require.Equal(t, spareCID, gotCID)
	require.True(t, m.HasConnIDForPath(1))
	require.False(t, m.HasConnIDForPath(2))

	// Zero-length destination CIDs are always available for probing.
	zero := newConnIDManager(
		protocol.ConnectionID{},
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		nil,
	)
	require.True(t, zero.HasConnIDForPath(1))

	// Private multipath disables legacy path probing availability.
	mp := newConnIDManager(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		nil,
	)
	require.NoError(t, mp.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      1,
		ConnectionID:        spareCID,
		StatelessResetToken: spareToken,
	}))
	mp.enablePathCIDs(nil)
	require.False(t, mp.HasConnIDForPath(1))

	// Closed manager panics, matching GetConnIDForPath.
	m.Close()
	require.Panics(t, func() { m.HasConnIDForPath(1) })
}

func TestConnIDManagerPeek(t *testing.T) {
	initial := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	seq1 := protocol.ParseConnectionID([]byte{5, 6, 7, 8, 9, 10, 11, 12}) // different length (8B vs 4B)
	seq2 := protocol.ParseConnectionID([]byte{0xaa, 0xbb})
	seq3 := protocol.ParseConnectionID([]byte{0xcc, 0xdd})

	var addedTokens, removedTokens []protocol.StatelessResetToken
	var activeChanges []protocol.ConnectionID
	m := newConnIDManager(
		initial,
		func(tok protocol.StatelessResetToken) { addedTokens = append(addedTokens, tok) },
		func(tok protocol.StatelessResetToken) { removedTokens = append(removedTokens, tok) },
		func(cid protocol.ConnectionID) { activeChanges = append(activeChanges, cid) },
	)

	// Before handshake completion, Peek returns the active CID without mutating state.
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      1,
		ConnectionID:        seq1,
		StatelessResetToken: protocol.StatelessResetToken{1},
	}))
	peeked, willRotate := m.Peek()
	require.Equal(t, initial, peeked)
	require.False(t, willRotate)
	require.Empty(t, addedTokens)
	require.False(t, m.HasRetireConnectionIDFrame())
	require.Empty(t, activeChanges)
	require.Equal(t, initial, m.Get())

	// After handshake completion with seq 0 active and 1 spare queued, Peek predicts seq 1
	// without consuming the spare, arming its reset token, queueing RETIRE_CONNECTION_ID,
	// or invoking onActiveConnIDChange.
	m.SetHandshakeComplete()
	peeked, willRotate = m.Peek()
	require.Equal(t, seq1, peeked)
	require.True(t, willRotate)
	peeked, willRotate = m.Peek()
	require.Equal(t, seq1, peeked, "repeated Peek calls must remain read-only")
	require.True(t, willRotate)
	require.Zero(t, m.activeSequenceNumber)
	require.Equal(t, initial, m.activeConnectionID)
	require.Len(t, m.queue, 1)
	require.Empty(t, addedTokens)
	require.Empty(t, removedTokens)
	require.False(t, m.HasRetireConnectionIDFrame())
	require.Empty(t, activeChanges)

	// Get commits the exact CID that Peek predicted.
	require.Equal(t, seq1, m.Get())
	require.EqualValues(t, 1, m.activeSequenceNumber)
	require.Equal(t, []protocol.StatelessResetToken{{1}}, addedTokens)
	require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 0}}, sendAndAckRetireFrames(m))
	require.Equal(t, []protocol.ConnectionID{seq1}, activeChanges)

	// Later packet-count rotation: queue enough spares (>= MaxActiveConnectionIDs/2)
	// and reach the packet threshold; Peek predicts seq 2 without rotating.
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      2,
		ConnectionID:        seq2,
		StatelessResetToken: protocol.StatelessResetToken{2},
	}))
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      3,
		ConnectionID:        seq3,
		StatelessResetToken: protocol.StatelessResetToken{3},
	}))
	peeked, willRotate = m.Peek()
	require.Equal(t, seq1, peeked, "packet threshold not yet reached")
	require.False(t, willRotate)
	m.packetsSinceLastChange = m.packetsPerConnectionID
	peeked, willRotate = m.Peek()
	require.Equal(t, seq2, peeked)
	require.True(t, willRotate)
	require.EqualValues(t, 1, m.activeSequenceNumber)
	require.Len(t, m.queue, 2)
	require.False(t, m.HasRetireConnectionIDFrame())
	require.Equal(t, seq2, m.Get())
	require.EqualValues(t, 2, m.activeSequenceNumber)

	// Zero-length destination CID stays empty without rotating.
	zero := newConnIDManager(
		protocol.ConnectionID{},
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		nil,
	)
	zero.SetHandshakeComplete()
	peeked, willRotate = zero.Peek()
	require.Equal(t, protocol.ConnectionID{}, peeked)
	require.False(t, willRotate)
	require.Equal(t, protocol.ConnectionID{}, zero.Get())

	// Private multipath pathCIDs returns path 0's active CID without rotating.
	mp := newConnIDManager(
		initial,
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		nil,
	)
	require.NoError(t, mp.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      1,
		ConnectionID:        seq1,
		StatelessResetToken: protocol.StatelessResetToken{1},
	}))
	mp.SetHandshakeComplete()
	mp.enablePathCIDs(nil)
	peeked, willRotate = mp.Peek()
	require.Equal(t, initial, peeked)
	require.False(t, willRotate)
	require.Equal(t, initial, mp.Get())

	// Closed manager panics, matching Get().
	m.Close()
	require.Panics(t, func() { _, _ = m.Peek() })
}

func TestConnIDManagerPromoteConnIDForPath(t *testing.T) {
	cid0 := protocol.ParseConnectionID([]byte{0xa0, 0xa0, 0xa0, 0xa0})
	cid1 := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
	cid2 := protocol.ParseConnectionID([]byte{0xc1, 0xc2, 0xc3, 0xc4})
	cid3 := protocol.ParseConnectionID([]byte{0xd1, 0xd2, 0xd3, 0xd4})
	tok1 := protocol.StatelessResetToken{1, 1, 1, 1}
	tok2 := protocol.StatelessResetToken{2, 2, 2, 2}
	tok3 := protocol.StatelessResetToken{3, 3, 3, 3}

	t.Run("transfers reserved candidate CID to active and retires seq-0 without reset token", func(t *testing.T) {
		var addedTokens, removedTokens, observed []any
		m := newConnIDManager(
			cid0,
			func(tok protocol.StatelessResetToken) { addedTokens = append(addedTokens, tok) },
			func(tok protocol.StatelessResetToken) { removedTokens = append(removedTokens, tok) },
			func(cid protocol.ConnectionID) { observed = append(observed, cid) },
		)
		m.SetHandshakeComplete()
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			ConnectionID:        cid1,
			StatelessResetToken: tok1,
		}))

		got, ok := m.GetConnIDForPath(1)
		require.True(t, ok)
		require.Equal(t, cid1, got)
		require.Equal(t, []any{tok1}, addedTokens)
		addedTokens = nil

		lease, ok := m.PromoteConnIDForPath(1, false)
		require.True(t, ok)
		require.Zero(t, lease)
		require.Equal(t, cid1, m.Get())
		require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 0}}, sendAndAckRetireFrames(m))
		require.Empty(t, addedTokens, "promoted reserved CID must not double-register its reset token")
		require.Empty(t, removedTokens, "seq-0 without reset token must not remove a zero token")
		require.Equal(t, []any{cid1}, observed)
		require.True(t, m.IsActiveStatelessResetToken(tok1))

		// Retiring path 1 after promotion must be a no-op because ownership transferred to active.
		m.RetireConnIDForPath(1)
		require.Empty(t, sendAndAckRetireFrames(m))
		require.Empty(t, removedTokens)
		require.True(t, m.IsActiveStatelessResetToken(tok1))

		// Close removes tok1 exactly once.
		m.Close()
		require.Equal(t, []any{tok1}, removedTokens)
	})

	t.Run("replaces retired candidate CID from spare queue or defers on exhaustion", func(t *testing.T) {
		var addedTokens, removedTokens []protocol.StatelessResetToken
		m := newConnIDManager(
			cid0,
			func(tok protocol.StatelessResetToken) { addedTokens = append(addedTokens, tok) },
			func(tok protocol.StatelessResetToken) { removedTokens = append(removedTokens, tok) },
			nil,
		)
		m.SetHandshakeComplete()
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			ConnectionID:        cid1,
			StatelessResetToken: tok1,
		}))
		// Rotate active from seq 0 -> seq 1.
		require.Equal(t, cid1, m.Get())
		sendAndAckRetireFrames(m)
		addedTokens, removedTokens = nil, nil

		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      2,
			ConnectionID:        cid2,
			StatelessResetToken: tok2,
		}))
		got, ok := m.GetConnIDForPath(7)
		require.True(t, ok)
		require.Equal(t, cid2, got)
		addedTokens = nil

		// Retire seq 1 and seq 2 with only seq 3 arriving -> seq 3 replaces active, queue becomes empty.
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      3,
			RetirePriorTo:       3,
			ConnectionID:        cid3,
			StatelessResetToken: tok3,
		}))
		require.Equal(t, cid3, m.Get())
		sendAndAckRetireFrames(m)
		addedTokens, removedTokens = nil, nil

		// Exhausted: promotion must return false without mutating active CID or emitting retirements.
		lease, ok := m.PromoteConnIDForPath(7, false)
		require.False(t, ok)
		require.Zero(t, lease)
		require.Equal(t, cid3, m.Get())
		require.Empty(t, sendAndAckRetireFrames(m))
		require.Empty(t, addedTokens)
		require.Empty(t, removedTokens)

		// Replenish queue with seq 4: promotion now succeeds using seq 4 and retires seq 3.
		cid4 := protocol.ParseConnectionID([]byte{0xe1, 0xe2, 0xe3, 0xe4})
		tok4 := protocol.StatelessResetToken{4, 4, 4, 4}
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      4,
			ConnectionID:        cid4,
			StatelessResetToken: tok4,
		}))
		lease, ok = m.PromoteConnIDForPath(7, false)
		require.True(t, ok)
		require.Zero(t, lease)
		require.Equal(t, cid4, m.Get())
		require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 3}}, sendAndAckRetireFrames(m))
		require.Equal(t, []protocol.StatelessResetToken{tok4}, addedTokens)
		require.Equal(t, []protocol.StatelessResetToken{tok3}, removedTokens)
		require.True(t, m.IsActiveStatelessResetToken(tok4))
		require.False(t, m.IsActiveStatelessResetToken(tok3))
	})

	t.Run("zero-length and multipath guards", func(t *testing.T) {
		zero := newConnIDManager(
			protocol.ConnectionID{},
			func(protocol.StatelessResetToken) {},
			func(protocol.StatelessResetToken) {},
			nil,
		)
		lease, ok := zero.PromoteConnIDForPath(1, true)
		require.True(t, ok)
		require.Zero(t, lease)
		require.Empty(t, sendAndAckRetireFrames(zero))
		require.Equal(t, protocol.ConnectionID{}, zero.Get())

		mp := newConnIDManager(
			cid0,
			func(protocol.StatelessResetToken) {},
			func(protocol.StatelessResetToken) {},
			nil,
		)
		require.NoError(t, mp.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: cid1, StatelessResetToken: tok1}))
		mp.enablePathCIDs(nil)
		lease, ok = mp.PromoteConnIDForPath(1, false)
		require.False(t, ok)
		require.Zero(t, lease)
	})
}

func TestConnIDManagerDisplacedLeaseAndDuplicates(t *testing.T) {
	cid0 := protocol.ParseConnectionID([]byte{0xa0, 0xa0, 0xa0, 0xa0})
	cid1 := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
	cid2 := protocol.ParseConnectionID([]byte{0xc1, 0xc2, 0xc3, 0xc4})
	cid3 := protocol.ParseConnectionID([]byte{0xd1, 0xd2, 0xd3, 0xd4})
	cid4 := protocol.ParseConnectionID([]byte{0xe1, 0xe2, 0xe3, 0xe4})
	tok1 := protocol.StatelessResetToken{1, 1, 1, 1}
	tok2 := protocol.StatelessResetToken{2, 2, 2, 2}
	tok3 := protocol.StatelessResetToken{3, 3, 3, 3}
	tok4 := protocol.StatelessResetToken{4, 4, 4, 4}

	t.Run("retains displaced active CID until retired and manages reset tokens", func(t *testing.T) {
		var addedTokens, removedTokens []protocol.StatelessResetToken
		m := newConnIDManager(
			cid0,
			func(tok protocol.StatelessResetToken) { addedTokens = append(addedTokens, tok) },
			func(tok protocol.StatelessResetToken) { removedTokens = append(removedTokens, tok) },
			nil,
		)
		m.SetHandshakeComplete()
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: cid1, StatelessResetToken: tok1}))
		require.Equal(t, cid1, m.Get())
		sendAndAckRetireFrames(m)
		addedTokens, removedTokens = nil, nil

		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: cid2, StatelessResetToken: tok2}))
		got, ok := m.GetConnIDForPath(1)
		require.True(t, ok)
		require.Equal(t, cid2, got)
		addedTokens = nil

		lease, ok := m.PromoteConnIDForPath(1, true)
		require.True(t, ok)
		require.NotZero(t, lease)
		require.Equal(t, cid2, m.Get())
		require.Empty(t, sendAndAckRetireFrames(m), "displaced CID must not retire before pending old-tuple responses drain")
		require.Empty(t, removedTokens)
		require.True(t, m.IsActiveStatelessResetToken(tok1), "displaced CID reset token must stay active while leased")
		require.True(t, m.IsActiveStatelessResetToken(tok2))

		// Duplicate NEW_CONNECTION_ID for displaced seq 1 must NOT spuriously retire seq 1.
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: cid1, StatelessResetToken: tok1}))
		require.Empty(t, sendAndAckRetireFrames(m))

		require.True(t, m.HasDisplacedConnID(lease))
		displacedCID, ok := m.GetDisplacedConnID(lease)
		require.True(t, ok)
		require.Equal(t, cid1, displacedCID)

		m.RetireDisplacedConnID(lease)
		require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 1}}, sendAndAckRetireFrames(m))
		require.Equal(t, []protocol.StatelessResetToken{tok1}, removedTokens)
		require.False(t, m.IsActiveStatelessResetToken(tok1))
		require.False(t, m.HasDisplacedConnID(lease))

		// Retiring again is a no-op.
		removedTokens = nil
		m.RetireDisplacedConnID(lease)
		require.Empty(t, sendAndAckRetireFrames(m))
		require.Empty(t, removedTokens)
	})

	t.Run("RetirePriorTo retires displaced lease, replaces from spare when available, or reports unavailable when exhausted", func(t *testing.T) {
		var addedTokens, removedTokens []protocol.StatelessResetToken
		m := newConnIDManager(
			cid0,
			func(tok protocol.StatelessResetToken) { addedTokens = append(addedTokens, tok) },
			func(tok protocol.StatelessResetToken) { removedTokens = append(removedTokens, tok) },
			nil,
		)
		m.SetHandshakeComplete()
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: cid1, StatelessResetToken: tok1}))
		require.Equal(t, cid1, m.Get())
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: cid2, StatelessResetToken: tok2}))
		_, ok := m.GetConnIDForPath(1)
		require.True(t, ok)

		lease, ok := m.PromoteConnIDForPath(1, true)
		require.True(t, ok)
		sendAndAckRetireFrames(m)
		addedTokens, removedTokens = nil, nil

		// Retire seq 1 while keeping seq 2 active and adding seq 3 to spare queue.
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      3,
			RetirePriorTo:       2,
			ConnectionID:        cid3,
			StatelessResetToken: tok3,
		}))
		require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 1}}, sendAndAckRetireFrames(m))
		require.Equal(t, []protocol.StatelessResetToken{tok1}, removedTokens)
		require.False(t, m.IsActiveStatelessResetToken(tok1))
		require.Equal(t, cid2, m.Get())

		// Read-only HasDisplacedConnID reports true without consuming seq 3.
		addedTokens, removedTokens = nil, nil
		require.True(t, m.HasDisplacedConnID(lease))
		require.Empty(t, addedTokens)
		require.False(t, m.IsActiveStatelessResetToken(tok3))

		// GetDisplacedConnID pops seq 3, then RetireDisplacedConnID retires seq 3 cleanly.
		got, ok := m.GetDisplacedConnID(lease)
		require.True(t, ok)
		require.Equal(t, cid3, got)
		require.Equal(t, []protocol.StatelessResetToken{tok3}, addedTokens)
		require.True(t, m.IsActiveStatelessResetToken(tok3))

		m.RetireDisplacedConnID(lease)
		require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 3}}, sendAndAckRetireFrames(m))
		require.Equal(t, []protocol.StatelessResetToken{tok3}, removedTokens)

		// Now promote again with seq 4, retain seq 2, then retire BOTH seq 2 and seq 4 with only seq 5 arriving (queue empty).
		cid5 := protocol.ParseConnectionID([]byte{0xf1, 0xf2, 0xf3, 0xf4})
		tok5 := protocol.StatelessResetToken{5, 5, 5, 5}
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 4, ConnectionID: cid4, StatelessResetToken: tok4}))
		_, ok = m.GetConnIDForPath(2)
		require.True(t, ok)
		lease2, ok := m.PromoteConnIDForPath(2, true)
		require.True(t, ok)
		sendAndAckRetireFrames(m)
		removedTokens = nil

		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      5,
			RetirePriorTo:       5,
			ConnectionID:        cid5,
			StatelessResetToken: tok5,
		}))
		require.Equal(t, cid5, m.Get())
		require.False(t, m.HasDisplacedConnID(lease2), "exhausted displaced lease must report unavailable")
		_, ok = m.GetDisplacedConnID(lease2)
		require.False(t, ok)
	})

	t.Run("Close removes displaced reset tokens and skips seq-0 without token", func(t *testing.T) {
		var removedTokens []protocol.StatelessResetToken
		m := newConnIDManager(
			cid0,
			func(protocol.StatelessResetToken) {},
			func(tok protocol.StatelessResetToken) { removedTokens = append(removedTokens, tok) },
			nil,
		)
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: cid1, StatelessResetToken: tok1}))
		_, ok := m.GetConnIDForPath(1)
		require.True(t, ok)
		lease0, ok := m.PromoteConnIDForPath(1, true)
		require.True(t, ok)
		require.NotZero(t, lease0)

		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: cid2, StatelessResetToken: tok2}))
		_, ok = m.GetConnIDForPath(2)
		require.True(t, ok)
		lease1, ok := m.PromoteConnIDForPath(2, true)
		require.True(t, ok)
		require.NotZero(t, lease1)

		m.Close()
		require.ElementsMatch(t, []protocol.StatelessResetToken{tok1, tok2}, removedTokens)
	})

	t.Run("duplicate NEW_CONNECTION_ID for lower-seq promoted active CID is not retired", func(t *testing.T) {
		m := newConnIDManager(
			cid0,
			func(protocol.StatelessResetToken) {},
			func(protocol.StatelessResetToken) {},
			nil,
		)
		m.SetHandshakeComplete()
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: cid1, StatelessResetToken: tok1}))
		require.Equal(t, cid1, m.Get())
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: cid2, StatelessResetToken: tok2}))
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 3, ConnectionID: cid3, StatelessResetToken: tok3}))

		// Candidate takes seq 2, then active rotates from seq 1 -> seq 3.
		got, ok := m.GetConnIDForPath(1)
		require.True(t, ok)
		require.Equal(t, cid2, got)
		m.updateConnectionID()
		require.Equal(t, cid3, m.Get())

		// Candidate (seq 2) promotes, retiring seq 3 (highestRetired = 3 while active = 2).
		_, ok = m.PromoteConnIDForPath(1, false)
		require.True(t, ok)
		require.Equal(t, cid2, m.Get())
		sendAndAckRetireFrames(m)

		// Duplicate NEW_CONNECTION_ID(seq=2) must NOT spuriously retire active seq 2.
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: cid2, StatelessResetToken: tok2}))
		require.Empty(t, sendAndAckRetireFrames(m))
		require.Equal(t, cid2, m.Get())

		// Duplicate NEW_CONNECTION_ID(seq=3) for the retired higher-seq CID must be
		// immediately retired and MUST NOT be re-queued or reused.
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 3, ConnectionID: cid3, StatelessResetToken: tok3}))
		require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 3}}, sendAndAckRetireFrames(m))
		require.False(t, m.HasConnIDForPath(99), "retired seq 3 must not re-enter spare queue")
	})

	t.Run("duplicate NEW_CONNECTION_ID after RetireDisplacedConnID of higher-seq CID is not re-queued", func(t *testing.T) {
		m := newConnIDManager(
			cid0,
			func(protocol.StatelessResetToken) {},
			func(protocol.StatelessResetToken) {},
			nil,
		)
		m.SetHandshakeComplete()
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: cid1, StatelessResetToken: tok1}))
		require.Equal(t, cid1, m.Get())
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: cid2, StatelessResetToken: tok2}))
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 3, ConnectionID: cid3, StatelessResetToken: tok3}))

		_, ok := m.GetConnIDForPath(1)
		require.True(t, ok)
		m.updateConnectionID() // active = seq 3, probing = seq 2
		lease, ok := m.PromoteConnIDForPath(1, true)
		require.True(t, ok)
		m.RetireDisplacedConnID(lease) // retires seq 3 while active = seq 2
		sendAndAckRetireFrames(m)

		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 3, ConnectionID: cid3, StatelessResetToken: tok3}))
		require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 3}}, sendAndAckRetireFrames(m))
		require.False(t, m.HasConnIDForPath(99), "retired displaced seq 3 must not re-enter spare queue")
	})

	t.Run("reordered unowned NEW_CONNECTION_ID does not partially retire displaced CID", func(t *testing.T) {
		m := newConnIDManager(
			cid0,
			func(protocol.StatelessResetToken) {},
			func(protocol.StatelessResetToken) {},
			nil,
		)
		m.SetHandshakeComplete()
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: cid1, StatelessResetToken: tok1}))
		_, ok := m.GetConnIDForPath(1)
		require.True(t, ok)
		// Promote seq 1 while retaining seq 0 in displaced lease.
		lease0, ok := m.PromoteConnIDForPath(1, true)
		require.True(t, ok)

		// Add seq 3 (skipping seq 2) and assign seq 3 to candidate 2 (highestProbingID = 3).
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 3, ConnectionID: cid3, StatelessResetToken: tok3}))
		_, ok = m.GetConnIDForPath(2)
		require.True(t, ok)
		sendAndAckRetireFrames(m)

		// Reordered unowned frame seq=2 with RetirePriorTo=2:
		// must retire displaced seq 0 and active seq 1, install seq 2 as active,
		// and keep seq 3 reserved for candidate 2.
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, RetirePriorTo: 2, ConnectionID: cid2, StatelessResetToken: tok2}))
		require.ElementsMatch(t, []wire.Frame{
			&wire.RetireConnectionIDFrame{SequenceNumber: 0},
			&wire.RetireConnectionIDFrame{SequenceNumber: 1},
		}, sendAndAckRetireFrames(m))
		require.False(t, m.HasDisplacedConnID(lease0), "displaced seq 0 must be retired by RetirePriorTo=2")
		require.Equal(t, cid2, m.Get(), "eligible seq 2 must become active")
		got, ok := m.GetConnIDForPath(2)
		require.True(t, ok)
		require.Equal(t, cid3, got, "candidate 2 reservation seq 3 must remain intact")
	})
}

func TestConnIDManagerRetirementHorizonAndLimits(t *testing.T) {
	mkCID := func(b byte) protocol.ConnectionID {
		return protocol.ParseConnectionID([]byte{b, b, b, b})
	}
	mkTok := func(b byte) protocol.StatelessResetToken {
		return protocol.StatelessResetToken{b, b, b, b}
	}

	t.Run("C-008: intermediate spare survives duplicate and obeys peer RetirePriorTo after higher displaced lease retires", func(t *testing.T) {
		for _, path := range []string{"duplicate-preserves-spare", "peer-threshold-retires-spare"} {
			t.Run(path, func(t *testing.T) {
				m := newConnIDManager(
					mkCID(0),
					func(protocol.StatelessResetToken) {},
					func(protocol.StatelessResetToken) {},
					nil,
				)
				m.SetHandshakeComplete()
				// Active becomes seq 1 (via promotion), then seq 4 (via promotion), while candidate 1 reserves seq 2.
				require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: mkCID(1), StatelessResetToken: mkTok(1)}))
				require.Equal(t, mkCID(1), m.Get())
				require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: mkCID(2), StatelessResetToken: mkTok(2)}))
				got2, ok := m.GetConnIDForPath(1)
				require.True(t, ok)
				require.Equal(t, mkCID(2), got2)

				// Skip seq 3; promote seq 4 to active via candidate 2, retiring seq 1.
				require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 4, ConnectionID: mkCID(4), StatelessResetToken: mkTok(4)}))
				got4, ok := m.GetConnIDForPath(2)
				require.True(t, ok)
				require.Equal(t, mkCID(4), got4)
				_, ok = m.PromoteConnIDForPath(2, false)
				require.True(t, ok)
				require.Equal(t, mkCID(4), m.Get())

				// Promote lower-seq candidate 1 (seq 2) while retaining seq 4 in a displaced lease.
				lease4, ok := m.PromoteConnIDForPath(1, true)
				require.True(t, ok)
				require.Equal(t, mkCID(2), m.Get())

				// Delayed intermediate seq 3 arrives and enters the spare queue while seq 4 is still live in displaced.
				require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 3, ConnectionID: mkCID(3), StatelessResetToken: mkTok(3)}))
				require.True(t, m.HasConnIDForPath(9))

				// Releasing displaced seq 4 advances local horizon past seq 3, while peerRetirePriorTo is still 0.
				m.RetireDisplacedConnID(lease4)
				sendAndAckRetireFrames(m)

				if path == "duplicate-preserves-spare" {
					// Duplicate NEW_CONNECTION_ID(seq=3) must NOT retire seq 3 while it remains live in queue,
					// and conflict detection must still apply.
					require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 3, ConnectionID: mkCID(3), StatelessResetToken: mkTok(3)}))
					require.Empty(t, sendAndAckRetireFrames(m), "duplicate of live queued spare must not queue RETIRE_CONNECTION_ID")
					require.Error(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 3, ConnectionID: mkCID(99), StatelessResetToken: mkTok(3)}))

					// Allocation still yields unretired seq 3.
					got3, ok := m.GetConnIDForPath(9)
					require.True(t, ok)
					require.Equal(t, mkCID(3), got3)
					// Retired seq 4 cannot be re-admitted.
					require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 4, ConnectionID: mkCID(4), StatelessResetToken: mkTok(4)}))
					require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 4}}, sendAndAckRetireFrames(m))
					require.False(t, m.HasConnIDForPath(10))
				} else {
					// Peer RetirePriorTo=4 must retire seq 3 from queue even though local horizon is already 5.
					require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 5, RetirePriorTo: 4, ConnectionID: mkCID(5), StatelessResetToken: mkTok(5)}))
					retired := sendAndAckRetireFrames(m)
					require.Contains(t, retired, &wire.RetireConnectionIDFrame{SequenceNumber: 3})
					require.Contains(t, retired, &wire.RetireConnectionIDFrame{SequenceNumber: 2})
					// Active rotated to seq 5 and queue is now empty (retired seq 3 must never be allocated).
					require.Equal(t, mkCID(5), m.Get())
					require.False(t, m.HasConnIDForPath(9), "retired seq 3 must not remain allocatable")
				}
			})
		}
	})

	t.Run("C-006: live CID limit counts active, queued, probing, and displaced CIDs", func(t *testing.T) {
		m := newConnIDManager(
			mkCID(0),
			func(protocol.StatelessResetToken) {},
			func(protocol.StatelessResetToken) {},
			nil,
		)
		m.SetHandshakeComplete()
		// Add seq 1 -> reserve candidate 1 -> promote with displaced lease holding seq 0.
		// Live = 2 (active seq 1, displaced seq 0).
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: mkCID(1), StatelessResetToken: mkTok(1)}))
		_, ok := m.GetConnIDForPath(1)
		require.True(t, ok)
		lease0, ok := m.PromoteConnIDForPath(1, true)
		require.True(t, ok)
		require.NotZero(t, lease0)

		// Add seq 2 (probing candidate 2) and seq 3 (queued): total live = 4 (at MaxActiveConnectionIDs).
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: mkCID(2), StatelessResetToken: mkTok(2)}))
		_, ok = m.GetConnIDForPath(2)
		require.True(t, ok)
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 3, ConnectionID: mkCID(3), StatelessResetToken: mkTok(3)}))

		// Retirement + replacement at limit 4 succeeds: RetirePriorTo=1 retires displaced seq 0, seq 4 enters -> live = 4.
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 4, RetirePriorTo: 1, ConnectionID: mkCID(4), StatelessResetToken: mkTok(4)}))
		require.Contains(t, sendAndAckRetireFrames(m), &wire.RetireConnectionIDFrame{SequenceNumber: 0})

		// 5th live CID exceeds MaxActiveConnectionIDs -> ConnectionIDLimitError.
		err := m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 5, ConnectionID: mkCID(5), StatelessResetToken: mkTok(5)})
		require.Equal(t, &qerr.TransportError{ErrorCode: qerr.ConnectionIDLimitError}, err)
	})

	t.Run("C-015: peer withdrawal marks active CID ineligible until spare or candidate promotion restores it", func(t *testing.T) {
		var addedTokens, removedTokens []protocol.StatelessResetToken
		m := newConnIDManager(
			mkCID(0),
			func(tok protocol.StatelessResetToken) { addedTokens = append(addedTokens, tok) },
			func(tok protocol.StatelessResetToken) { removedTokens = append(removedTokens, tok) },
			nil,
		)
		m.SetHandshakeComplete()
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: mkCID(1), StatelessResetToken: mkTok(1)}))
		require.Equal(t, mkCID(1), m.Get())
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: mkCID(2), StatelessResetToken: mkTok(2)}))
		got2, ok := m.GetConnIDForPath(1)
		require.True(t, ok)
		require.Equal(t, mkCID(2), got2)
		sendAndAckRetireFrames(m)
		addedTokens, removedTokens = nil, nil

		// Peer re-advertises owned candidate seq 2 with RetirePriorTo=2 while queue is empty:
		// active seq 1 is retired and becomes ineligible; candidate seq 2 stays reserved.
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, RetirePriorTo: 2, ConnectionID: mkCID(2), StatelessResetToken: mkTok(2)}))
		require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 1}}, sendAndAckRetireFrames(m))
		require.Equal(t, []protocol.StatelessResetToken{mkTok(1)}, removedTokens)
		require.False(t, m.IsActiveStatelessResetToken(mkTok(1)))
		_, ok = m.currentDestConnID()
		require.False(t, ok, "withdrawn active CID must report unavailable via currentDestConnID")
		got2, ok = m.GetConnIDForPath(1)
		require.True(t, ok)
		require.Equal(t, mkCID(2), got2, "candidate reservation must stay intact during active withdrawal")

		// Later frame with smaller RetirePriorTo=0 carrying seq 1 (below remembered peerRetirePriorTo=2) is declined;
		// frame with smaller RetirePriorTo=0 carrying eligible seq 3 restores active CID.
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, RetirePriorTo: 0, ConnectionID: mkCID(1), StatelessResetToken: mkTok(1)}))
		require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 1}}, sendAndAckRetireFrames(m))
		_, ok = m.currentDestConnID()
		require.False(t, ok)

		addedTokens, removedTokens = nil, nil
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 3, RetirePriorTo: 0, ConnectionID: mkCID(3), StatelessResetToken: mkTok(3)}))
		require.Empty(t, sendAndAckRetireFrames(m), "already-retired active seq 1 must not be retired a second time")
		require.Equal(t, []protocol.StatelessResetToken{mkTok(3)}, addedTokens)
		require.Empty(t, removedTokens)
		cid, ok := m.currentDestConnID()
		require.True(t, ok)
		require.Equal(t, mkCID(3), cid)
	})

	t.Run("C-015: candidate promotion during active withdrawal restores active without displaced lease or double retire", func(t *testing.T) {
		var removedTokens []protocol.StatelessResetToken
		m := newConnIDManager(
			mkCID(0),
			func(protocol.StatelessResetToken) {},
			func(tok protocol.StatelessResetToken) { removedTokens = append(removedTokens, tok) },
			nil,
		)
		m.SetHandshakeComplete()
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: mkCID(1), StatelessResetToken: mkTok(1)}))
		require.Equal(t, mkCID(1), m.Get())
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: mkCID(2), StatelessResetToken: mkTok(2)}))
		_, ok := m.GetConnIDForPath(1)
		require.True(t, ok)
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, RetirePriorTo: 2, ConnectionID: mkCID(2), StatelessResetToken: mkTok(2)}))
		_, ok = m.currentDestConnID()
		require.False(t, ok)
		sendAndAckRetireFrames(m)
		removedTokens = nil

		lease, ok := m.PromoteConnIDForPath(1, true)
		require.True(t, ok)
		require.Zero(t, lease, "withdrawn active CID must not produce a displaced lease")
		require.Empty(t, sendAndAckRetireFrames(m), "withdrawn active CID must not be retired twice")
		require.Empty(t, removedTokens)
		cid, ok := m.currentDestConnID()
		require.True(t, ok)
		require.Equal(t, mkCID(2), cid)
	})

	t.Run("C-007: concurrent RetireConnIDForPath and Get rotation is race-free", func(t *testing.T) {
		m := newConnIDManager(
			mkCID(0),
			func(protocol.StatelessResetToken) {},
			func(protocol.StatelessResetToken) {},
			nil,
		)
		m.SetHandshakeComplete()
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: mkCID(1), StatelessResetToken: mkTok(1)}))
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: mkCID(2), StatelessResetToken: mkTok(2)}))
		_, ok := m.GetConnIDForPath(1)
		require.True(t, ok)

		start := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			<-start
			m.RetireConnIDForPath(1)
		}()
		close(start)
		_ = m.Get() // rotates seq 0 -> seq 2 concurrently with RetireConnIDForPath(1)
		<-done
		var got []uint64
		for _, f := range sendAndAckRetireFrames(m) {
			got = append(got, f.(*wire.RetireConnectionIDFrame).SequenceNumber)
		}
		require.ElementsMatch(t, []uint64{0, 1}, got)
	})

	t.Run("delayed never-seen sequence below candidate reservation is admitted as spare", func(t *testing.T) {
		m := newConnIDManager(
			mkCID(0),
			func(protocol.StatelessResetToken) {},
			func(protocol.StatelessResetToken) {},
			nil,
		)
		m.SetHandshakeComplete()
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: mkCID(1), StatelessResetToken: mkTok(1)}))
		require.Equal(t, mkCID(1), m.Get())
		sendAndAckRetireFrames(m)

		// Skip seq 2, reserve seq 3 for candidate 1 (reserving does not advance horizon).
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 3, ConnectionID: mkCID(3), StatelessResetToken: mkTok(3)}))
		got3, ok := m.GetConnIDForPath(1)
		require.True(t, ok)
		require.Equal(t, mkCID(3), got3)

		// Delayed never-seen seq 2 arrives (>= horizon=1): deliberately admitted as a spare.
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: mkCID(2), StatelessResetToken: mkTok(2)}))
		require.Empty(t, sendAndAckRetireFrames(m))
		got2, ok := m.GetConnIDForPath(2)
		require.True(t, ok)
		require.Equal(t, mkCID(2), got2)
	})

	t.Run("C-002: CID and reset-token conflicts return ProtocolViolation across all four live holders", func(t *testing.T) {
		m := newConnIDManager(
			mkCID(0),
			func(protocol.StatelessResetToken) {},
			func(protocol.StatelessResetToken) {},
			nil,
		)
		m.SetHandshakeComplete()
		// Install seq 1 with a known token and rotate active to seq 1.
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: mkCID(1), StatelessResetToken: mkTok(1)}))
		require.Equal(t, mkCID(1), m.Get())
		// Add seq 2 (will become displaced), seq 3 (will become active), seq 4 (probing), seq 5 (queued spare).
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: mkCID(2), StatelessResetToken: mkTok(2)}))
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 3, ConnectionID: mkCID(3), StatelessResetToken: mkTok(3)}))
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: 4, ConnectionID: mkCID(4), StatelessResetToken: mkTok(4)}))
		// Promote path 1 (gets seq 2 -> active=seq 2, displaced=seq 1); reserve path 2 (gets seq 3); leave seq 4 in spare queue.
		_, ok := m.GetConnIDForPath(1)
		require.True(t, ok)
		lease, promoted := m.PromoteConnIDForPath(1, true)
		require.True(t, promoted)
		require.NotZero(t, lease)
		_, ok = m.GetConnIDForPath(2)
		require.True(t, ok)
		// Holders now: displaced=seq 1, active=seq 2 (known token mkTok(2)), probing=seq 3, queued spare=seq 4.
		holders := []struct {
			name string
			seq  uint64
		}{
			{name: "displaced", seq: 1},
			{name: "active", seq: 2},
			{name: "probing", seq: 3},
			{name: "queued-spare", seq: 4},
		}
		for _, h := range holders {
			errCID := m.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      h.seq,
				ConnectionID:        mkCID(99),
				StatelessResetToken: mkTok(byte(h.seq)),
			})
			var terr *qerr.TransportError
			require.ErrorAs(t, errCID, &terr, "%s CID mismatch must return TransportError", h.name)
			require.Equal(t, qerr.ProtocolViolation, terr.ErrorCode, "%s CID mismatch must be ProtocolViolation", h.name)
			require.Contains(t, terr.ErrorMessage, "conflicting connection IDs")

			errTok := m.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      h.seq,
				ConnectionID:        mkCID(byte(h.seq)),
				StatelessResetToken: mkTok(99),
			})
			terr = nil
			require.ErrorAs(t, errTok, &terr, "%s token mismatch must return TransportError", h.name)
			require.Equal(t, qerr.ProtocolViolation, terr.ErrorCode, "%s token mismatch must be ProtocolViolation", h.name)
			require.Contains(t, terr.ErrorMessage, "conflicting stateless reset tokens")
		}
	})
}

func TestConnIDManagerRetireConnectionIDFrames(t *testing.T) {
	// RFC 9000, Section 5.1.2 recommends allowing at least twice the active_connection_id_limit.
	require.Equal(t, 32, maxRetiredConnIDs)
	require.GreaterOrEqual(t, maxRetiredConnIDs, 2*protocol.MaxActiveConnectionIDs)

	m := newConnIDManager(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		nil,
	)
	// Every NEW_CONNECTION_ID frame retires the previous connection ID.
	add := func(seq uint64) error {
		return m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber: seq,
			RetirePriorTo:  seq,
			ConnectionID:   protocol.ParseConnectionID([]byte{1, 2, 3, byte(seq)}),
		})
	}
	require.NoError(t, add(1))
	require.NoError(t, add(2))
	// A retransmitted connection ID is deduplicated while queued or in flight.
	require.NoError(t, add(1)) // queued
	f0, ok := m.GetRetireConnectionIDFrame(protocol.MaxByteCount, protocol.Version1)
	require.True(t, ok)
	f1, ok := m.GetRetireConnectionIDFrame(protocol.MaxByteCount, protocol.Version1)
	require.True(t, ok)
	require.NoError(t, add(1)) // in flight
	require.False(t, m.HasRetireConnectionIDFrame())
	require.Equal(t, &wire.RetireConnectionIDFrame{SequenceNumber: 0}, f0.Frame)
	require.Equal(t, &wire.RetireConnectionIDFrame{SequenceNumber: 1}, f1.Frame)

	// A lost frame is sent again; an acknowledged frame is removed and frees capacity.
	f0.Handler.OnLost(f0.Frame)
	f1.Handler.OnAcked(f1.Frame)
	require.True(t, m.HasRetireConnectionIDFrame())
	f0Again, ok := m.GetRetireConnectionIDFrame(protocol.MaxByteCount, protocol.Version1)
	require.True(t, ok)
	require.Equal(t, f0.Frame, f0Again.Frame)
	require.False(t, m.HasRetireConnectionIDFrame())

	// Once acknowledged, a later retransmission of seq 1 queues a fresh RETIRE_CONNECTION_ID.
	require.NoError(t, add(1))
	f1Again, ok := m.GetRetireConnectionIDFrame(protocol.MaxByteCount, protocol.Version1)
	require.True(t, ok)
	require.Equal(t, f1.Frame, f1Again.Frame)
	f1Again.Handler.OnAcked(f1Again.Frame)

	// Retire connection IDs up to the limit, sending half of the frames without acknowledging any.
	// Currently seq 0 is in flight (count = 1); adding seq 3..maxRetiredConnIDs+1 retires seq 2..maxRetiredConnIDs (total = maxRetiredConnIDs).
	inFlight := []ackhandler.Frame{f0Again}
	for seq := uint64(3); seq < maxRetiredConnIDs+2; seq++ {
		require.NoError(t, add(seq))
		if seq%2 == 0 {
			f, ok := m.GetRetireConnectionIDFrame(protocol.MaxByteCount, protocol.Version1)
			require.True(t, ok)
			inFlight = append(inFlight, f)
		}
	}
	err := add(maxRetiredConnIDs + 2)
	var terr *qerr.TransportError
	require.ErrorAs(t, err, &terr)
	require.Equal(t, qerr.ConnectionIDLimitError, terr.ErrorCode)
	require.Equal(t, "too many unacknowledged RETIRE_CONNECTION_ID frames", terr.ErrorMessage)

	// Acknowledging two in-flight frames brings the unacked count below the limit so a new retirement succeeds.
	inFlight[0].Handler.OnAcked(inFlight[0].Frame)
	inFlight[1].Handler.OnAcked(inFlight[1].Frame)
	require.NoError(t, add(maxRetiredConnIDs+3))
}

func TestConnIDManagerLocalRotationAllowsDuplicateNewConnID(t *testing.T) {
	m := newConnIDManager(
		protocol.ParseConnectionID([]byte{0, 0, 0, 0}),
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		nil,
	)
	m.SetHandshakeComplete()

	makeFrame := func(seq, retirePriorTo uint64) *wire.NewConnectionIDFrame {
		return &wire.NewConnectionIDFrame{
			SequenceNumber:      seq,
			RetirePriorTo:       retirePriorTo,
			ConnectionID:        protocol.ParseConnectionID([]byte{byte(seq), byte(seq >> 8), 1, 2}),
			StatelessResetToken: protocol.StatelessResetToken{byte(seq), byte(seq >> 8)},
		}
	}

	// Fill unacknowledged RETIRE_CONNECTION_ID frames up to maxRetiredConnIDs (32),
	// leaving seq 32 active and seq 33, 34 queued as live spares.
	for seq := uint64(1); seq <= maxRetiredConnIDs; seq++ {
		require.NoError(t, m.Add(makeFrame(seq, seq)))
	}
	require.NoError(t, m.Add(makeFrame(maxRetiredConnIDs+1, maxRetiredConnIDs)))
	require.NoError(t, m.Add(makeFrame(maxRetiredConnIDs+2, maxRetiredConnIDs)))

	// Local rotation retires active seq 32, pushing unacked count to maxRetiredConnIDs+1 (33).
	m.packetsSinceLastChange = m.packetsPerConnectionID
	require.Equal(t, makeFrame(maxRetiredConnIDs+1, maxRetiredConnIDs).ConnectionID, m.Get())
	require.Equal(t, maxRetiredConnIDs+1, len(m.retireQueue)+len(m.retireInFlight))

	// Valid duplicate NEW_CONNECTION_ID frames for live or already-queued retired CIDs must not fail.
	require.NoError(t, m.Add(makeFrame(maxRetiredConnIDs+1, maxRetiredConnIDs)))
	require.NoError(t, m.Add(makeFrame(maxRetiredConnIDs+2, maxRetiredConnIDs)))
	require.NoError(t, m.Add(makeFrame(maxRetiredConnIDs, maxRetiredConnIDs)))

	// A brand-new NEW_CONNECTION_ID while already over the limit must fail with ConnectionIDLimitError.
	err := m.Add(makeFrame(maxRetiredConnIDs+3, maxRetiredConnIDs))
	var terr *qerr.TransportError
	require.ErrorAs(t, err, &terr)
	require.Equal(t, qerr.ConnectionIDLimitError, terr.ErrorCode)
	require.Equal(t, "too many unacknowledged RETIRE_CONNECTION_ID frames", terr.ErrorMessage)
}

func TestConnIDManagerConcurrentRetireAndFramer(t *testing.T) {
	t.Run("synchronized pathMx contention", func(t *testing.T) {
		enteredRemove := make(chan struct{})
		releaseRemove := make(chan struct{})
		m := newConnIDManager(
			protocol.ParseConnectionID([]byte{0, 0, 0, 0}),
			func(protocol.StatelessResetToken) {},
			func(protocol.StatelessResetToken) {
				close(enteredRemove)
				<-releaseRemove
			},
			nil,
		)
		m.SetHandshakeComplete()
		fr := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), m)

		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			ConnectionID:        protocol.ParseConnectionID([]byte{1, 1, 2, 3}),
			StatelessResetToken: protocol.StatelessResetToken{1},
		}))
		_, ok := m.GetConnIDForPath(pathID(1))
		require.True(t, ok)

		retireDone := make(chan struct{})
		go func() {
			defer close(retireDone)
			m.RetireConnIDForPath(pathID(1))
		}()
		<-enteredRemove

		// Readiness is already published via hasRetireFrames while pathMx is still held.
		require.True(t, m.HasRetireConnectionIDFrame())
		require.True(t, fr.HasData())

		packDone := make(chan []ackhandler.Frame, 1)
		go func() {
			frames, _ := fr.AppendControlFrames(nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
			packDone <- frames
		}()
		// Wait deterministically until AppendControlFrames acquires controlFrameMutex
		// and blocks on connIDManager.pathMx inside GetRetireConnectionIDFrame.
		for fr.controlFrameMutex.TryLock() {
			fr.controlFrameMutex.Unlock()
			runtime.Gosched()
		}
		select {
		case <-packDone:
			t.Fatal("AppendControlFrames must wait while RetireConnIDForPath holds pathMx")
		default:
		}

		close(releaseRemove)
		<-retireDone
		frames := <-packDone
		require.Len(t, frames, 1)
		require.Equal(t, &wire.RetireConnectionIDFrame{SequenceNumber: 1}, frames[0].Frame)
		require.False(t, fr.HasData())

		// Loss re-arms readiness; subsequent drain + ACK clears in-flight state cleanly.
		frames[0].Handler.OnLost(frames[0].Frame)
		require.True(t, fr.HasData())
		retransmitted, _ := fr.AppendControlFrames(nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
		require.Len(t, retransmitted, 1)
		require.Equal(t, &wire.RetireConnectionIDFrame{SequenceNumber: 1}, retransmitted[0].Frame)
		retransmitted[0].Handler.OnAcked(retransmitted[0].Frame)
		require.False(t, fr.HasData())
		require.False(t, m.HasRetireConnectionIDFrame())
		require.Empty(t, m.retireInFlight)
	})

	t.Run("multi-goroutine path close and framer drain", func(t *testing.T) {
		m := newConnIDManager(
			protocol.ParseConnectionID([]byte{0, 0, 0, 0}),
			func(protocol.StatelessResetToken) {},
			func(protocol.StatelessResetToken) {},
			nil,
		)
		m.SetHandshakeComplete()
		fr := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), m)

		// Allocate three path-probing CIDs (seq 1, 2, 3) plus active seq 0.
		for seq := uint64(1); seq <= 3; seq++ {
			require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      seq,
				ConnectionID:        protocol.ParseConnectionID([]byte{byte(seq), 1, 2, 3}),
				StatelessResetToken: protocol.StatelessResetToken{byte(seq)},
			}))
			_, ok := m.GetConnIDForPath(pathID(seq))
			require.True(t, ok)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		// Simulate concurrent Path.Close() calls from application goroutines retiring path CIDs 1..3.
		for id := pathID(1); id <= 3; id++ {
			wg.Add(1)
			go func(id pathID) {
				defer wg.Done()
				<-start
				m.RetireConnIDForPath(id)
			}(id)
		}

		// Concurrently drive framer HasData / AppendControlFrames and loss/ack callbacks on the connection goroutine.
		close(start)
		acked := make(map[uint64]int)
		retransmitted := make(map[uint64]bool)
		drain := func() {
			for fr.HasData() {
				frames, _ := fr.AppendControlFrames(nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
				for _, f := range frames {
					rc := f.Frame.(*wire.RetireConnectionIDFrame)
					if !retransmitted[rc.SequenceNumber] {
						retransmitted[rc.SequenceNumber] = true
						f.Handler.OnLost(f.Frame)
						continue
					}
					f.Handler.OnAcked(f.Frame)
					acked[rc.SequenceNumber]++
				}
			}
		}
		drain()
		wg.Wait()
		drain()

		require.Equal(t, map[uint64]int{1: 1, 2: 1, 3: 1}, acked)
		require.False(t, fr.HasData())
		require.False(t, m.HasRetireConnectionIDFrame())
	})
}

func TestConnIDManagerRetirementGenerations(t *testing.T) {
	m := newConnIDManager(protocol.ParseConnectionID([]byte{1}), func(protocol.StatelessResetToken) {}, func(protocol.StatelessResetToken) {}, nil)
	add := func(seq uint64) {
		t.Helper()
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: seq, RetirePriorTo: seq, ConnectionID: protocol.ParseConnectionID([]byte{byte(seq + 1)})}))
	}
	next := func() ackhandler.Frame {
		t.Helper()
		f, ok := m.GetRetireConnectionIDFrame(protocol.MaxByteCount, protocol.Version1)
		require.True(t, ok)
		return f
	}
	add(1)
	first := next()
	first.Handler.OnLost(first.Frame)
	add(2)
	first.Handler.OnAcked(first.Frame)
	require.True(t, m.HasRetireConnectionIDFrame())
	old := next()
	require.Equal(t, &wire.RetireConnectionIDFrame{SequenceNumber: 1}, old.Frame)
	require.False(t, m.HasRetireConnectionIDFrame())
	old.Handler.OnLost(old.Frame)
	retry := next()
	old.Handler.OnLost(old.Frame)
	require.False(t, m.HasRetireConnectionIDFrame(), "only the current transmission may requeue")
	old.Handler.OnAcked(old.Frame)
	add(1)
	retry.Handler.OnAcked(retry.Frame)
	fresh := next()
	require.Equal(t, old.Frame, fresh.Frame)
	retry.Handler.OnLost(retry.Frame)
	old.Handler.OnAcked(old.Frame)
	require.False(t, m.HasRetireConnectionIDFrame())
	fresh.Handler.OnLost(fresh.Frame)
	require.True(t, m.HasRetireConnectionIDFrame())
	fresh.Handler.OnAcked(fresh.Frame)
	require.False(t, m.HasRetireConnectionIDFrame())
	require.Empty(t, sendAndAckRetireFrames(m))
}

func TestConnIDManagerPermits(t *testing.T) {
	cid := func(b byte) protocol.ConnectionID { return protocol.ParseConnectionID([]byte{b, b, b, b}) }
	noToken := func(protocol.StatelessResetToken) {}
	add := func(t *testing.T, m *connIDManager, seq, retirePriorTo uint64) {
		t.Helper()
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: seq, RetirePriorTo: retirePriorTo, ConnectionID: cid(byte(seq))}))
	}

	t.Run("each holder follows its own sequence number", func(t *testing.T) {
		m := newConnIDManager(cid(0), noToken, noToken, nil)
		initial := m.activePermit()
		m.SetHandshakeComplete()
		add(t, m, 1, 0)
		require.Equal(t, cid(1), m.Get())
		add(t, m, 2, 0)
		_, ok := m.GetConnIDForPath(1)
		require.True(t, ok)
		lease, ok := m.PromoteConnIDForPath(1, true) // displaces 1 and activates 2
		require.True(t, ok)
		require.NotZero(t, lease)
		add(t, m, 3, 0)
		reserved, ok := m.GetConnIDForPath(2)
		require.True(t, ok)
		require.Equal(t, cid(3), reserved)

		displaced, active, candidate := m.permitForDisplaced(lease), m.activePermit(), m.permitForPath(2)
		valid := func() [4]bool {
			return [4]bool{initial.valid(), displaced.valid(), active.valid(), candidate.valid()}
		}
		require.Equal(t, [4]bool{true, true, true, true}, valid(), "local rotation revokes nothing")
		add(t, m, 4, 1)
		require.Equal(t, [4]bool{false, true, true, true}, valid())
		add(t, m, 5, 2)
		require.Equal(t, [4]bool{false, false, true, true}, valid())
		require.False(t, m.permitForDisplaced(lease).valid(), "an ID that is no longer held counts as the oldest")
		add(t, m, 6, 3)
		require.Equal(t, [4]bool{false, false, false, true}, valid())
	})

	t.Run("multipath permits follow their own path", func(t *testing.T) {
		m := newConnIDManager(cid(0), noToken, noToken, nil)
		m.enablePathCIDs(func(wire.Frame) {})
		addPath := func(seq, retirePriorTo uint64) {
			require.NoError(t, m.addPathCID(&wire.PathNewConnectionIDFrame{PathID: 1, SequenceNumber: seq, RetirePriorTo: retirePriorTo, ConnectionID: cid(byte(seq))}, 0))
		}
		addPath(1, 0)
		addPath(2, 0)
		_, zero, ok := m.pathDestination(0, false)
		require.True(t, ok)
		_, current, ok := m.pathDestination(1, false)
		require.True(t, ok)
		_, spare, ok := m.pathDestination(1, true)
		require.True(t, ok)
		addPath(3, 2)
		require.Equal(t, [3]bool{true, false, true}, [3]bool{zero.valid(), current.valid(), spare.valid()})
	})

	// A server's preferred address can repeat its first ID, which then has two sequence
	// numbers on path zero.
	t.Run("multipath holders of an ID issued twice follow their own sequence number", func(t *testing.T) {
		m := newConnIDManager(cid(0), noToken, noToken, nil)
		require.NoError(t, m.AddFromPreferredAddress(cid(0), protocol.StatelessResetToken{1}))
		m.enablePathCIDs(func(wire.Frame) {})
		add := func(seq, retirePriorTo uint64) {
			require.NoError(t, m.addPathCID(&wire.PathNewConnectionIDFrame{SequenceNumber: seq, RetirePriorTo: retirePriorTo, ConnectionID: cid(byte(seq))}, 0))
		}
		connID, current, ok := m.pathDestination(0, false)
		require.True(t, ok)
		require.Equal(t, cid(0), connID)
		connID, spare, ok := m.pathDestination(0, true)
		require.True(t, ok)
		require.Equal(t, cid(0), connID)
		requireLive := func(want [2]bool) {
			t.Helper()
			require.Equal(t, want, [2]bool{current.valid(), spare.valid()})
			require.Equal(t, want, [2]bool{m.pathDestinationUsable(0, current), m.pathDestinationUsable(0, spare)})
		}
		requireLive([2]bool{true, true})
		add(2, 1)
		requireLive([2]bool{false, true})
		add(3, 2)
		requireLive([2]bool{false, false})
	})

	// A peer must not reissue an ID under another sequence number, but the manager accepts it.
	t.Run("a reserved ID outlives an active ID with the same bytes", func(t *testing.T) {
		m := newConnIDManager(cid(0), noToken, noToken, nil)
		m.SetHandshakeComplete()
		reissue := func(seq, retirePriorTo uint64) {
			require.NoError(t, m.Add(&wire.NewConnectionIDFrame{SequenceNumber: seq, RetirePriorTo: retirePriorTo, ConnectionID: cid(9)}))
		}
		reissue(1, 0)
		require.Equal(t, cid(9), m.Get())
		reissue(2, 0)
		reserved, ok := m.GetConnIDForPath(1)
		require.True(t, ok)
		require.Equal(t, cid(9), reserved)
		reissue(2, 2) // withdraws the active ID and leaves no spare to replace it
		require.False(t, m.hasActiveDestConnID())
		require.False(t, m.activePermit().valid())
		require.True(t, m.permitForPath(1).valid())
	})

	t.Run("the next permit anticipates a rotation without committing it", func(t *testing.T) {
		m := newConnIDManager(cid(0), noToken, noToken, nil)
		require.Equal(t, m.activePermit(), m.nextPermit())
		m.SetHandshakeComplete()
		add(t, m, 1, 0)
		next := m.nextPermit()
		require.NotEqual(t, m.activePermit(), next)
		require.Equal(t, cid(1), m.Get())
		require.Equal(t, next, m.activePermit())
		require.Equal(t, next, m.nextPermit())
	})
}
