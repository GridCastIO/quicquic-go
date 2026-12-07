package quic

import (
	"testing"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestRetransmissionQueueFrames(t *testing.T) {
	t.Run("Initial", func(t *testing.T) {
		testRetransmissionQueueFrames(t, protocol.EncryptionInitial)
	})
	t.Run("Handshake", func(t *testing.T) {
		testRetransmissionQueueFrames(t, protocol.EncryptionHandshake)
	})
	t.Run("1-RTT", func(t *testing.T) {
		testRetransmissionQueueFrames(t, protocol.Encryption1RTT)
	})
}

func testRetransmissionQueueFrames(t *testing.T, encLevel protocol.EncryptionLevel) {
	q := newRetransmissionQueue()

	require.False(t, q.HasData(encLevel))
	require.Nil(t, q.GetFrame(encLevel, protocol.MaxByteCount, protocol.Version1))

	ah := q.AckHandler(encLevel)
	require.NotNil(t, ah)
	ah.OnLost(&wire.PingFrame{})
	require.True(t, q.HasData(encLevel))
	require.Equal(t, &wire.PingFrame{}, q.GetFrame(encLevel, protocol.MaxByteCount, protocol.Version1))
	require.False(t, q.HasData(encLevel))
	require.Nil(t, q.GetFrame(encLevel, protocol.MaxByteCount, protocol.Version1))

	f := &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}
	ah.OnLost(f)
	require.True(t, q.HasData(encLevel))
	require.Nil(t, q.GetFrame(encLevel, f.Length(protocol.Version1)-1, protocol.Version1))
	require.Equal(t, f, q.GetFrame(encLevel, f.Length(protocol.Version1), protocol.Version1))
	require.False(t, q.HasData(encLevel))

	if encLevel == protocol.Encryption1RTT {
		require.Panics(t, func() { ah.OnLost(&wire.StreamFrame{}) })
	}
}

func TestRetransmissionQueueCryptoFrames(t *testing.T) {
	t.Run("Initial", func(t *testing.T) {
		testRetransmissionQueueCryptoFrames(t, protocol.EncryptionInitial)
	})
	t.Run("Handshake", func(t *testing.T) {
		testRetransmissionQueueCryptoFrames(t, protocol.EncryptionHandshake)
	})
	t.Run("1-RTT", func(t *testing.T) {
		testRetransmissionQueueCryptoFrames(t, protocol.Encryption1RTT)
	})
}

func testRetransmissionQueueCryptoFrames(t *testing.T, encLevel protocol.EncryptionLevel) {
	q := newRetransmissionQueue()

	var otherEncLevel protocol.EncryptionLevel
	switch encLevel {
	case protocol.EncryptionInitial:
		otherEncLevel = protocol.EncryptionHandshake
	case protocol.EncryptionHandshake:
		otherEncLevel = protocol.Encryption1RTT
	case protocol.Encryption1RTT:
		otherEncLevel = protocol.EncryptionInitial
	}

	ah := q.AckHandler(encLevel)
	require.NotNil(t, ah)
	ah.OnLost(&wire.CryptoFrame{Data: []byte("foobar")})
	require.True(t, q.HasData(encLevel))
	require.False(t, q.HasData(otherEncLevel))
	require.Equal(t, &wire.CryptoFrame{Data: []byte("foobar")}, q.GetFrame(encLevel, protocol.MaxByteCount, protocol.Version1))
	require.False(t, q.HasData(encLevel))
	require.Nil(t, q.GetFrame(encLevel, protocol.MaxByteCount, protocol.Version1))

	f := &wire.CryptoFrame{Offset: 100, Data: []byte("foobar")}
	ah.OnLost(f)
	ah.OnLost(&wire.PingFrame{})
	require.True(t, q.HasData(encLevel))
	require.False(t, q.HasData(otherEncLevel))
	// the CRYPTO frame wouldn't fit, not even if it was split
	require.IsType(t, &wire.PingFrame{}, q.GetFrame(encLevel, 2, protocol.Version1))

	f1 := q.GetFrame(encLevel, f.Length(protocol.Version1)-3, protocol.Version1)
	require.NotNil(t, f1)
	require.IsType(t, &wire.CryptoFrame{}, f1)
	require.Equal(t, &wire.CryptoFrame{Offset: 100, Data: []byte("foo")}, f1)
	f2 := q.GetFrame(encLevel, protocol.MaxByteCount, protocol.Version1)
	require.NotNil(t, f2)
	require.IsType(t, &wire.CryptoFrame{}, f2)
	require.Equal(t, &wire.CryptoFrame{Offset: 103, Data: []byte("bar")}, f2)
}

func TestRetransmissionQueueDropEncLevel(t *testing.T) {
	q := newRetransmissionQueue()
	require.Panics(t, func() { q.DropPackets(protocol.Encryption0RTT) })
	require.Panics(t, func() { q.DropPackets(protocol.Encryption1RTT) })

	t.Run("Initial", func(t *testing.T) {
		testRetransmissionQueueDropEncLevel(t, protocol.EncryptionInitial)
	})
	t.Run("Handshake", func(t *testing.T) {
		testRetransmissionQueueDropEncLevel(t, protocol.EncryptionHandshake)
	})
}

func testRetransmissionQueueDropEncLevel(t *testing.T, encLevel protocol.EncryptionLevel) {
	q := newRetransmissionQueue()

	ah := q.AckHandler(encLevel)
	require.NotNil(t, ah)
	ah.OnLost(&wire.PingFrame{})
	ah.OnLost(&wire.CryptoFrame{Data: []byte("foobar")})
	require.True(t, q.HasData(encLevel))
	q.DropPackets(encLevel)
	require.False(t, q.HasData(encLevel))
	require.Nil(t, q.GetFrame(encLevel, protocol.MaxByteCount, protocol.Version1))

	// losing more frame is a no-op
	ah.OnLost(&wire.CryptoFrame{Data: []byte("foobar")})
	ah.OnLost(&wire.PingFrame{})
	require.False(t, q.HasData(encLevel))
}

func TestRetransmissionQueueHandle0RTTRejection(t *testing.T) {
	t.Run("discards stream and flow-control frames while preserving non-stream frames", func(t *testing.T) {
		q := newRetransmissionQueue()
		earlyAH := q.AckHandler(protocol.Encryption0RTT)
		initialAH := q.AckHandler(protocol.EncryptionInitial)
		handshakeAH := q.AckHandler(protocol.EncryptionHandshake)

		ping := &wire.PingFrame{}
		ncid := &wire.NewConnectionIDFrame{
			SequenceNumber: 2,
			ConnectionID:   protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef}),
		}
		retire := &wire.RetireConnectionIDFrame{SequenceNumber: 1}
		initialPing := &wire.PingFrame{}
		handshakePing := &wire.PingFrame{}

		initialAH.OnLost(initialPing)
		handshakeAH.OnLost(handshakePing)

		earlyAH.OnLost(&wire.StopSendingFrame{StreamID: 0, ErrorCode: 42})
		earlyAH.OnLost(ping)
		earlyAH.OnLost(&wire.MaxStreamDataFrame{StreamID: 0, MaximumStreamData: 1024})
		earlyAH.OnLost(&wire.MaxDataFrame{MaximumData: 4096})
		earlyAH.OnLost(ncid)
		earlyAH.OnLost(&wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: 4})
		earlyAH.OnLost(&wire.DataBlockedFrame{MaximumData: 0})
		earlyAH.OnLost(&wire.StreamDataBlockedFrame{StreamID: 4, MaximumStreamData: 0})
		earlyAH.OnLost(&wire.StreamsBlockedFrame{Type: protocol.StreamTypeUni, StreamLimit: 2})
		earlyAH.OnLost(retire)

		q.Handle0RTTRejection()

		require.True(t, q.HasData(protocol.Encryption1RTT))
		require.Same(t, ping, q.GetFrame(protocol.Encryption1RTT, protocol.MaxByteCount, protocol.Version1))
		require.Same(t, ncid, q.GetFrame(protocol.Encryption1RTT, protocol.MaxByteCount, protocol.Version1))
		require.Same(t, retire, q.GetFrame(protocol.Encryption1RTT, protocol.MaxByteCount, protocol.Version1))
		require.False(t, q.HasData(protocol.Encryption1RTT))
		require.Nil(t, q.GetFrame(protocol.Encryption1RTT, protocol.MaxByteCount, protocol.Version1))

		// Initial and Handshake queues remain untouched.
		require.Same(t, initialPing, q.GetFrame(protocol.EncryptionInitial, protocol.MaxByteCount, protocol.Version1))
		require.Same(t, handshakePing, q.GetFrame(protocol.EncryptionHandshake, protocol.MaxByteCount, protocol.Version1))
	})

	t.Run("empties queue when only discarded frames are present", func(t *testing.T) {
		q := newRetransmissionQueue()
		earlyAH := q.AckHandler(protocol.Encryption0RTT)
		earlyAH.OnLost(&wire.StopSendingFrame{StreamID: 0, ErrorCode: 1})
		earlyAH.OnLost(&wire.MaxStreamDataFrame{StreamID: 0, MaximumStreamData: 512})
		earlyAH.OnLost(&wire.StreamsBlockedFrame{Type: protocol.StreamTypeBidi, StreamLimit: 1})
		require.True(t, q.HasData(protocol.Encryption1RTT))

		q.Handle0RTTRejection()

		require.False(t, q.HasData(protocol.Encryption1RTT))
		require.Nil(t, q.GetFrame(protocol.Encryption1RTT, protocol.MaxByteCount, protocol.Version1))
	})
}
