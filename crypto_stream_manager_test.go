package quic

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestCryptoStreamManager(t *testing.T) {
	t.Run("Initial", func(t *testing.T) {
		testCryptoStreamManager(t, protocol.EncryptionInitial)
	})
	t.Run("Handshake", func(t *testing.T) {
		testCryptoStreamManager(t, protocol.EncryptionHandshake)
	})
	t.Run("1-RTT", func(t *testing.T) {
		testCryptoStreamManager(t, protocol.Encryption1RTT)
	})
}

func testCryptoStreamManager(t *testing.T, encLevel protocol.EncryptionLevel) {
	csm := newCryptoStreamManager(protocol.PerspectiveClient)

	require.NoError(t, csm.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("foo")}, encLevel))
	require.NoError(t, csm.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("bar"), Offset: 3}, encLevel))
	var data []byte
	for {
		b := csm.GetCryptoData(encLevel)
		if len(b) == 0 {
			break
		}
		data = append(data, b...)
	}
	require.Equal(t, []byte("foobar"), data)
}

func TestCryptoStreamManagerInvalidEncryptionLevel(t *testing.T) {
	csm := newCryptoStreamManager(protocol.PerspectiveClient)
	require.ErrorContains(t,
		csm.HandleCryptoFrame(&wire.CryptoFrame{}, protocol.Encryption0RTT),
		"received CRYPTO frame with unexpected encryption level",
	)
}

func TestCryptoStreamManagerFinishEncryptionLevel(t *testing.T) {
	t.Run("Initial", func(t *testing.T) {
		testCryptoStreamManagerFinishEncryptionLevel(t, protocol.EncryptionInitial)
	})
	t.Run("Handshake", func(t *testing.T) {
		testCryptoStreamManagerFinishEncryptionLevel(t, protocol.EncryptionHandshake)
	})
}

func testCryptoStreamManagerFinishEncryptionLevel(t *testing.T, encLevel protocol.EncryptionLevel) {
	csm := newCryptoStreamManager(protocol.PerspectiveClient)

	require.NoError(t, csm.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("foo")}, encLevel))
	require.ErrorContains(t, csm.Finish(encLevel), "encryption level changed, but crypto stream has more data to read")

	require.Equal(t, []byte("foo"), csm.GetCryptoData(encLevel))
	require.NoError(t, csm.Finish(encLevel))
}

func TestCryptoStreamManagerPostHandshake(t *testing.T) {
	csm := newCryptoStreamManager(protocol.PerspectiveClient)

	err := csm.Write(protocol.Encryption1RTT, []byte("foo"))
	require.NoError(t, err)
	err = csm.Write(protocol.Encryption1RTT, []byte("bar"))
	require.NoError(t, err)
	require.Equal(t,
		&wire.CryptoFrame{Data: []byte("foobar")},
		csm.GetPostHandshakeData(protocol.ByteCount(10)),
	)
}

func TestCryptoStreamManagerPostHandshakeSizingFloorAndCap(t *testing.T) {
	csm := newCryptoStreamManager(protocol.PerspectiveServer)
	payload := bytes.Repeat([]byte{'x'}, int(protocol.MaxPostHandshakeCryptoFrameSize)+200)
	require.NoError(t, csm.Write(protocol.Encryption1RTT, payload))

	// Below the 128-byte floor, do not emit a tiny opportunistic fragment when
	// more bytes remain than fit in maxSize.
	require.Nil(t, csm.GetPostHandshakeData(protocol.MinStreamFrameSize-1))
	require.True(t, csm.HasData(protocol.Encryption1RTT))

	// At the 128-byte floor, emitting a fragment is allowed.
	f1 := csm.GetPostHandshakeData(protocol.MinStreamFrameSize)
	require.NotNil(t, f1)
	require.Equal(t, protocol.ByteCount(0), f1.Offset)
	require.LessOrEqual(t, f1.Length(protocol.Version1), protocol.MinStreamFrameSize)

	// Large packet space is capped at MaxPostHandshakeCryptoFrameSize.
	f2 := csm.GetPostHandshakeData(4000)
	require.NotNil(t, f2)
	require.Equal(t, protocol.ByteCount(len(f1.Data)), f2.Offset)
	require.LessOrEqual(t, f2.Length(protocol.Version1), protocol.ByteCount(protocol.MaxPostHandshakeCryptoFrameSize))

	// Drain until a short final tail (< 128 bytes) remains.
	expectedOffset := f2.Offset + protocol.ByteCount(len(f2.Data))
	remaining := len(payload) - int(expectedOffset)
	require.Greater(t, remaining, 0)
	require.Less(t, remaining, int(protocol.MinStreamFrameSize)-10)

	// Too small to fit the complete tail: still returns nil without fragmenting.
	require.Nil(t, csm.GetPostHandshakeData(protocol.ByteCount(remaining)))

	// Below 128 bytes, but large enough for the complete short final tail: drains.
	tailBudget := (&wire.CryptoFrame{Offset: expectedOffset, Data: payload[expectedOffset:]}).Length(protocol.Version1)
	require.Less(t, tailBudget, protocol.MinStreamFrameSize)
	f3 := csm.GetPostHandshakeData(tailBudget)
	require.NotNil(t, f3)
	require.Equal(t, expectedOffset, f3.Offset)
	require.Equal(t, payload[expectedOffset:], f3.Data)
	require.False(t, csm.HasData(protocol.Encryption1RTT))
}

func TestCryptoStreamManagerReceiveWindows(t *testing.T) {
	perspectives := []protocol.Perspective{
		protocol.PerspectiveClient,
		protocol.PerspectiveServer,
	}
	levels := []struct {
		level  protocol.EncryptionLevel
		window protocol.ByteCount
	}{
		{level: protocol.EncryptionInitial, window: 16 * 1024},
		{level: protocol.EncryptionHandshake, window: 64 * 1024},
		{level: protocol.Encryption1RTT, window: 64 * 1024},
	}

	bufferExceeded := &qerr.TransportError{ErrorCode: qerr.CryptoBufferExceeded}

	for _, perspective := range perspectives {
		for _, tc := range levels {
			t.Run(fmt.Sprintf("%s/%s", perspective, tc.level), func(t *testing.T) {
				csm := newCryptoStreamManager(perspective)

				// ReadPos == 0: exact boundary ReadPos + window is accepted, ReadPos + window + 1 is rejected.
				require.NoError(t, csm.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("foobar")}, tc.level))
				require.NoError(t, csm.HandleCryptoFrame(&wire.CryptoFrame{
					Offset: tc.window - 1,
					Data:   []byte("x"),
				}, tc.level))
				err := csm.HandleCryptoFrame(&wire.CryptoFrame{
					Offset: tc.window,
					Data:   []byte("y"),
				}, tc.level)
				require.ErrorIs(t, err, bufferExceeded)
				require.ErrorContains(t, err, fmt.Sprintf("maximum allowed %d", tc.window))

				// Advance ReadPos by 6 bytes: exact boundary 6 + window is accepted, 6 + window + 1 is rejected.
				require.Equal(t, []byte("foobar"), csm.GetCryptoData(tc.level))
				require.Nil(t, csm.GetCryptoData(tc.level))

				require.NoError(t, csm.HandleCryptoFrame(&wire.CryptoFrame{
					Offset: tc.window + 5,
					Data:   []byte("y"),
				}, tc.level))
				require.Nil(t, csm.GetCryptoData(tc.level))

				err = csm.HandleCryptoFrame(&wire.CryptoFrame{
					Offset: tc.window + 6,
					Data:   []byte("z"),
				}, tc.level)
				require.ErrorIs(t, err, bufferExceeded)
				require.ErrorContains(t, err, fmt.Sprintf("maximum allowed %d", tc.window+6))
			})
		}
	}
}
