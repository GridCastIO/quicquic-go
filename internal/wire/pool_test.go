package wire

import (
	"bytes"
	"testing"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

func TestGetAndPutStreamFrames(t *testing.T) {
	f := GetStreamFrame()
	putStreamFrame(f)
}

func TestPanicOnPuttingStreamFrameWithWrongCapacity(t *testing.T) {
	f := GetStreamFrame()
	f.Data = []byte("foobar")
	require.Panics(t, func() { putStreamFrame(f) })
}

func TestAcceptStreamFramesNotFromBuffer(t *testing.T) {
	f := &StreamFrame{Data: []byte("foobar")}
	putStreamFrame(f)
	// No assertion needed as we're just checking it doesn't panic
}

func TestStreamFrameTruncateData(t *testing.T) {
	t.Run("standard pooled frame clears Fin when shortened", func(t *testing.T) {
		f := GetStreamFrame()
		defer f.PutBack()
		f.StreamID = 42
		f.Offset = 3
		f.Fin = true
		f.DataLenPresent = true
		f.Data = append(f.Data[:0], "foobarbaz"...)

		f.TruncateData(6)
		require.Equal(t, []byte("foobar"), f.Data)
		require.False(t, f.Fin)
		require.Equal(t, int(protocol.MaxPacketBufferSize), cap(f.Data))
	})

	t.Run("jumbo pooled frame clears Fin and downgrades storage", func(t *testing.T) {
		payload := bytes.Repeat([]byte("j"), int(protocol.MaxPacketBufferSize)+500)
		f := GetStreamFrameForSize(protocol.ByteCount(len(payload)))
		defer f.PutBack()
		f.StreamID = 42
		f.Offset = 0
		f.Fin = true
		f.DataLenPresent = true
		f.Data = append(f.Data[:0], payload...)
		require.Equal(t, maxStreamFrameBufferSize, cap(f.Data))

		f.TruncateData(100)
		require.Equal(t, payload[:100], f.Data)
		require.False(t, f.Fin)
		require.Equal(t, int(protocol.MaxPacketBufferSize), cap(f.Data))
	})

	t.Run("no-op truncation preserves Fin", func(t *testing.T) {
		f := GetStreamFrame()
		defer f.PutBack()
		f.Fin = true
		f.Data = append(f.Data[:0], "foobar"...)

		f.TruncateData(6)
		require.Equal(t, []byte("foobar"), f.Data)
		require.True(t, f.Fin)
	})
}
