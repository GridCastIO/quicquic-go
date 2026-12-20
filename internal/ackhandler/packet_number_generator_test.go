package ackhandler

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestSequentialPacketNumberGenerator(t *testing.T) {
	const initialPN protocol.PacketNumber = 123
	png := newSequentialPacketNumberGenerator(initialPN)

	for i := initialPN; i < initialPN+1000; i++ {
		require.Equal(t, i, png.Peek())
		require.Equal(t, i, png.Peek())
		skipNext, pn := png.Pop()
		require.False(t, skipNext)
		require.Equal(t, i, pn)
	}
}

func TestSkippingPacketNumberGenerator(t *testing.T) {
	// the maximum period must be sufficiently small such that using a 32-bit random number is ok
	require.Less(t, 2*protocol.SkipPacketMaxPeriod, protocol.PacketNumber(math.MaxInt32))

	const initialPeriod protocol.PacketNumber = 25
	const maxPeriod protocol.PacketNumber = 300

	png := newSkippingPacketNumberGenerator(100, initialPeriod, maxPeriod)
	require.Equal(t, protocol.PacketNumber(100), png.Peek())
	require.Equal(t, protocol.PacketNumber(100), png.Peek())
	require.Equal(t, protocol.PacketNumber(100), png.Peek())
	_, pn := png.Pop()
	require.Equal(t, protocol.PacketNumber(100), pn)

	last := pn
	var skipped bool
	for range maxPeriod {
		peek := png.Peek()
		didSkip, num := png.Pop()
		require.Equal(t, peek, num)
		if didSkip {
			skipped = true
			require.Equal(t, last+2, num)
			again, nextNum := png.Pop()
			require.False(t, again)
			require.Equal(t, num+1, nextNum)
			break
		}
		require.Equal(t, last+1, num)
		last = num
	}
	require.True(t, skipped)
}

func TestSkippingPacketNumberGeneratorPeriods(t *testing.T) {
	const childEnv = "QUIC_GO_SKIP_PERIOD_CHILD"
	const completed = "packet number skip corpus completed"
	if os.Getenv(childEnv) != "1" {
		executable, err := os.Executable()
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestSkippingPacketNumberGeneratorPeriods$", "-test.timeout=25s")
		cmd.Env = append(os.Environ(), childEnv+"=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, ctx.Err(), "%s", output)
		require.NoError(t, err, "%s", output)
		require.Contains(t, string(output), completed)
		return
	}

	// Only this isolated child replaces the entropy source. The words straddle
	// twice each period (25, 50, 100, 200, then 300 even after further skips).
	for _, tc := range []struct {
		name    string
		words   []uint32
		skipped []protocol.PacketNumber
	}{
		{"last offset", []uint32{49, 99, 199, 399, 599, 599, 599}, []protocol.PacketNumber{60, 164, 368, 772, 1376, 1980, 2584}},
		{"wrap to zero", []uint32{50, 100, 200, 400, 600, 600, 600}, []protocol.PacketNumber{11, 16, 21, 26, 31, 36, 41}},
	} {
		var input []byte
		for _, word := range tc.words {
			input = binary.BigEndian.AppendUint32(input, word)
		}
		// Popping past the final gap also selects the following gap.
		input = binary.BigEndian.AppendUint32(input, 0)
		reader := bytes.NewReader(input)
		original := rand.Reader
		rand.Reader = reader
		func() {
			defer func() { rand.Reader = original }()
			g := newSkippingPacketNumberGenerator(8, 25, 300)
			gaps := 0
			for want := protocol.PacketNumber(8); want <= tc.skipped[len(tc.skipped)-1]+2; want++ {
				gap := gaps < len(tc.skipped) && want == tc.skipped[gaps]
				if gap {
					want++
				}
				require.Equal(t, want, g.Peek(), tc.name)
				require.Equal(t, want, g.Peek(), tc.name)
				skipped, pn := g.Pop()
				require.Equal(t, want, pn, tc.name)
				require.Equal(t, gap, skipped, "%s at packet %d", tc.name, pn)
				if skipped {
					require.Equal(t, tc.skipped[gaps], pn-1)
					gaps++
				}
			}
			require.Equal(t, len(tc.skipped), gaps, tc.name)
			require.Zero(t, reader.Len(), tc.name)
		}()
	}
	fmt.Println(completed)
}
