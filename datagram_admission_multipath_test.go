//go:build darwin || linux || freebsd

package quic

import (
	"bytes"
	"testing"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestDatagramAdmissionMultipathNonCarryingZeroPreservesSurvivorLimit(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		c := f.c
		c.peerParams.MaxDatagramFrameSize = wire.MaxDatagramSize
		// Path 0 has a larger MTU (1400) than surviving path 1 (1250).
		// Abandon path 0 so !zeroCarries() and selectRoute publishes path 1's limit (1213).
		f.setPathMTU(0, 1400)
		f.setPathMTU(1, 1250)
		require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathAbandonFrame{PathID: 0}))
		c.emission.selectRoute(monotime.Now())
		require.False(t, c.pathCredit.zeroCarries())
		survivorLimit := c.maxPayloadSizeEstimate.Load()
		require.EqualValues(t, estimateMaxPayloadSize(1250), survivorLimit)

		// Real 1-RTT ACK on surviving path 1 while path 0 has mtuDiscoverer=1400 (> 1250)
		// and !zeroCarries() must reach handleAckFrame without overwriting survivorLimit.
		f.socket.writes = nil
		f.write(t, 100)
		f.pass(t)
		writes := f.parseWrites(t, 1)
		require.NotEmpty(t, writes)
		f.ackPath(t, 1, 1, writes)
		require.Equal(t, survivorLimit, c.maxPayloadSizeEstimate.Load())

		now := monotime.Now()
		c.resetPathPacketSize(now, now)
		require.Equal(t, survivorLimit, c.maxPayloadSizeEstimate.Load())
	})
}

func TestDatagramAdmissionMultipathPath0MigrationSkipsDiscardOversized(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		c := f.c
		c.peerParams.MaxDatagramFrameSize = wire.MaxDatagramSize
		// Path 0 grows to 1452, path 1 stays 1452 so 1400B is admitted.
		f.setPathMTU(0, 1452)
		f.setPathMTU(1, 1452)
		c.emission.selectRoute(monotime.Now())
		require.NoError(t, c.SendDatagram(make([]byte, 1400)))

		// Path-0 migration resets path 0 to 1200; under multipath, resetPathPacketSize must NOT
		// call discardOversized because path 1 can still carry the 1400B frame (placeDatagram owns drops).
		now := monotime.Now()
		c.resetPathPacketSize(now, now)
		require.Equal(t, 1, c.datagramQueue.sendQueue.Len())
		require.Zero(t, c.datagramQueue.sendDrops.Load())
	})
}

func TestDatagramAdmissionMultipathPath0CIDRetirementRefreshesCache(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		c := f.c
		c.peerParams.MaxDatagramFrameSize = wire.MaxDatagramSize
		// Abandon path 1 so path 0 is the sole eligible carrier at MTU 1200.
		require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathAbandonFrame{PathID: 1}))
		f.pass(t)

		// Retire the active path-0 CID with a 20-byte replacement first and assert both the
		// cached DCID length and shared estimate tightened before route selection.
		longCID := protocol.ParseConnectionID(bytes.Repeat([]byte{0xd0}, protocol.MaxConnIDLen))
		require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathNewConnectionIDFrame{
			PathID:              0,
			SequenceNumber:      10,
			RetirePriorTo:       10,
			ConnectionID:        longCID,
			StatelessResetToken: protocol.StatelessResetToken{0xd0},
		}))
		require.Equal(t, protocol.MaxConnIDLen, c.pathZeroDestConnIDLen)
		require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load())
		c.emission.selectRoute(monotime.Now())
		var tooLarge *DatagramTooLargeError
		require.ErrorAs(t, c.SendDatagram(make([]byte, 1163)), &tooLarge)
		require.EqualValues(t, 1156, tooLarge.MaxDatagramPayloadSize)

		// Retire the 20-byte CID with a 4-byte CID; cached pathZeroDestConnIDLen and
		// maxPayloadSizeEstimate must refresh immediately and remain 1163 after an ACK.
		shortCID := protocol.ParseConnectionID([]byte{0x04, 0x05, 0x06, 0x07})
		require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathNewConnectionIDFrame{
			PathID:              0,
			SequenceNumber:      11,
			RetirePriorTo:       11,
			ConnectionID:        shortCID,
			StatelessResetToken: protocol.StatelessResetToken{0xd1},
		}))
		require.Equal(t, shortCID.Len(), c.pathZeroDestConnIDLen)
		require.EqualValues(t, 1163, c.maxPayloadSizeEstimate.Load())
		f.tc.destConnID = shortCID
		c.emission.selectRoute(monotime.Now())

		f.socket.writes = nil
		f.write(t, 100)
		f.pass(t)
		writes := f.parseWrites(t, 0)
		require.NotEmpty(t, writes)
		f.ackPath(t, 0, 0, writes)

		require.EqualValues(t, 1163, c.maxPayloadSizeEstimate.Load())
		require.EqualValues(t, 1163, c.pathPayloadLimit.Load())
		require.NoError(t, c.SendDatagram(make([]byte, 1163)))
	})
}

func TestDatagramAdmissionMultipathSuspectPath0CIDDoesNotCapSurvivor(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		c := f.c
		c.peerParams.MaxDatagramFrameSize = wire.MaxDatagramSize
		c.emission.selectRoute(monotime.Now())
		require.NoError(t, c.SendDatagram(make([]byte, 1163)))
		c.datagramQueue.Pop()

		// Mark path 0 suspect so path 1 is the sole eligible primary while zeroCarries() is still true.
		c.pathCredit.markSuspect(c.pathCredit.members[0], monotime.Now())
		require.True(t, c.pathCredit.zeroCarries())
		require.False(t, c.pathCredit.primaryEligible(c.pathCredit.members[0]))

		// Deliver a 20-byte replacement CID for suspect path 0 over surviving path 1.
		longCID := protocol.ParseConnectionID(bytes.Repeat([]byte{0xe0}, protocol.MaxConnIDLen))
		require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathNewConnectionIDFrame{
			PathID:              0,
			SequenceNumber:      12,
			RetirePriorTo:       12,
			ConnectionID:        longCID,
			StatelessResetToken: protocol.StatelessResetToken{0xe0},
		}))
		require.Equal(t, protocol.MaxConnIDLen, c.pathZeroDestConnIDLen, "cached CID length still refreshes")
		c.emission.selectRoute(monotime.Now())
		require.EqualValues(t, 1163, c.maxPayloadSizeEstimate.Load(), "suspect path 0 must not cap surviving path 1")
		require.EqualValues(t, 1163, c.pathPayloadLimit.Load())
		require.NoError(t, c.SendDatagram(make([]byte, 1163)))
	})
}
