//go:build darwin || linux || freebsd

package quic

import (
	"bytes"
	"net"
	"testing"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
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
		c.setPeerDatagramLimit(wire.MaxDatagramSize)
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
		c.setPeerDatagramLimit(wire.MaxDatagramSize)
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
		c.setPeerDatagramLimit(wire.MaxDatagramSize)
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

func TestDatagramAdmissionMultipathSuspectPath0FailoverReleasesSurvivorLimit(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		c := f.c
		c.setPeerDatagramLimit(wire.MaxDatagramSize)

		// Retire healthy path 0's active CID with a 20-byte replacement so path 0 caps admission at 1156.
		longCID := protocol.ParseConnectionID(bytes.Repeat([]byte{0xe1}, protocol.MaxConnIDLen))
		require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathNewConnectionIDFrame{
			PathID:              0,
			SequenceNumber:      12,
			RetirePriorTo:       12,
			ConnectionID:        longCID,
			StatelessResetToken: protocol.StatelessResetToken{0xe1},
		}))
		c.emission.selectRoute(monotime.Now())
		require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load())
		require.EqualValues(t, 1156, c.pathPayloadLimit.Load())
		var tooLarge *DatagramTooLargeError
		require.ErrorAs(t, c.SendDatagram(make([]byte, 1163)), &tooLarge)
		require.EqualValues(t, 1156, tooLarge.MaxDatagramPayloadSize)

		// Marking path 0 suspect excludes it from primaryEligible while zeroCarries() stays true;
		// route selection must release the shared estimate to surviving path 1's 1163 limit.
		c.pathCredit.markSuspect(c.pathCredit.members[0], monotime.Now())
		require.True(t, c.pathCredit.zeroCarries())
		require.False(t, c.pathCredit.primaryEligible(c.pathCredit.members[0]))

		c.emission.selectRoute(monotime.Now())
		require.EqualValues(t, 1163, c.pathPayloadLimit.Load())
		require.EqualValues(t, 1163, c.maxPayloadSizeEstimate.Load())
		require.NoError(t, c.SendDatagram(make([]byte, 1163)))
	})
}

func TestDatagramAdmissionMultipathSuspectPath0RecoveryRefreshesLimit(t *testing.T) {
	t.Run("shortens_cid_while_suspect", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newReliableFixture(t, protocol.PerspectiveServer)
			c := f.c
			c.setPeerDatagramLimit(wire.MaxDatagramSize)
			// Abandon path 1 so path 0 is the sole path at MTU 1200.
			require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathAbandonFrame{PathID: 1}))
			f.pass(t)

			longCID := protocol.ParseConnectionID(bytes.Repeat([]byte{0xe2}, protocol.MaxConnIDLen))
			require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathNewConnectionIDFrame{
				PathID:              0,
				SequenceNumber:      12,
				RetirePriorTo:       12,
				ConnectionID:        longCID,
				StatelessResetToken: protocol.StatelessResetToken{0xe2},
			}))
			c.emission.selectRoute(monotime.Now())
			require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load())
			require.EqualValues(t, 1156, c.pathPayloadLimit.Load())

			c.pathCredit.markSuspect(c.pathCredit.members[0], monotime.Now())
			shortCID := protocol.ParseConnectionID([]byte{0x14, 0x15, 0x16, 0x17})
			require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathNewConnectionIDFrame{
				PathID:              0,
				SequenceNumber:      13,
				RetirePriorTo:       13,
				ConnectionID:        shortCID,
				StatelessResetToken: protocol.StatelessResetToken{0xe3},
			}))
			require.Equal(t, shortCID.Len(), c.pathZeroDestConnIDLen)
			require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load(), "suspect path 0 does not write before recovery")

			// Recovery must refresh maxPayloadSizeEstimate immediately without waiting for ACK or selectRoute.
			c.pathCredit.noteLiveness(c.pathCredit.members[0], monotime.Now())
			require.EqualValues(t, 1163, c.maxPayloadSizeEstimate.Load())

			c.emission.selectRoute(monotime.Now())
			require.EqualValues(t, 1163, c.pathPayloadLimit.Load())
			require.EqualValues(t, 1163, c.maxPayloadSizeEstimate.Load())
			require.NoError(t, c.SendDatagram(make([]byte, 1163)))
		})
	})

	t.Run("lengthens_cid_while_suspect", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newReliableFixture(t, protocol.PerspectiveServer)
			c := f.c
			c.setPeerDatagramLimit(wire.MaxDatagramSize)
			c.emission.selectRoute(monotime.Now())
			require.EqualValues(t, 1163, c.maxPayloadSizeEstimate.Load())

			c.pathCredit.markSuspect(c.pathCredit.members[0], monotime.Now())
			longCID := protocol.ParseConnectionID(bytes.Repeat([]byte{0xe4}, protocol.MaxConnIDLen))
			require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathNewConnectionIDFrame{
				PathID:              0,
				SequenceNumber:      12,
				RetirePriorTo:       12,
				ConnectionID:        longCID,
				StatelessResetToken: protocol.StatelessResetToken{0xe4},
			}))
			require.Equal(t, protocol.MaxConnIDLen, c.pathZeroDestConnIDLen)
			require.EqualValues(t, 1163, c.maxPayloadSizeEstimate.Load())

			// Recovery must immediately tighten maxPayloadSizeEstimate before selectRoute runs.
			c.pathCredit.noteLiveness(c.pathCredit.members[0], monotime.Now())
			require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load())
			var tooLarge *DatagramTooLargeError
			require.ErrorAs(t, c.SendDatagram(make([]byte, 1163)), &tooLarge)
			require.EqualValues(t, 1156, tooLarge.MaxDatagramPayloadSize)

			c.emission.selectRoute(monotime.Now())
			require.EqualValues(t, 1156, c.pathPayloadLimit.Load())
			require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load())
		})
	})
}

func TestDatagramAdmissionMultipathPath0OwnershipRegainAfterAbortedFence(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		c := f.c
		c.setPeerDatagramLimit(wire.MaxDatagramSize)
		f.setPathMTU(0, 1400)
		f.setPathMTU(1, 1200)
		c.emission.selectRoute(monotime.Now())
		require.EqualValues(t, estimateMaxPayloadSize(1400), c.maxPayloadSizeEstimate.Load())
		require.EqualValues(t, estimateMaxPayloadSize(1200), c.pathPayloadLimit.Load())

		// Enter a migration fence on path 0 so !zeroCarries() and selectRoute lowers
		// maxPayloadSizeEstimate to the eligible minimum (path 1's 1163).
		zero := c.pathCredit.members[0]
		now := monotime.Now()
		cand := c.pathCredit.newCandidate(zero, zero.addr, zero.info, zero.transport, protocol.ConnectionID{}, connIDPermit{}, pathDeadline(now, pathTimeout), now)
		cand.migrating, cand.fencing = true, true
		require.False(t, c.pathZeroOwnsSharedDatagramLimit())
		c.emission.selectRoute(now)
		require.EqualValues(t, estimateMaxPayloadSize(1200), c.maxPayloadSizeEstimate.Load())
		require.EqualValues(t, estimateMaxPayloadSize(1200), c.pathPayloadLimit.Load())

		// Aborting the fence restores path 0 ownership without going through noteLiveness.
		// Route selection must restore maxPayloadSizeEstimate to path 0's own observation (1363)
		// while pathPayloadLimit stays bounded by co-eligible path 1 (1163).
		c.pathCredit.retireCandidate(zero)
		require.True(t, c.pathZeroOwnsSharedDatagramLimit())
		c.emission.selectRoute(now)
		require.EqualValues(t, estimateMaxPayloadSize(1400), c.maxPayloadSizeEstimate.Load())
		require.EqualValues(t, estimateMaxPayloadSize(1200), c.pathPayloadLimit.Load())

		// Once path 1 is abandoned, path 0 carries 1363-byte datagrams without waiting for an ACK.
		require.NoError(t, creditIngress(t, f.tc, now, &wire.PathAbandonFrame{PathID: 1}))
		c.emission.selectRoute(now)
		require.EqualValues(t, estimateMaxPayloadSize(1400), c.pathPayloadLimit.Load())
		require.EqualValues(t, estimateMaxPayloadSize(1400), c.maxPayloadSizeEstimate.Load())
		require.NoError(t, c.SendDatagram(make([]byte, estimateMaxPayloadSize(1400))))
	})
}

func TestDatagramAdmissionMultipathSuspectLargerMTUZeroAckPreservesSurvivorLimit(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		c := f.c
		c.peerParams.MaxDatagramFrameSize = wire.MaxDatagramSize
		f.setPathMTU(0, 1400)
		f.setPathMTU(1, 1250)
		c.pathCredit.markSuspect(c.pathCredit.members[0], monotime.Now())
		require.True(t, c.pathCredit.zeroCarries())
		require.False(t, c.pathZeroOwnsSharedDatagramLimit())
		c.emission.selectRoute(monotime.Now())
		survivorLimit := c.maxPayloadSizeEstimate.Load()
		require.EqualValues(t, estimateMaxPayloadSize(1250), survivorLimit)

		// A 1-RTT ACK on surviving path 1 computes path 0's 1363 > 1213 first, then
		// pathZeroOwnsSharedDatagramLimit() must reject overwriting survivorLimit.
		f.socket.writes = nil
		f.write(t, 100)
		f.pass(t)
		writes := f.parseWrites(t, 1)
		require.NotEmpty(t, writes)
		f.ackPath(t, 1, 1, writes)
		require.Equal(t, survivorLimit, c.maxPayloadSizeEstimate.Load())
	})
}

func TestDatagramAdmissionMultipathZeroWithoutCIDUsesSurvivorLimit(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveClient)
		c := f.c
		c.setPeerDatagramLimit(wire.MaxDatagramSize)
		f.setPathMTU(0, 1400)
		f.setPathMTU(1, 1250)
		f.exhaust(t, 0)

		c.emission.selectRoute(monotime.Now())
		require.EqualValues(t, 1213, c.maxPayloadSizeEstimate.Load())
		require.NoError(t, c.SendDatagram(make([]byte, 1213)))
		f.pass(t)
		writes := f.parseWrites(t, 1)
		require.Equal(t, []int{1213}, reliableDatagrams(writes))

		// An acknowledgment on path one computes path zero's larger limit, 1363.
		f.ackPath(t, 1, 1, writes)
		require.EqualValues(t, 1213, c.maxPayloadSizeEstimate.Load())

		require.NoError(t, creditIngress(t, f.tc, monotime.Now(), f.newCID(0, 3, 2)))
		require.EqualValues(t, 1363, c.maxPayloadSizeEstimate.Load(), "a new CID gives path zero its limit back")
	})
}

func TestDatagramAdmissionMultipathHealthyPath0CommitTuple4BTo20B(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		f := newReliableFixture(t, protocol.PerspectiveServer)
		c := f.c
		c.setPeerDatagramLimit(wire.MaxDatagramSize)
		f.setPathMTU(0, protocol.MinInitialPacketSize)

		// Establish a known 4-byte active CID and an unused 20-byte replacement CID on healthy path 0.
		shortCID := protocol.ParseConnectionID([]byte{0x24, 0x25, 0x26, 0x27})
		require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathNewConnectionIDFrame{
			PathID:              0,
			SequenceNumber:      10,
			RetirePriorTo:       10,
			ConnectionID:        shortCID,
			StatelessResetToken: protocol.StatelessResetToken{0xf0},
		}))
		longCID := protocol.ParseConnectionID(bytes.Repeat([]byte{0xf1}, protocol.MaxConnIDLen))
		require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathNewConnectionIDFrame{
			PathID:              0,
			SequenceNumber:      11,
			RetirePriorTo:       10,
			ConnectionID:        longCID,
			StatelessResetToken: protocol.StatelessResetToken{0xf1},
		}))
		require.Equal(t, shortCID.Len(), c.pathZeroDestConnIDLen)
		require.EqualValues(t, 1163, c.maxPayloadSizeEstimate.Load())

		zero := c.pathCredit.members[0]
		rebound := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 79), Port: 4433}
		now := monotime.Now()
		c.pathCredit.beginIncomingCutover(zero, rebound, packetInfo{}, zero.largestNonProbing, now)
		require.NotNil(t, zero.candidate)
		require.Equal(t, longCID, zero.candidate.connID)

		f.tc.sendConn.EXPECT().ChangeRemoteAddr(rebound, gomock.Any())
		c.pathCredit.commitTuple(zero, zero.candidate, now)

		require.Equal(t, protocol.MaxConnIDLen, c.pathZeroDestConnIDLen)
		require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load())
		var tooLarge *DatagramTooLargeError
		require.ErrorAs(t, c.SendDatagram(make([]byte, 1163)), &tooLarge)
		require.EqualValues(t, 1156, tooLarge.MaxDatagramPayloadSize)
		require.NoError(t, c.SendDatagram(make([]byte, 1156)))
	})
}
