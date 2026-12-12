//go:build darwin || linux || freebsd

package quic

import (
	"testing"
	"testing/synctest"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

func checkTargetECN(t *testing.T, f *reliableFixture, socket *nativeProbeSocket, id protocol.PathID, want protocol.ECN) {
	t.Helper()
	f.c.pathCredit.selectPrimaryPrivate(id)
	socket.writes = nil
	f.write(t, 100)
	f.pass(t)
	var writes []reliableWrite
	f.on(socket, func() { writes = f.parseWrites(t, id) })
	require.Equal(t, 100, reliableBytes(writes))
	for _, w := range writes {
		if len(w.streams) == 0 {
			continue
		}
		require.Equal(t, want, f.recovery(id).ECNMode(true))
		if want == protocol.ECNUnsupported {
			require.Empty(t, w.oob)
			f.ackPath(t, id, id, []reliableWrite{w})
		} else {
			require.Equal(t, appendIPv4ECNMsg(nil, want), w.oob)
			// A receipt without counters must fail validation for this marked packet.
			f.ackPath(t, id, id, []reliableWrite{w})
			require.Equal(t, protocol.ECNNon, f.recovery(id).ECNMode(true))
		}
	}
}

func TestTargetECNAdmission(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		t.Run(controller, func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				a := buildAdmissionFixtureFor(t, protocol.PerspectiveClient, nil, false, controller)
				a.supplyPeerCIDs(t)
				f := &reliableFixture{admissionFixture: a, stream: reliableStream(t, a.c)}
				target, socket := migrationTarget(t, a)
				target.conn.(*migrationRawConn).ecn = true
				openOnTarget(t, a, target, socket)
				checkTargetECN(t, f, socket, 1, protocol.ECT0)
			})
		})
	}
}

func TestTargetECNMigration(t *testing.T) {
	for _, id := range []protocol.PathID{0, 1} {
		t.Run([]string{"zero", "nonzero"}[id], func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := newReliableFixture(t, protocol.PerspectiveClient)
				if id != 0 {
					require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathNewConnectionIDFrame{PathID: 1, SequenceNumber: 1, ConnectionID: replacementPeerCID(1), StatelessResetToken: protocol.StatelessResetToken{0xab}}))
				}
				target, socket := migrationTarget(t, f.admissionFixture)
				target.conn.(*migrationRawConn).ecn = true
				migrate(t, f.admissionFixture, id, target, socket)
				checkTargetECN(t, f, socket, id, protocol.ECT0)
			})
		})
	}
}

func TestTargetECNDisabledMigration(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		a := newAdmissionFixture(t, protocol.PerspectiveClient)
		a.supplyPeerCIDs(t)
		f := &reliableFixture{admissionFixture: a, stream: reliableStream(t, a.c)}
		target, socket := migrationTarget(t, a)
		target.conn.(*migrationRawConn).ecn = true
		openOnTarget(t, a, target, socket)
		require.Equal(t, protocol.ECT0, f.recovery(1).ECNMode(true))
		require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathNewConnectionIDFrame{PathID: 1, SequenceNumber: 1, ConnectionID: replacementPeerCID(1), StatelessResetToken: protocol.StatelessResetToken{0xab}}))
		next, out := migrationTarget(t, a)
		migrate(t, a, 1, next, out)
		checkTargetECN(t, f, out, 1, protocol.ECNUnsupported)
		// A phantom mark on the disabled socket would have failed validation
		// on the counter-free ACK and would prevent testing on the next socket.
		require.NoError(t, creditIngress(t, f.tc, monotime.Now(), &wire.PathNewConnectionIDFrame{PathID: 1, SequenceNumber: 2, ConnectionID: replacementPeerCID(2), StatelessResetToken: protocol.StatelessResetToken{0xac}}))
		enabled, enabledSocket := migrationTarget(t, a)
		enabled.conn.(*migrationRawConn).ecn = true
		migrate(t, a, 1, enabled, enabledSocket)
		require.Equal(t, protocol.ECT0, f.recovery(1).ECNMode(true))
	})
}

func TestTargetECNOrdinarySwitch(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		tc, _, old := nativeProbeRecoveryConnection(t, "reno")
		c := tc.conn
		c.peerParams = &wire.TransportParameters{}
		c.mtuDiscoverer = newMTUDiscoverer(c.rttStats, 1200, protocol.MaxPacketBufferSize, nil)
		next := newNativeProbeSocket()
		target := &Transport{conn: &migrationRawConn{addr: nativeProbeAddress, ecn: true}, responses: newEndpointResponses(startNativeProbeEndpoint(t, next))}
		manager, path, cid, frame := nativeProbeClient(t, target)
		require.NoError(t, c.emission.clientProbe(cid, frame, target, nativeProbeAddress, monotime.Now()))
		synctest.Wait()
		require.Len(t, next.writes, 1)
		require.Empty(t, next.writes[0].oob)
		require.NoError(t, c.emission.consumeLocal())
		manager.HandlePathResponseFrame(&wire.PathResponseFrame{Data: nativeProbeChallenge(t, []ackhandler.Frame{frame})})
		require.NoError(t, path.Switch())
		send := func(socket *nativeProbeSocket, payload string, want protocol.ECN) protocol.PacketNumber {
			t.Helper()
			pn, _ := c.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
			require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte(payload)}))
			require.True(t, c.emission.send(monotime.Now(), true).progress)
			synctest.Wait()
			require.NoError(t, c.emission.consumeLocal())
			require.NotEmpty(t, socket.writes)
			w := socket.writes[len(socket.writes)-1]
			require.Contains(t, string(w.data), payload)
			require.Equal(t, want, c.sentPacketHandler.ECNMode(true))
			if want == protocol.ECNUnsupported {
				require.Empty(t, w.oob)
			} else {
				require.Equal(t, appendIPv4ECNMsg(nil, want), w.oob)
			}
			return pn
		}
		send(old, "switch pending", protocol.ECNUnsupported)
		tr, ok := manager.ShouldSwitchPath()
		require.True(t, ok)
		c.switchToNewPath(tr, monotime.Now())
		pn := send(next, "switch applied", protocol.ECT0)
		_, err := c.sentPacketHandler.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}, protocol.Encryption1RTT, monotime.Now())
		require.NoError(t, err)
		require.Equal(t, protocol.ECNNon, c.sentPacketHandler.ECNMode(true))
	})
}
