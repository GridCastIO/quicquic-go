//go:build windows

package quic

import (
	"net"
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

// A forwarding wrapper can return a zero payload count after a successful
// Windows send. Force that result regardless of how this host completed I/O.
type windowsZeroCountForwarder struct {
	*net.UDPConn
	writes int
}

func (c *windowsZeroCountForwarder) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	c.writes++
	_, oobn, err := c.UDPConn.WriteMsgUDP(b, oob, addr)
	return 0, oobn, err
}

func TestWindowsAckFrequencyPeerConfirmsForwardedScalarWrite(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_GSO", "1")
	wrapper := &windowsZeroCountForwarder{UDPConn: newUDPConnLocalhost(t)}
	peer := newUDPConnLocalhost(t)
	raw, err := newConn(wrapper, true, false)
	require.NoError(t, err)

	conf := &Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true}
	require.NoError(t, conf.ConfigureAckFrequencyV1(true, 0))
	tc := newConfiguredEmissionTestConnection(t, false, conf)
	c := tc.conn
	c.conn = newSendConn(raw, peer.LocalAddr(), packetInfo{}, utils.DefaultLogger)
	c.initPacketEmission(c.emission.packer)
	fillProtectedAckRanges(t, &c.receivedPacketHandler)
	c.framer.QueueControlFrame(&wire.PingFrame{})
	require.NoError(t, c.triggerSending(monotime.Now()).err)
	finished := make(chan error, 1)
	go func() { finished <- c.emission.run() }()
	c.emission.drain()
	require.NoError(t, <-finished)
	require.Equal(t, 1, wrapper.writes)

	const nextDisjoint protocol.PacketNumber = 130
	canAdmit := func() bool {
		require.False(t, c.receivedPacketHandler.IsPotentiallyDuplicateOnPath(0, nextDisjoint))
		allow, _ := c.receivedPacketHandler.AckRangeAdmission(nextDisjoint)
		return allow
	}
	require.False(t, canAdmit(), "a zero count cannot establish which ranges reached the socket")

	// Decode the peer's copy after the writer has released its original buffer.
	buf := make([]byte, protocol.MaxPacketBufferSize)
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(scaleDuration(5*time.Second))))
	n, from, err := peer.ReadFromUDP(buf)
	require.NoError(t, err)
	header, carrier, _, _, err := wire.ParseShortHeader(buf[:n], c.connIDManager.Get().Len())
	require.NoError(t, err)
	frames := buf[header : n-7] // transparent sealer from newConfiguredEmissionTestConnection
	parser := wire.NewFrameParser(false, false, true)
	typ, k, err := parser.ParseType(frames, protocol.Encryption1RTT)
	require.NoError(t, err)
	require.True(t, typ.IsAckFrameType())
	report, l, err := parser.ParseAckFrame(typ, frames[k:], protocol.Encryption1RTT, protocol.Version1)
	require.NoError(t, err)
	require.Len(t, report.AckRanges, protocol.MaxNumAckRanges)
	for i := range protocol.MaxNumAckRanges {
		require.True(t, report.AcksPacket(protocol.PacketNumber(2*i)))
	}
	typ, _, err = parser.ParseType(frames[k+l:], protocol.Encryption1RTT)
	require.NoError(t, err)
	require.Equal(t, wire.FrameTypePing, typ)

	received := ackhandler.NewReceivedPacketHandler(utils.DefaultLogger)
	at := monotime.Now()
	require.NoError(t, received.ReceivedPacket(carrier, protocol.ECNNon, protocol.Encryption1RTT, at, true))
	ack := received.GetAckFrame(protocol.Encryption1RTT, at, false)
	require.NotNil(t, ack)
	// Packet 127 extends the newest reported range. Its arrival alone cannot
	// free a range slot by closing a gap.
	reply, err := wire.AppendShortHeader(nil, tc.srcConnID, 127, protocol.PacketNumberLen2, protocol.KeyPhaseZero)
	require.NoError(t, err)
	reply, err = ack.Append(reply, protocol.Version1)
	require.NoError(t, err)
	_, err = peer.WriteToUDP(reply, from)
	require.NoError(t, err)
	require.NoError(t, wrapper.SetReadDeadline(time.Now().Add(scaleDuration(5*time.Second))))
	n, _, err = wrapper.ReadFromUDP(buf)
	require.NoError(t, err)
	header, pn, _, _, err := wire.ParseShortHeader(buf[:n], tc.srcConnID.Len())
	require.NoError(t, err)
	_, _, err = c.handleUnpackedShortHeaderPacket(tc.srcConnID, pn, buf[header:n], protocol.ECNNon, monotime.Now(), nil)
	require.NoError(t, err)
	require.True(t, canAdmit(), "the peer confirmed the exact carrier")
}
