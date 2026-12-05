package quic

import "github.com/GridCastIO/quicquic-go/internal/ackhandler"

func (c *Conn) enableAckFrequencySender(packetCap int) {
	if packetCap == 0 || !c.handshakeConfirmed || c.peerParams == nil || c.peerParams.MinAckDelay == nil {
		return
	}
	c.emission.packer.ackFrequency = ackhandler.EnableAckFrequency(c.sentPacketHandler, packetCap, *c.peerParams.MinAckDelay, c.maxPacketSize)
}
