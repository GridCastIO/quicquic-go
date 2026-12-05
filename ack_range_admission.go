package quic

import (
	"io"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
)

// admitReceivedPacket runs after authentication and duplicate detection, while
// refusing a packet can still preserve both frame delivery and ACK history.
func (c *Conn) admitReceivedPacket(data []byte, level protocol.EncryptionLevel, path protocol.PathID, pn protocol.PacketNumber) (bool, error) {
	if path == 0 && (level == protocol.Encryption0RTT || level == protocol.Encryption1RTT) {
		allow, needsAckEliciting := c.receivedPacketHandler.AckRangeAdmission(pn)
		if !allow {
			return false, nil
		}
		if needsAckEliciting {
			ok, err := c.packetCanReleaseAckRange(data, level)
			if err != nil || !ok {
				return false, err
			}
		}
	}
	return c.admitDatagramPacket(data, level)
}

// When pending ACK-only packets occupy all but the last range, reserve that
// slot for a packet that permits sending an ACK or closes the connection.
func (c *Conn) packetCanReleaseAckRange(data []byte, level protocol.EncryptionLevel) (bool, error) {
	for len(data) > 0 {
		typ, n, err := c.frameParser.ParseType(data, level)
		if err == io.EOF { // only PADDING remains
			return false, nil
		}
		if err != nil {
			return false, err
		}
		// ParseType skips PADDING. Every other non-ACK frame either elicits
		// an acknowledgment or is a terminal CONNECTION_CLOSE. Its body is
		// validated by the normal receive path before recording this packet.
		if !typ.IsAckFrameType() {
			return true, nil
		}
		data = data[n:]
		_, n, err = c.frameParser.ParseAckFrame(typ, data, level, c.version)
		if err != nil {
			return false, err
		}
		data = data[n:]
	}
	return false, nil
}
