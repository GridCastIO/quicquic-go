package quic

import (
	"io"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

// admitReceivedPacket runs after authentication and duplicate detection, while
// refusing a packet can still preserve both frame delivery and ACK history.
func (c *Conn) admitReceivedPacket(data []byte, level protocol.EncryptionLevel, path protocol.PathID, pn protocol.PacketNumber) (bool, error) {
	if path == 0 && (level == protocol.Encryption0RTT || level == protocol.Encryption1RTT) {
		if level == protocol.Encryption1RTT && c.receivedPacketHandler.NeedsAckFrequencyScan(pn) {
			if request := c.firstAckFrequencyRequest(data); request != nil {
				return false, c.receivedPacketHandler.DeferAckFrequencyAtCapacity(request)
			}
		}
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

// At a full pre-request history, only the transition to negotiated behavior
// needs room to preserve all previous ranges. Parse frame boundaries without
// applying them; ordinary, terminal and malformed packets retain normal processing.
func (c *Conn) firstAckFrequencyRequest(data []byte) *wire.AckFrequencyFrame {
	var request *wire.AckFrequencyFrame
	for len(data) > 0 {
		typ, n, err := c.frameParser.ParseType(data, protocol.Encryption1RTT)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil
		}
		data = data[n:]
		frame, n, err := c.parseAdmissionFrame(typ, data, protocol.Encryption1RTT)
		if err != nil || typ == wire.FrameTypeConnectionClose || typ == wire.FrameTypeApplicationClose {
			return nil
		}
		if typ == wire.FrameTypeAckFrequency && request == nil {
			request = frame.(*wire.AckFrequencyFrame)
		}
		data = data[n:]
	}
	return request
}
