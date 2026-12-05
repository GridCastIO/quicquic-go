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
			if request, _ := c.scanAckRangePacket(data, level); request != nil {
				if err := c.receivedPacketHandler.DeferAckFrequencyAtCapacity(request); err != nil {
					return false, err
				}
				// This carrier is unprocessed, so it will not wake the sender
				// through the run loop's usual received-packet path.
				c.scheduleSending()
				return false, nil
			}
		}
		allow, needsAckEliciting := c.receivedPacketHandler.AckRangeAdmission(pn)
		if !allow {
			// CLOSE and malformed frames end processing before this packet
			// enters the history. Let the normal handler determine the cause.
			if _, terminal := c.scanAckRangePacket(data, level); !terminal {
				return false, nil
			}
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

// At full history, identify a first request or a packet that will terminate
// normal frame processing. Parsing frame boundaries here has no side effects.
func (c *Conn) scanAckRangePacket(data []byte, level protocol.EncryptionLevel) (request *wire.AckFrequencyFrame, terminal bool) {
	for len(data) > 0 {
		typ, n, err := c.frameParser.ParseType(data, level)
		if err == io.EOF { // only PADDING remains
			break
		}
		if err != nil {
			return nil, true
		}
		data = data[n:]
		frame, n, err := c.parseAdmissionFrame(typ, data, level)
		if err != nil || typ == wire.FrameTypeConnectionClose || typ == wire.FrameTypeApplicationClose {
			return nil, true
		}
		if typ == wire.FrameTypeAckFrequency && request == nil {
			request = frame.(*wire.AckFrequencyFrame)
		}
		data = data[n:]
	}
	return request, false
}
