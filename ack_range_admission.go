package quic

import (
	"io"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

type packetAdmission uint8

const (
	packetRefused packetAdmission = iota
	packetAdmitted
	packetRefusedAfterACK
)

// admitReceivedPacket runs after authentication and duplicate detection, while
// refusing a packet can still preserve both frame delivery and ACK history.
func (c *Conn) admitReceivedPacket(data []byte, level protocol.EncryptionLevel, path protocol.PathID, pn protocol.PacketNumber, rcvTime monotime.Time) (packetAdmission, error) {
	if path == 0 && (level == protocol.Encryption0RTT || level == protocol.Encryption1RTT) {
		if level == protocol.Encryption1RTT && c.receivedPacketHandler.NeedsAckFrequencyScan(pn) {
			scan, _ := c.scanAckRangePacket(data, level, false)
			if request := scan.request; request != nil {
				if err := c.receivedPacketHandler.DeferAckFrequencyAtCapacity(request); err != nil {
					return packetRefused, err
				}
				// This carrier is unprocessed, so it will not wake the sender
				// through the run loop's usual received-packet path.
				c.scheduleSending()
				return packetRefused, nil
			}
		}
		allow, needsAckEliciting := c.receivedPacketHandler.AckRangeAdmission(pn)
		if !allow || needsAckEliciting {
			scan, err := c.scanAckRangePacket(data, level, needsAckEliciting)
			if err != nil && needsAckEliciting {
				return packetRefused, err
			}
			// At full capacity, leave CLOSE and parse errors to the normal
			// frame handler so an earlier frame retains its usual effect.
			if err == nil && !scan.admit {
				if ack := scan.standaloneAck; ack != nil {
					// Recovery can consume peer feedback even when the incoming
					// packet cannot occupy another receive range.
					progress, err := c.processAckFrame(ack, level, rcvTime)
					if err != nil {
						return packetRefused, err
					}
					if progress {
						c.recordReceiveActivity(rcvTime)
					}
					c.scheduleSending()
					return packetRefusedAfterACK, nil
				}
				return packetRefused, nil
			}
		}
	}
	admitted, err := c.admitDatagramPacket(data, level)
	if !admitted {
		return packetRefused, err
	}
	return packetAdmitted, nil
}

type ackRangePacket struct {
	request       *wire.AckFrequencyFrame
	standaloneAck *wire.AckFrame
	admit         bool
}

// Scan frame boundaries under range pressure. When the last slot is reserved
// for an eliciting packet, normal processing can resume at the first non-ACK.
func (c *Conn) scanAckRangePacket(data []byte, level protocol.EncryptionLevel, admitEliciting bool) (ackRangePacket, error) {
	var scan ackRangePacket
	for first := true; len(data) > 0; first = false {
		typ, n, err := c.frameParser.ParseType(data, level)
		if err == io.EOF { // only PADDING remains
			break
		}
		if err != nil {
			return ackRangePacket{}, err
		}
		if (admitEliciting && !typ.IsAckFrameType()) || typ == wire.FrameTypeConnectionClose || typ == wire.FrameTypeApplicationClose {
			return ackRangePacket{admit: true}, nil
		}
		data = data[n:]
		frame, n, err := c.parseAdmissionFrame(typ, data, level)
		if err != nil {
			return ackRangePacket{}, err
		}
		if first && level == protocol.Encryption1RTT && (typ == wire.FrameTypeAck || typ == wire.FrameTypeAckECN) {
			scan.standaloneAck = frame.(*wire.AckFrame)
		} else {
			scan.standaloneAck = nil
		}
		if typ == wire.FrameTypeAckFrequency && scan.request == nil {
			scan.request = frame.(*wire.AckFrequencyFrame)
		}
		data = data[n:]
	}
	return scan, nil
}
