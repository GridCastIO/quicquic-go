package quic

import (
	"io"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

// admitDatagramPacket runs after authentication and duplicate detection, before
// any frame handling or acknowledgment. The connection goroutine is the only
// receive-queue producer; concurrent application reads can only make more room.
// The encrypted backlog's one-payload estimate is insufficient for packed jumbo
// packets, so weigh those packets by their actual DATAGRAM count here.
func (c *Conn) admitDatagramPacket(data []byte, encLevel protocol.EncryptionLevel) (bool, error) {
	if !c.config.EnableDatagrams || c.packetCeiling.size() <= protocol.MaxPacketBufferSize ||
		(encLevel != protocol.Encryption0RTT && encLevel != protocol.Encryption1RTT) {
		return true, nil
	}
	room := maxDatagramRcvQueueLen - c.datagramQueue.receiveQueueLen()
	// Even an empty DATAGRAM consumes a type byte. Avoid a second parse when
	// the remaining capacity can hold every possible frame in this payload.
	if len(data) <= room {
		return true, nil
	}
	count := 0
	for len(data) > 0 {
		typ, n, err := c.frameParser.ParseType(data, encLevel)
		if err == io.EOF {
			break
		}
		if err != nil {
			return false, err
		}
		data = data[n:]
		_, n, err = c.parseAdmissionFrame(typ, data, encLevel)
		if typ.IsDatagramFrameType() {
			count++
		}
		if err != nil {
			return false, err
		}
		data = data[n:]
	}
	return count <= room, nil
}

// parseAdmissionFrame advances across one frame without mutating connection
// state. STREAM frames need only their length and never borrow a pooled frame.
func (c *Conn) parseAdmissionFrame(typ wire.FrameType, data []byte, level protocol.EncryptionLevel) (wire.Frame, int, error) {
	switch {
	case typ.IsDatagramFrameType():
		return c.frameParser.ParseDatagramFrame(typ, data, c.version)
	case typ.IsStreamFrameType():
		n, err := c.frameParser.SkipStreamFrame(typ, data, c.version)
		return nil, n, err
	case typ.IsAckFrameType():
		return c.frameParser.ParseAckFrame(typ, data, level, c.version)
	default:
		return c.frameParser.ParseLessCommonFrame(typ, data, c.version)
	}
}
