package wire

import (
	"errors"
	"io"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/quicvarint"
)

// A StreamFrame of QUIC
type StreamFrame struct {
	StreamID       protocol.StreamID
	Offset         protocol.ByteCount
	Data           []byte
	Fin            bool
	DataLenPresent bool

	fromPool bool
}

func ParseStreamFrame(b []byte, typ FrameType, _ protocol.Version) (*StreamFrame, int, error) {
	return parseStreamFrame(b, typ, protocol.MaxPacketBufferSize)
}

func parseStreamFrame(b []byte, typ FrameType, maxDataLen protocol.ByteCount) (*StreamFrame, int, error) {
	layout, err := decodeStreamFrame(b, typ, maxDataLen)
	if err != nil {
		return nil, 0, err
	}

	dataLen := layout.dataEnd - layout.dataStart
	var frame *StreamFrame
	if dataLen < protocol.MinStreamFrameBufferSize {
		frame = &StreamFrame{}
		if dataLen > 0 {
			frame.Data = make([]byte, dataLen)
		}
	} else {
		frame = GetStreamFrameForSize(protocol.ByteCount(dataLen))
		frame.Data = frame.Data[:dataLen]
	}

	frame.StreamID = layout.streamID
	frame.Offset = layout.offset
	frame.Fin = typ&0b1 != 0
	frame.DataLenPresent = typ&0b10 != 0
	if dataLen > 0 {
		copy(frame.Data, b[layout.dataStart:])
	}
	return frame, layout.dataEnd, nil
}

// streamFrameLayout describes validated byte positions and fields without retaining the input.
type streamFrameLayout struct {
	streamID  protocol.StreamID
	offset    protocol.ByteCount
	dataStart int
	dataEnd   int
}

func decodeStreamFrame(b []byte, typ FrameType, maxDataLen protocol.ByteCount) (streamFrameLayout, error) {
	startLen := len(b)
	streamID, n, err := quicvarint.Parse(b)
	if err != nil {
		return streamFrameLayout{}, replaceUnexpectedEOF(err)
	}
	b = b[n:]
	var offset uint64
	if typ&0b100 != 0 {
		offset, n, err = quicvarint.Parse(b)
		if err != nil {
			return streamFrameLayout{}, replaceUnexpectedEOF(err)
		}
		b = b[n:]
	}

	dataLen := uint64(len(b)) // With no LEN field, the rest of the packet is data.
	if typ&0b10 != 0 {
		dataLen, n, err = quicvarint.Parse(b)
		if err != nil {
			return streamFrameLayout{}, replaceUnexpectedEOF(err)
		}
		b = b[n:]
		if dataLen > uint64(len(b)) {
			return streamFrameLayout{}, io.EOF
		}
	}
	// The configured ceiling cannot make a payload larger than the jumbo pool's buffer valid.
	if dataLen > uint64(maxDataLen) || dataLen > maxStreamFrameBufferSize {
		return streamFrameLayout{}, io.EOF
	}
	if offset+dataLen > uint64(protocol.MaxByteCount) {
		return streamFrameLayout{}, errors.New("stream data overflows maximum offset")
	}
	dataStart := startLen - len(b)
	return streamFrameLayout{protocol.StreamID(streamID), protocol.ByteCount(offset), dataStart, dataStart + int(dataLen)}, nil
}

func (f *StreamFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	if len(f.Data) == 0 && !f.Fin {
		return nil, errors.New("StreamFrame: attempting to write empty frame without FIN")
	}

	typ := byte(0x8)
	if f.Fin {
		typ ^= 0b1
	}
	hasOffset := f.Offset != 0
	if f.DataLenPresent {
		typ ^= 0b10
	}
	if hasOffset {
		typ ^= 0b100
	}
	b = append(b, typ)
	b = quicvarint.Append(b, uint64(f.StreamID))
	if hasOffset {
		b = quicvarint.Append(b, uint64(f.Offset))
	}
	if f.DataLenPresent {
		b = quicvarint.Append(b, uint64(f.DataLen()))
	}
	b = append(b, f.Data...)
	return b, nil
}

// Length returns the total length of the STREAM frame
func (f *StreamFrame) Length(protocol.Version) protocol.ByteCount {
	length := 1 + quicvarint.Len(uint64(f.StreamID))
	if f.Offset != 0 {
		length += quicvarint.Len(uint64(f.Offset))
	}
	if f.DataLenPresent {
		length += quicvarint.Len(uint64(f.DataLen()))
	}
	return protocol.ByteCount(length) + f.DataLen()
}

// DataLen gives the length of data in bytes
func (f *StreamFrame) DataLen() protocol.ByteCount {
	return protocol.ByteCount(len(f.Data))
}

// MaxDataLen returns the maximum data length
// If 0 is returned, writing will fail (a STREAM frame must contain at least 1 byte of data).
func (f *StreamFrame) MaxDataLen(maxSize protocol.ByteCount, _ protocol.Version) protocol.ByteCount {
	headerLen := 1 + protocol.ByteCount(quicvarint.Len(uint64(f.StreamID)))
	if f.Offset != 0 {
		headerLen += protocol.ByteCount(quicvarint.Len(uint64(f.Offset)))
	}
	if f.DataLenPresent {
		// Pretend that the data size will be 1 byte.
		// If it turns out that varint encoding the length will consume 2 bytes, we need to adjust the data length afterward
		headerLen++
	}
	if headerLen > maxSize {
		return 0
	}
	maxDataLen := maxSize - headerLen
	if f.DataLenPresent && quicvarint.Len(uint64(maxDataLen)) != 1 {
		maxDataLen--
	}
	return maxDataLen
}

// MaybeSplitOffFrame splits a frame such that it is not bigger than n bytes.
// It returns if the frame was actually split.
// The frame might not be split if:
// * the size is large enough to fit the whole frame
// * the size is too small to fit even a 1-byte frame. In that case, the frame returned is nil.
func (f *StreamFrame) MaybeSplitOffFrame(maxSize protocol.ByteCount, version protocol.Version) (*StreamFrame, bool /* was splitting required */) {
	if maxSize >= f.Length(version) {
		return nil, false
	}

	n := f.MaxDataLen(maxSize, version)
	if n == 0 {
		return nil, true
	}

	rem := f.DataLen() - n
	var new *StreamFrame
	if rem < protocol.MinStreamFrameBufferSize {
		// Don't use a pooled buffer for a small remainder, see MinStreamFrameBufferSize.
		new = &StreamFrame{Data: make([]byte, rem)}
	} else {
		new = GetStreamFrameForSize(rem)
		new.Data = new.Data[:rem]
	}
	if n <= protocol.MaxPacketBufferSize && cap(f.Data) > int(protocol.MaxPacketBufferSize) {
		// A small retransmission must not retain the jumbo backing buffer.
		prefix := GetStreamFrame()
		prefix.Data = prefix.Data[:n]
		copy(prefix.Data, f.Data[:n])
		copy(new.Data, f.Data[n:])
		f.Data, new.Data = new.Data, f.Data
		f.fromPool, new.fromPool = new.fromPool, f.fromPool
		new.PutBack()
		new = prefix
	} else {
		// Keep the original buffer for the prefix and copy only the tail.
		new.Data, f.Data = f.Data, new.Data
		new.fromPool, f.fromPool = f.fromPool, new.fromPool
		copy(f.Data, new.Data[n:])
		new.Data = new.Data[:n]
	}
	new.StreamID = f.StreamID
	new.Offset = f.Offset
	new.Fin = false
	new.DataLenPresent = f.DataLenPresent

	f.Offset += n

	return new, true
}

func (f *StreamFrame) PutBack() {
	putStreamFrame(f)
}
