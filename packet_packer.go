package quic

import (
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/handshake"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

var errNothingToPack = errors.New("nothing to pack")

type sealer interface {
	EncryptHeader(sample []byte, firstByte *byte, pnBytes []byte)
	Overhead() int
}

type payload struct {
	streamFrames      []ackhandler.StreamFrame
	frames            []ackhandler.Frame
	ack               *wire.AckFrame
	length            protocol.ByteCount
	newCryptoStart    int // [newCryptoStart:newCryptoEnd] in frames are newly sent 1-RTT CRYPTO frames
	newCryptoEnd      int
	discardedDatagram bool // an oversized DATAGRAM was discarded using the peeked CID header size
}

type longHeaderPacket struct {
	context      ackhandler.PacketContext
	header       *wire.ExtendedHeader
	ack          *wire.AckFrame
	frames       []ackhandler.Frame
	streamFrames []ackhandler.StreamFrame // only used for 0-RTT packets

	length protocol.ByteCount
}

type shortHeaderPacket struct {
	Context              ackhandler.PacketContext
	PacketNumber         protocol.PacketNumber
	Frames               []ackhandler.Frame
	StreamFrames         []ackhandler.StreamFrame
	Ack                  *wire.AckFrame
	Length               protocol.ByteCount
	IsPathMTUProbePacket bool
	IsPathProbePacket    bool

	// used for logging
	DestConnID      protocol.ConnectionID
	PacketNumberLen protocol.PacketNumberLen
	KeyPhase        protocol.KeyPhaseBit
}

// shortHeaderSeal contains serialization state without a second packet value.
type shortHeaderSeal struct {
	bufferStart   int
	payloadOffset protocol.ByteCount
	length        protocol.ByteCount
	sealer        sealer
}

// Length includes the authentication tag; buffer storage remains plaintext until
// commitment. Abandoning this value consumes no packet number or AEAD nonce.
type preparedShortHeaderPacket struct {
	shortHeaderPacket
	bufferStart   int
	payloadOffset protocol.ByteCount
	sealer        sealer
}

func (p *shortHeaderPacket) IsAckEliciting() bool { return ackhandler.HasAckElicitingFrames(p.Frames) }

type coalescedPacket struct {
	buffer         *packetBuffer
	longHdrPackets []*longHeaderPacket
	shortHdrPacket *shortHeaderPacket
}

// IsOnlyShortHeaderPacket says if this packet only contains a short header packet (and no long header packets).
func (p *coalescedPacket) IsOnlyShortHeaderPacket() bool {
	return len(p.longHdrPackets) == 0 && p.shortHdrPacket != nil
}

func (p *longHeaderPacket) EncryptionLevel() protocol.EncryptionLevel {
	//nolint:exhaustive // Will never be called for Retry packets (and they don't have encrypted data).
	switch p.header.Type {
	case protocol.PacketTypeInitial:
		return protocol.EncryptionInitial
	case protocol.PacketTypeHandshake:
		return protocol.EncryptionHandshake
	case protocol.PacketType0RTT:
		return protocol.Encryption0RTT
	default:
		panic("can't determine encryption level")
	}
}

func (p *longHeaderPacket) IsAckEliciting() bool { return ackhandler.HasAckElicitingFrames(p.frames) }

type packetNumberManager interface {
	PeekPacketNumber(protocol.EncryptionLevel) (protocol.PacketNumber, protocol.PacketNumberLen)
	PopPacketNumber(protocol.EncryptionLevel) protocol.PacketNumber
}

type sealingManager interface {
	GetInitialSealer() (handshake.LongHeaderSealer, error)
	GetHandshakeSealer() (handshake.LongHeaderSealer, error)
	Get0RTTSealer() (handshake.LongHeaderSealer, error)
	Get1RTTSealer() (handshake.ShortHeaderSealer, error)
}

type frameSource interface {
	HasData() bool
	AppendControlFrames([]ackhandler.Frame, protocol.ByteCount, monotime.Time, protocol.Version) ([]ackhandler.Frame, protocol.ByteCount)
	AppendStreamFrames([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount, protocol.Version) ([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount)
}

type ackFrameSource interface {
	GetAckFrame(_ protocol.EncryptionLevel, now monotime.Time, onlyIfQueued bool) *wire.AckFrame
}

type destConnIDSource interface {
	Get() protocol.ConnectionID
	Peek() (protocol.ConnectionID, bool)
}

type packetPacker struct {
	srcConnID          protocol.ConnectionID
	destConnID         destConnIDSource
	pathZeroGeneration *uint64

	perspective protocol.Perspective
	cryptoSetup sealingManager

	cryptoStreamManager *cryptoStreamManager

	token []byte

	pnManager              packetNumberManager
	framer                 frameSource
	ackFrequency           *ackhandler.AckFrequencySender
	needsAckSubmissionPing func() bool
	selectedAckNeedsPing   func() bool
	acks                   ackFrameSource
	datagramQueue          *datagramQueue
	// holdDatagrams keeps a frame that doesn't fit queued, since another path or a
	// fresh packet may carry it. Emission alone drops one once no path can. It is
	// set only with path admission; ordinary connections discard as before.
	holdDatagrams       bool
	retransmissionQueue *retransmissionQueue
	rand                rand.Rand

	// numNonAckElicitingAcks counts path zero's consecutive non-ack-eliciting
	// packets; each nonzero route keeps its own count (see pingCount).
	numNonAckElicitingAcks int
	// multipath is set with path admission. Every carrier there counts its periodic
	// PING by one rule, under which any ack-eliciting packet resets the count.
	multipath bool
}

// pingCount is the periodic-PING count of the packet's carrier. Path zero, the
// nil route, keeps the packer's field, so an ordinary connection's only carrier
// counts as before. Another carrier's packets never touch it.
func (p *packetPacker) pingCount(route *pathRoute) *int {
	if route != nil {
		return &route.numNonAckElicitingAcks
	}
	return &p.numNonAckElicitingAcks
}

// carrierOf is the path a packet on route leaves on.
func carrierOf(route *pathRoute) protocol.PathID {
	if route != nil {
		return route.context.PathID
	}
	return 0
}

func newPacketPacker(
	srcConnID protocol.ConnectionID,
	destConnID destConnIDSource,
	cryptoStreamManager *cryptoStreamManager,
	packetNumberManager packetNumberManager,
	retransmissionQueue *retransmissionQueue,
	cryptoSetup sealingManager,
	framer frameSource,
	acks ackFrameSource,
	datagramQueue *datagramQueue,
	perspective protocol.Perspective,
) *packetPacker {
	var b [16]byte
	_, _ = crand.Read(b[:])

	return &packetPacker{
		cryptoSetup:         cryptoSetup,
		destConnID:          destConnID,
		srcConnID:           srcConnID,
		cryptoStreamManager: cryptoStreamManager,
		retransmissionQueue: retransmissionQueue,
		datagramQueue:       datagramQueue,
		perspective:         perspective,
		framer:              framer,
		acks:                acks,
		rand:                *rand.New(rand.NewPCG(binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:]))),
		pnManager:           packetNumberManager,
	}
}

// pathZeroContext is the single ordinary-path adapter. The connection owns
// tuple changes; constructed packets retain a value snapshot through registration.
func (p *packetPacker) pathZeroContext() ackhandler.PacketContext {
	var generation uint64
	if p.pathZeroGeneration != nil {
		generation = *p.pathZeroGeneration
	}
	return ackhandler.PacketContext{TupleGeneration: generation}
}

// PackConnectionClose packs a packet that closes the connection with a transport error.
func (p *packetPacker) PackConnectionClose(e *qerr.TransportError, maxPacketSize protocol.ByteCount, v protocol.Version) (*coalescedPacket, error) {
	var reason string
	// don't send details of crypto errors
	if !e.ErrorCode.IsCryptoError() {
		reason = e.ErrorMessage
	}
	return p.packConnectionClose(false, uint64(e.ErrorCode), e.FrameType, reason, maxPacketSize, v)
}

// PackApplicationClose packs a packet that closes the connection with an application error.
func (p *packetPacker) PackApplicationClose(e *qerr.ApplicationError, maxPacketSize protocol.ByteCount, v protocol.Version) (*coalescedPacket, error) {
	return p.packConnectionClose(true, uint64(e.ErrorCode), 0, e.ErrorMessage, maxPacketSize, v)
}

// PackPathClose packs a close under a selected path's identity. It is a short header
// packet, because a nonzero path exists only after the handshake.
func (p *packetPacker) PackPathClose(route *pathRoute, frame *wire.ConnectionCloseFrame, maxPacketSize protocol.ByteCount, v protocol.Version) (shortHeaderPacket, *packetBuffer, error) {
	sealer, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return shortHeaderPacket{}, nil, err
	}
	context, numbers, connID, _ := p.peekShortHeaderIdentity(route)
	pn, pnLen := numbers.PeekPacketNumber(protocol.Encryption1RTT)
	pl := payload{frames: []ackhandler.Frame{{Frame: frame}}, length: frame.Length(v)}
	if size := p.shortHeaderPacketLength(connID, pnLen, pl) + protocol.ByteCount(sealer.Overhead()); size > maxPacketSize {
		return shortHeaderPacket{}, nil, fmt.Errorf("packet too large (%d bytes, allowed %d bytes)", size, maxPacketSize)
	}
	connID = p.commitShortHeaderConnID(route, connID)
	buffer := getPacketBufferForCeiling(packetCeiling(maxPacketSize))
	packet, err := p.appendShortHeaderPacket(context, buffer, connID, pn, pnLen, sealer.KeyPhase(), pl, 0, maxPacketSize, sealer, false, v)
	if err != nil {
		buffer.Release()
		return shortHeaderPacket{}, nil, err
	}
	return packet, buffer, nil
}

func (p *packetPacker) packConnectionClose(
	isApplicationError bool,
	errorCode uint64,
	frameType uint64,
	reason string,
	maxPacketSize protocol.ByteCount,
	v protocol.Version,
) (*coalescedPacket, error) {
	context := p.pathZeroContext()
	var sealers [4]sealer
	var hdrs [3]*wire.ExtendedHeader
	var payloads [4]payload
	var size protocol.ByteCount
	var connID protocol.ConnectionID
	var oneRTTPacketNumber protocol.PacketNumber
	var oneRTTPacketNumberLen protocol.PacketNumberLen
	var keyPhase protocol.KeyPhaseBit // only set for 1-RTT
	var numLongHdrPackets uint8
	encLevels := [4]protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake, protocol.Encryption0RTT, protocol.Encryption1RTT}
	for i, encLevel := range encLevels {
		if p.perspective == protocol.PerspectiveServer && encLevel == protocol.Encryption0RTT {
			continue
		}
		ccf := &wire.ConnectionCloseFrame{
			IsApplicationError: isApplicationError,
			ErrorCode:          errorCode,
			FrameType:          frameType,
			ReasonPhrase:       reason,
		}
		// don't send application errors in Initial or Handshake packets
		if isApplicationError && (encLevel == protocol.EncryptionInitial || encLevel == protocol.EncryptionHandshake) {
			ccf.IsApplicationError = false
			ccf.ErrorCode = uint64(qerr.ApplicationErrorErrorCode)
			ccf.ReasonPhrase = ""
		}
		pl := payload{
			frames: []ackhandler.Frame{{Frame: ccf}},
			length: ccf.Length(v),
		}

		var sealer sealer
		var err error
		switch encLevel {
		case protocol.EncryptionInitial:
			sealer, err = p.cryptoSetup.GetInitialSealer()
		case protocol.EncryptionHandshake:
			sealer, err = p.cryptoSetup.GetHandshakeSealer()
		case protocol.Encryption0RTT:
			sealer, err = p.cryptoSetup.Get0RTTSealer()
		case protocol.Encryption1RTT:
			var s handshake.ShortHeaderSealer
			s, err = p.cryptoSetup.Get1RTTSealer()
			if err == nil {
				keyPhase = s.KeyPhase()
			}
			sealer = s
		}
		if err == handshake.ErrKeysNotYetAvailable || err == handshake.ErrKeysDropped {
			continue
		}
		if err != nil {
			return nil, err
		}
		sealers[i] = sealer
		var hdr *wire.ExtendedHeader
		if encLevel == protocol.Encryption1RTT {
			connID = p.destConnID.Get()
			oneRTTPacketNumber, oneRTTPacketNumberLen = p.pnManager.PeekPacketNumber(protocol.Encryption1RTT)
			size += p.shortHeaderPacketLength(connID, oneRTTPacketNumberLen, pl) + protocol.ByteCount(sealer.Overhead())
		} else {
			hdr = p.getLongHeader(encLevel, v)
			hdrs[i] = hdr
			size += p.longHeaderPacketLength(hdr, pl, v) + protocol.ByteCount(sealer.Overhead())
			numLongHdrPackets++
		}
		payloads[i] = pl
	}
	if size > maxPacketSize {
		return nil, fmt.Errorf("packet too large (%d bytes, allowed %d bytes)", size, maxPacketSize)
	}
	buffer := getPacketBufferForCeiling(packetCeiling(maxPacketSize))
	packet := &coalescedPacket{
		buffer:         buffer,
		longHdrPackets: make([]*longHeaderPacket, 0, numLongHdrPackets),
	}
	for i, encLevel := range encLevels {
		if sealers[i] == nil {
			continue
		}
		if encLevel == protocol.Encryption1RTT {
			shp, err := p.appendShortHeaderPacket(context, buffer, connID, oneRTTPacketNumber, oneRTTPacketNumberLen, keyPhase, payloads[i], 0, maxPacketSize, sealers[i], false, v)
			if err != nil {
				buffer.Release()
				return nil, err
			}
			packet.shortHdrPacket = &shp
		} else {
			var paddingLen protocol.ByteCount
			if encLevel == protocol.EncryptionInitial {
				paddingLen = p.initialPaddingLen(payloads[i].frames, size, maxPacketSize)
			}
			longContext := ackhandler.PacketContext{}
			if encLevel == protocol.Encryption0RTT {
				longContext = context
			}
			longHdrPacket, err := p.appendLongHeaderPacket(longContext, buffer, hdrs[i], payloads[i], paddingLen, encLevel, sealers[i], v)
			if err != nil {
				buffer.Release()
				return nil, err
			}
			packet.longHdrPackets = append(packet.longHdrPackets, longHdrPacket)
		}
	}
	return packet, nil
}

// longHeaderPacketLength calculates the length of a serialized long header packet.
// It takes into account that packets that have a tiny payload need to be padded,
// such that len(payload) + packet number len >= 4 + AEAD overhead
func (p *packetPacker) longHeaderPacketLength(hdr *wire.ExtendedHeader, pl payload, v protocol.Version) protocol.ByteCount {
	var paddingLen protocol.ByteCount
	pnLen := protocol.ByteCount(hdr.PacketNumberLen)
	if pl.length < 4-pnLen {
		paddingLen = 4 - pnLen - pl.length
	}
	return hdr.GetLength(v) + pl.length + paddingLen
}

// shortHeaderPaddingLen reserves enough bytes before the protection tag for
// the header protection sample, including when the packet payload is tiny.
func shortHeaderPaddingLen(pnLen protocol.PacketNumberLen, payloadLen protocol.ByteCount) protocol.ByteCount {
	return max(0, 4-protocol.ByteCount(pnLen)-payloadLen)
}

// shortHeaderPacketLength includes header protection padding and excludes the AEAD tag.
func (p *packetPacker) shortHeaderPacketLength(connID protocol.ConnectionID, pnLen protocol.PacketNumberLen, pl payload) protocol.ByteCount {
	return wire.ShortHeaderLen(connID, pnLen) + pl.length + shortHeaderPaddingLen(pnLen, pl.length)
}

// size is the expected size of the packet, if no padding was applied.
func (p *packetPacker) initialPaddingLen(frames []ackhandler.Frame, currentSize, maxPacketSize protocol.ByteCount) protocol.ByteCount {
	// For the server, only ack-eliciting Initial packets need to be padded.
	if p.perspective == protocol.PerspectiveServer && !ackhandler.HasAckElicitingFrames(frames) {
		return 0
	}
	if currentSize >= maxPacketSize {
		return 0
	}
	return maxPacketSize - currentSize
}

// PackCoalescedPacket packs a new packet.
// It packs an Initial / Handshake if there is data to send in these packet number spaces.
// It should only be called before the handshake is confirmed.
func (p *packetPacker) PackCoalescedPacket(onlyAck bool, maxSize protocol.ByteCount, now monotime.Time, v protocol.Version) (*coalescedPacket, error) {
	context := p.pathZeroContext()
	var (
		initialHdr, handshakeHdr, zeroRTTHdr                            *wire.ExtendedHeader
		initialPayload, handshakePayload, zeroRTTPayload, oneRTTPayload payload
		oneRTTPacketNumber                                              protocol.PacketNumber
		oneRTTPacketNumberLen                                           protocol.PacketNumberLen
	)
	// Try packing an Initial packet.
	initialSealer, err := p.cryptoSetup.GetInitialSealer()
	if err != nil && err != handshake.ErrKeysDropped {
		return nil, err
	}
	var size protocol.ByteCount
	if initialSealer != nil {
		initialHdr, initialPayload = p.maybeGetCryptoPacket(
			maxSize-protocol.ByteCount(initialSealer.Overhead()),
			protocol.EncryptionInitial,
			now,
			false,
			onlyAck,
			v,
		)
		if initialPayload.length > 0 {
			size += p.longHeaderPacketLength(initialHdr, initialPayload, v) + protocol.ByteCount(initialSealer.Overhead())
		}
	}

	// Add a Handshake packet.
	var handshakeSealer sealer
	if (onlyAck && size == 0) || (!onlyAck && size < maxSize-protocol.MinCoalescedPacketSize) {
		var err error
		handshakeSealer, err = p.cryptoSetup.GetHandshakeSealer()
		if err != nil && err != handshake.ErrKeysDropped && err != handshake.ErrKeysNotYetAvailable {
			return nil, err
		}
		if handshakeSealer != nil {
			handshakeHdr, handshakePayload = p.maybeGetCryptoPacket(
				maxSize-size-protocol.ByteCount(handshakeSealer.Overhead()),
				protocol.EncryptionHandshake,
				now,
				false,
				onlyAck,
				v,
			)
			if handshakePayload.length > 0 {
				s := p.longHeaderPacketLength(handshakeHdr, handshakePayload, v) + protocol.ByteCount(handshakeSealer.Overhead())
				size += s
			}
		}
	}

	// Add a 0-RTT / 1-RTT packet.
	var zeroRTTSealer sealer
	var oneRTTSealer handshake.ShortHeaderSealer
	var connID protocol.ConnectionID
	var oneRTTConnIDCommitted bool
	var oneRTTWillRotate bool
	var kp protocol.KeyPhaseBit
	if (onlyAck && size == 0) || (!onlyAck && size < maxSize-protocol.MinCoalescedPacketSize) {
		var err error
		oneRTTSealer, err = p.cryptoSetup.Get1RTTSealer()
		if err != nil && err != handshake.ErrKeysDropped && err != handshake.ErrKeysNotYetAvailable {
			return nil, err
		}
		if err == nil { // 1-RTT
			kp = oneRTTSealer.KeyPhase()
			connID, oneRTTWillRotate = p.destConnID.Peek()
			oneRTTPacketNumber, oneRTTPacketNumberLen = p.pnManager.PeekPacketNumber(protocol.Encryption1RTT)
			oneRTTPayload, connID, oneRTTConnIDCommitted = p.selectShortHeaderPayload(
				nil, ackhandler.AckCarriage{}, oneRTTSealer, connID, oneRTTWillRotate, oneRTTPacketNumberLen, maxSize,
				shortHeaderSend{onlyAck: onlyAck, preceding: size}, now, v, nil,
			)
			if oneRTTPayload.length > 0 {
				size += p.shortHeaderPacketLength(connID, oneRTTPacketNumberLen, oneRTTPayload) + protocol.ByteCount(oneRTTSealer.Overhead())
			}
		} else if p.perspective == protocol.PerspectiveClient && !onlyAck { // 0-RTT packets can't contain ACK frames
			var err error
			zeroRTTSealer, err = p.cryptoSetup.Get0RTTSealer()
			if err != nil && err != handshake.ErrKeysDropped && err != handshake.ErrKeysNotYetAvailable {
				return nil, err
			}
			if zeroRTTSealer != nil {
				zeroRTTHdr, zeroRTTPayload = p.maybeGetAppDataPacketFor0RTT(zeroRTTSealer, maxSize-size, now, v)
				if zeroRTTPayload.length > 0 {
					size += p.longHeaderPacketLength(zeroRTTHdr, zeroRTTPayload, v) + protocol.ByteCount(zeroRTTSealer.Overhead())
				}
			}
		}
	}

	if initialPayload.length == 0 && handshakePayload.length == 0 && zeroRTTPayload.length == 0 && oneRTTPayload.length == 0 {
		return nil, nil
	}

	if size > maxSize {
		return nil, fmt.Errorf("packet too large (%d bytes, allowed %d bytes)", size, maxSize)
	}
	buffer := getPacketBufferForCeiling(packetCeiling(maxSize))
	packet := &coalescedPacket{
		buffer:         buffer,
		longHdrPackets: make([]*longHeaderPacket, 0, 3),
	}
	if initialPayload.length > 0 {
		padding := p.initialPaddingLen(initialPayload.frames, size, maxSize)
		cont, err := p.appendLongHeaderPacket(ackhandler.PacketContext{}, buffer, initialHdr, initialPayload, padding, protocol.EncryptionInitial, initialSealer, v)
		if err != nil {
			buffer.Release()
			return nil, err
		}
		packet.longHdrPackets = append(packet.longHdrPackets, cont)
	}
	if handshakePayload.length > 0 {
		cont, err := p.appendLongHeaderPacket(ackhandler.PacketContext{}, buffer, handshakeHdr, handshakePayload, 0, protocol.EncryptionHandshake, handshakeSealer, v)
		if err != nil {
			buffer.Release()
			return nil, err
		}
		packet.longHdrPackets = append(packet.longHdrPackets, cont)
	}
	if zeroRTTPayload.length > 0 {
		longHdrPacket, err := p.appendLongHeaderPacket(context, buffer, zeroRTTHdr, zeroRTTPayload, 0, protocol.Encryption0RTT, zeroRTTSealer, v)
		if err != nil {
			buffer.Release()
			return nil, err
		}
		packet.longHdrPackets = append(packet.longHdrPackets, longHdrPacket)
	} else if oneRTTPayload.length > 0 {
		if !oneRTTConnIDCommitted && oneRTTWillRotate {
			connID = p.destConnID.Get()
		}
		shp, err := p.appendShortHeaderPacket(context, buffer, connID, oneRTTPacketNumber, oneRTTPacketNumberLen, kp, oneRTTPayload, 0, maxSize, oneRTTSealer, false, v)
		if err != nil {
			buffer.Release()
			return nil, err
		}
		packet.shortHdrPacket = &shp
	}
	return packet, nil
}

// PackAckOnlyPacket packs a packet containing only an ACK in the application data packet number space.
// It should be called after the handshake is confirmed.
func (p *packetPacker) PackAckOnlyPacket(maxSize protocol.ByteCount, now monotime.Time, v protocol.Version) (shortHeaderPacket, *packetBuffer, error) {
	return p.packAckOnlyPacket(nil, ackhandler.AckCarriage{}, maxSize, now, v)
}

func (p *packetPacker) packAckOnlyPacket(route *pathRoute, acks ackhandler.AckCarriage, maxSize protocol.ByteCount, now monotime.Time, v protocol.Version) (shortHeaderPacket, *packetBuffer, error) {
	buf := getPacketBufferForCeiling(packetCeiling(maxSize))
	packet, err := p.appendPacket(route, acks, buf, true, maxSize, now, v)
	if err != nil {
		buf.Release()
		return shortHeaderPacket{}, nil, err
	}
	return packet, buf, nil
}

// AppendPacket packs a packet in the application data packet number space.
// It should be called after the handshake is confirmed.
func (p *packetPacker) AppendPacket(buf *packetBuffer, maxSize protocol.ByteCount, now monotime.Time, v protocol.Version) (shortHeaderPacket, error) {
	return p.appendPacket(nil, ackhandler.AckCarriage{}, buf, false, maxSize, now, v)
}

// AppendDatagramPacket packs queued DATAGRAM frames, with maxSize as its limit.
// Standard-size packets carry one frame; jumbo packets can carry several.
// Unlike AppendPacket, it never discards a frame that doesn't fit: it returns errNothingToPack and leaves the frame
// queued, since a later packet with a larger limit can carry it.
// It should be called after the handshake is confirmed.
func (p *packetPacker) AppendDatagramPacket(route *pathRoute, buf *packetBuffer, maxSize protocol.ByteCount, v protocol.Version) (shortHeaderPacket, error) {
	if p.datagramQueue == nil {
		return shortHeaderPacket{}, errNothingToPack
	}
	sealer, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return shortHeaderPacket{}, err
	}
	f := p.datagramQueue.Peek()
	if f == nil {
		return shortHeaderPacket{}, errNothingToPack
	}
	context, numbers, connID, willRotate := p.peekShortHeaderIdentity(route)
	pn, pnLen := numbers.PeekPacketNumber(protocol.Encryption1RTT)
	pl, err := p.datagramPayload(route, f, maxSize, connID, pnLen, sealer, v)
	if err != nil {
		return shortHeaderPacket{}, err
	}
	if willRotate {
		connID = p.commitShortHeaderConnID(route, connID)
	}

	return p.appendShortHeaderPacket(context, buf, connID, pn, pnLen, sealer.KeyPhase(), pl, 0, maxSize, sealer, false, v)
}

// datagramPayload is shared by native preparation and value construction. It
// leaves a non-fitting DATAGRAM queued and commits extraction only on success.
func (p *packetPacker) datagramPayload(route *pathRoute, f *wire.DatagramFrame, maxSize protocol.ByteCount, connID protocol.ConnectionID, pnLen protocol.PacketNumberLen, sealer sealer, v protocol.Version) (payload, error) {
	size := f.Length(v)
	wireSize := p.shortHeaderPacketLength(connID, pnLen, payload{length: size}) + protocol.ByteCount(sealer.Overhead())
	if wireSize > maxSize {
		return payload{}, errNothingToPack
	}
	if !p.datagramQueue.popExpected(f) {
		return payload{}, errNothingToPack
	}
	*p.pingCount(route) = 0
	pl := payload{frames: []ackhandler.Frame{{Frame: f}}, length: size}
	if maxSize > protocol.MaxPacketBufferSize && f.DataLenPresent {
		p.appendQueuedDatagrams(&pl, maxSize-wire.ShortHeaderLen(connID, pnLen)-protocol.ByteCount(sealer.Overhead()), v)
	}
	return pl, nil
}

// datagramRoom is the frame length a fresh packet on route can carry at maxSize. It
// reports false before 1-RTT keys exist. It reads the same inputs as packing.
func (p *packetPacker) datagramRoom(route *pathRoute, maxSize protocol.ByteCount) (protocol.ByteCount, bool) {
	sealer, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return 0, false
	}
	_, numbers, connID, _ := p.peekShortHeaderIdentity(route)
	_, pnLen := numbers.PeekPacketNumber(protocol.Encryption1RTT)
	return maxSize - wire.ShortHeaderLen(connID, pnLen) - protocol.ByteCount(sealer.Overhead()), true
}

// datagramRoomForConnID is the frame length a fresh path-zero 1-RTT packet with
// an already-observed connID can carry at maxSize, without calling destConnID.Get
// (which can rotate the connection ID). When 1-RTT keys are not yet available on
// a client, it uses the 0-RTT sealer's AEAD overhead (or the RFC 9001 16-byte
// short-header AEAD tag overhead after 0-RTT keys are dropped on rejection) so
// handshake fallback still prunes frames that can never fit a fresh 1-RTT packet.
func (p *packetPacker) datagramRoomForConnID(connID protocol.ConnectionID, maxSize protocol.ByteCount) (protocol.ByteCount, bool) {
	var overhead int
	sealer, err := p.cryptoSetup.Get1RTTSealer()
	if err == nil {
		overhead = sealer.Overhead()
	} else if err == handshake.ErrKeysNotYetAvailable && p.perspective == protocol.PerspectiveClient {
		zeroRTTSealer, zeroErr := p.cryptoSetup.Get0RTTSealer()
		switch zeroErr {
		case nil:
			overhead = zeroRTTSealer.Overhead()
		case handshake.ErrKeysDropped:
			// RFC 9001 §5.3: every QUIC 1-RTT AEAD suite uses a 16-byte tag.
			overhead = 16
		default:
			return 0, false
		}
	} else {
		return 0, false
	}
	_, pnLen := p.pnManager.PeekPacketNumber(protocol.Encryption1RTT)
	return maxSize - wire.ShortHeaderLen(connID, pnLen) - protocol.ByteCount(overhead), true
}

// shortHeaderIdentity resolves context, packet numbers, and a committed
// destination CID for always-emitting short-header packets. Potentially empty
// paths use peekShortHeaderIdentity followed by commitShortHeaderConnID.
func (p *packetPacker) shortHeaderIdentity(route *pathRoute) (ackhandler.PacketContext, packetNumberManager, protocol.ConnectionID) {
	if route != nil {
		return route.context, route.recovery, route.connID
	}
	return p.pathZeroContext(), p.pnManager, p.destConnID.Get()
}

// peekShortHeaderIdentity returns the context, packet numbers, next destination CID,
// and whether committing that CID will rotate path zero's active destination CID.
func (p *packetPacker) peekShortHeaderIdentity(route *pathRoute) (ackhandler.PacketContext, packetNumberManager, protocol.ConnectionID, bool) {
	if route != nil {
		return route.context, route.recovery, route.connID, false
	}
	cid, willRotate := p.destConnID.Peek()
	return p.pathZeroContext(), p.pnManager, cid, willRotate
}

// commitShortHeaderConnID commits path zero's destination CID before serialization
// or, after an oversized DATAGRAM discard, before a retry that may stay empty.
//
// Borrowed invariant: packing runs synchronously on the connection goroutine and
// payload composition does not mutate connIDManager's active CID, spare queue,
// handshake state, or packet counter, so Get() returns the exact CID Peek() sized.
func (p *packetPacker) commitShortHeaderConnID(route *pathRoute, peeked protocol.ConnectionID) protocol.ConnectionID {
	if route != nil {
		return peeked
	}
	return p.destConnID.Get()
}

func (p *packetPacker) appendPacket(
	route *pathRoute,
	acks ackhandler.AckCarriage,
	buf *packetBuffer,
	onlyAck bool,
	maxPacketSize protocol.ByteCount,
	now monotime.Time,
	v protocol.Version,
) (shortHeaderPacket, error) {
	var packet shortHeaderPacket
	if err := p.appendPacketInto(route, acks, buf, onlyAck, maxPacketSize, now, v, &packet); err != nil {
		return shortHeaderPacket{}, err
	}
	return packet, nil
}

func (p *packetPacker) appendPacketInto(
	route *pathRoute,
	acks ackhandler.AckCarriage,
	buf *packetBuffer,
	onlyAck bool,
	maxPacketSize protocol.ByteCount,
	now monotime.Time,
	v protocol.Version,
	dst *shortHeaderPacket,
) error {
	sealer, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return err
	}
	var (
		context       ackhandler.PacketContext
		numbers       packetNumberManager
		commitNumbers packetNumberManager
		connID        protocol.ConnectionID
		willRotate    bool
	)
	if route == nil {
		connID, willRotate = p.destConnID.Peek()
		context = p.pathZeroContext()
		numbers = p.pnManager
		commitNumbers = p.pnManager
	} else {
		context, numbers, connID = route.context, route.recovery, route.connID
	}
	pn, pnLen := numbers.PeekPacketNumber(protocol.Encryption1RTT)
	var pl payload
	connID, committed := p.selectShortHeaderPayloadInto(
		route, acks, sealer, connID, willRotate, pnLen, maxPacketSize, shortHeaderSend{onlyAck: onlyAck}, now, v, nil, &pl,
	)
	if pl.length == 0 {
		return errNothingToPack
	}
	if !committed && willRotate {
		connID = p.commitShortHeaderConnID(route, connID)
	}
	kp := sealer.KeyPhase()

	return p.appendShortHeaderPacketInto(context, commitNumbers, buf, connID, pn, pnLen, kp, &pl, 0, maxPacketSize, sealer, false, v, dst)
}

// appendPreparedPacket writes ordinary native facts into the sole preparation.
// Header facts remain stack-owned by emission and expire before registration.
func (p *packetPacker) appendPreparedPacket(route *pathRoute, acks ackhandler.AckCarriage, buf *packetBuffer, maxPacketSize protocol.ByteCount, datagramOnly bool, now monotime.Time, v protocol.Version, prepared *ackhandler.PacketPreparation, header *nativeHeaderFacts) error {
	return p.appendPreparedPacketProtected(route, acks, buf, maxPacketSize, datagramOnly, now, v, prepared, header, nil)
}

func (p *packetPacker) appendPreparedPacketProtected(route *pathRoute, acks ackhandler.AckCarriage, buf *packetBuffer, maxPacketSize protocol.ByteCount, datagramOnly bool, now monotime.Time, v protocol.Version, prepared *ackhandler.PacketPreparation, header *nativeHeaderFacts, protection *nativeProtectionConstruction) error {
	if datagramOnly && p.datagramQueue == nil {
		return errNothingToPack
	}
	sealer, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return err
	}
	protection.observeSealer(sealer)
	var datagram *wire.DatagramFrame
	if datagramOnly {
		datagram = p.datagramQueue.Peek()
		if datagram == nil {
			return errNothingToPack
		}
	}
	context, numbers, connID, willRotate := p.peekShortHeaderIdentity(route)
	pn, pnLen := numbers.PeekPacketNumber(protocol.Encryption1RTT)
	var pl payload
	var committed bool
	if datagramOnly {
		pl, err = p.datagramPayload(route, datagram, maxPacketSize, connID, pnLen, sealer, v)
		if err != nil {
			return err
		}
	} else {
		pl, connID, committed = p.selectShortHeaderPayload(
			route, acks, sealer, connID, willRotate, pnLen, maxPacketSize, shortHeaderSend{}, now, v, prepared.StreamStorage(),
		)
		if pl.length == 0 {
			return errNothingToPack
		}
	}
	if !committed && willRotate {
		connID = p.commitShortHeaderConnID(route, connID)
	}
	kp := sealer.KeyPhase()
	seal, err := p.prepareShortHeaderPayload(context, buf, connID, pn, pnLen, kp, &pl, 0, maxPacketSize, sealer, false, v)
	if err != nil {
		return err
	}
	prepared.SetContext(context)
	prepared.SetFrames(pl.frames, pl.streamFrames)
	prepared.SetLength(seal.length)
	header.ack, header.packetNumber = pl.ack, pn
	header.destConnID, header.packetNumberLen, header.keyPhase = connID, pnLen, kp
	// Preserve the existing irreversible seal / PN commitment sequence.
	if generation, ok := seal.sealer.(interface{ KeyGeneration() protocol.KeyPhase }); ok {
		prepared.SetKeyGeneration(generation.KeyGeneration())
	}
	deferred, err := protection.reserve(seal.sealer, pn, seal.bufferStart, int(seal.payloadOffset), pnLen, int(seal.length))
	if err != nil {
		return err
	}
	if !deferred {
		raw, err := p.encryptPacket(buf.Data[seal.bufferStart:], seal.sealer, pn, seal.payloadOffset, protocol.ByteCount(pnLen))
		if err != nil {
			return err
		}
		buf.Data = buf.Data[:seal.bufferStart+len(raw)]
	}

	numbers, err = p.packetNumbersOn(context.PathID)
	if err != nil {
		return err
	}
	if newPN := numbers.PopPacketNumber(protocol.Encryption1RTT); newPN != pn {
		return fmt.Errorf("packetPacker BUG: Peeked and Popped packet numbers do not match: expected %d, got %d", pn, newPN)
	}
	return nil
}

func (p *packetPacker) maybeGetCryptoPacket(
	maxPacketSize protocol.ByteCount,
	encLevel protocol.EncryptionLevel,
	now monotime.Time,
	addPingIfEmpty bool,
	onlyAck bool,
	v protocol.Version,
) (*wire.ExtendedHeader, payload) {
	if onlyAck {
		if ack := p.acks.GetAckFrame(encLevel, now, true); ack != nil {
			hdr := p.getLongHeader(encLevel, v)
			maxPacketSize -= hdr.GetLength(v)
			ack.Truncate(maxPacketSize, v)
			return hdr, payload{ack: ack, length: ack.Length(v)}
		}
		return nil, payload{length: 0}
	}

	handler := p.retransmissionQueue.AckHandler(encLevel)
	hasRetransmission := p.retransmissionQueue.HasData(encLevel)

	ack := p.acks.GetAckFrame(encLevel, now, !hasRetransmission && !p.cryptoStreamManager.HasData(encLevel))
	var pl payload
	if !p.cryptoStreamManager.HasData(encLevel) && !hasRetransmission && ack == nil {
		if !addPingIfEmpty {
			// nothing to send
			return nil, payload{}
		}
		ping := &wire.PingFrame{}
		pl.frames = append(pl.frames, ackhandler.Frame{Frame: ping, Handler: emptyHandler{}})
		pl.length += ping.Length(v)
	}

	hdr := p.getLongHeader(encLevel, v)
	maxPacketSize -= hdr.GetLength(v)

	if ack != nil {
		ack.Truncate(maxPacketSize, v)
		pl.ack = ack
		pl.length = ack.Length(v)
		maxPacketSize -= pl.length
	}
	if hasRetransmission {
		for {
			frame := p.retransmissionQueue.GetFrame(encLevel, maxPacketSize, v)
			if frame == nil {
				break
			}
			pl.frames = append(pl.frames, ackhandler.Frame{
				Frame:   frame,
				Handler: p.retransmissionQueue.AckHandler(encLevel),
			})
			frameLen := frame.Length(v)
			pl.length += frameLen
			maxPacketSize -= frameLen
		}
		return hdr, pl
	} else {
		for p.cryptoStreamManager.HasData(encLevel) {
			cf := p.cryptoStreamManager.PopCryptoFrame(encLevel, maxPacketSize)
			if cf == nil {
				break
			}
			pl.frames = append(pl.frames, ackhandler.Frame{Frame: cf, Handler: handler})
			pl.length += cf.Length(v)
			maxPacketSize -= cf.Length(v)
		}
	}
	return hdr, pl
}

func (p *packetPacker) maybeGetAppDataPacketFor0RTT(sealer sealer, maxSize protocol.ByteCount, now monotime.Time, v protocol.Version) (*wire.ExtendedHeader, payload) {
	if p.perspective != protocol.PerspectiveClient {
		return nil, payload{}
	}

	hdr := p.getLongHeader(protocol.Encryption0RTT, v)
	maxPayloadSize := maxSize - hdr.GetLength(v) - protocol.ByteCount(sealer.Overhead())
	return hdr, p.maybeGetAppDataPacket(nil, ackhandler.AckCarriage{}, maxPayloadSize, false, false, maxSize > protocol.MaxPacketBufferSize, false, now, v, nil)
}

// The zero value is an ordinary application send. Coalescing accounts for
// preceding packets, while a PTO can reserve IMMEDIATE_ACK or guarantee a PING.
type shortHeaderSend struct {
	onlyAck        bool
	preceding      protocol.ByteCount
	immediate      *wire.ImmediateAckFrame
	addPingIfEmpty bool
}

// selectShortHeaderPayload sizes both attempts for the same peeked CID.
// On the connection goroutine composition cannot change the manager's choice
// (see commitShortHeaderConnID). Leave ordinary commitment to the caller,
// since an earlier coalesced packet can still fail to serialize.
func (p *packetPacker) selectShortHeaderPayload(
	route *pathRoute,
	acks ackhandler.AckCarriage,
	sealer handshake.ShortHeaderSealer,
	connID protocol.ConnectionID,
	willRotate bool,
	pnLen protocol.PacketNumberLen,
	maxPacketSize protocol.ByteCount,
	send shortHeaderSend,
	now monotime.Time,
	v protocol.Version,
	streamStorage []ackhandler.StreamFrame,
) (pl payload, selected protocol.ConnectionID, committed bool) {
	selected, committed = p.selectShortHeaderPayloadInto(route, acks, sealer, connID, willRotate, pnLen, maxPacketSize, send, now, v, streamStorage, &pl)
	return pl, selected, committed
}

func (p *packetPacker) selectShortHeaderPayloadInto(
	route *pathRoute,
	acks ackhandler.AckCarriage,
	sealer handshake.ShortHeaderSealer,
	connID protocol.ConnectionID,
	willRotate bool,
	pnLen protocol.PacketNumberLen,
	maxPacketSize protocol.ByteCount,
	send shortHeaderSend,
	now monotime.Time,
	v protocol.Version,
	streamStorage []ackhandler.StreamFrame,
	pl *payload,
) (selected protocol.ConnectionID, committed bool) {
	room := maxPacketSize - send.preceding
	available := room - wire.ShortHeaderLen(connID, pnLen) - protocol.ByteCount(sealer.Overhead())
	if send.immediate != nil {
		available -= send.immediate.Length(v)
	}
	jumbo := room > protocol.MaxPacketBufferSize
	allowDiscard := !send.onlyAck && send.preceding == 0 && send.immediate == nil
	p.maybeGetAppDataPacketInto(route, acks, available, send.onlyAck, true, jumbo, allowDiscard, now, v, streamStorage, pl)
	if pl.length != 0 || !pl.discardedDatagram || !willRotate || send.addPingIfEmpty {
		return connID, false
	}

	// The discarded frame no longer fits after rotation. Publish the new
	// admission limit and try once for the newly queued RETIRE_CONNECTION_ID.
	// Even an empty retry keeps the rotation, and cannot discard again.
	connID = p.commitShortHeaderConnID(route, connID)
	*pl = payload{}
	p.maybeGetAppDataPacketInto(route, acks, available, send.onlyAck, true, jumbo, false, now, v, streamStorage, pl)
	return connID, true
}

func (p *packetPacker) maybeGetAppDataPacket(
	route *pathRoute,
	acks ackhandler.AckCarriage,
	maxPayloadSize protocol.ByteCount,
	onlyAck, ackAllowed, packDatagrams, allowDatagramDiscard bool,
	now monotime.Time,
	v protocol.Version,
	streamStorage []ackhandler.StreamFrame,
) payload {
	var pl payload
	p.maybeGetAppDataPacketInto(route, acks, maxPayloadSize, onlyAck, ackAllowed, packDatagrams, allowDatagramDiscard, now, v, streamStorage, &pl)
	return pl
}

func (p *packetPacker) maybeGetAppDataPacketInto(
	route *pathRoute,
	acks ackhandler.AckCarriage,
	maxPayloadSize protocol.ByteCount,
	onlyAck, ackAllowed, packDatagrams, allowDatagramDiscard bool,
	now monotime.Time,
	v protocol.Version,
	streamStorage []ackhandler.StreamFrame,
	pl *payload,
) {
	p.composeNextPacketInto(route, acks, maxPayloadSize, onlyAck, ackAllowed, packDatagrams, allowDatagramDiscard, now, v, streamStorage, pl)

	// check if we have anything to send
	count := p.pingCount(route)
	if len(pl.streamFrames) == 0 && !ackhandler.HasAckElicitingFrames(pl.frames) {
		if pl.ack == nil && len(pl.frames) == 0 {
			discarded := pl.discardedDatagram
			*pl = payload{discardedDatagram: discarded}
			return
		}
		// the packet only contains an ACK
		if shouldPingAck(*count, p.selectedAckNeedsPing) {
			ping := &wire.PingFrame{}
			pl.frames = append(pl.frames, ackhandler.Frame{Frame: ping})
			pl.length += ping.Length(v)
			*count = 0
		} else {
			*count++
		}
	} else {
		*count = 0
	}
}

func shouldPingAck(consecutive int, needsPing func() bool) bool {
	return consecutive >= protocol.MaxNonAckElicitingAcks || (needsPing != nil && needsPing())
}

func (p *packetPacker) composeNextPacketInto(
	route *pathRoute,
	acks ackhandler.AckCarriage,
	maxPayloadSize protocol.ByteCount,
	onlyAck, ackAllowed, packDatagrams, allowDatagramDiscard bool,
	now monotime.Time,
	v protocol.Version,
	streamStorage []ackhandler.StreamFrame,
	pl *payload,
) {
	// Only ACK selection reserves the periodic or receipt-probe PING byte. Application data
	// is itself ACK-eliciting and can use the full payload capacity.
	maxAckSize := maxPayloadSize
	if ackAllowed && shouldPingAck(*p.pingCount(route), p.needsAckSubmissionPing) {
		maxAckSize--
	}
	carrier := carrierOf(route)
	if onlyAck {
		if ack := p.appDataAck(acks, carrier, now, true, maxAckSize, v); ack != nil {
			ack.Truncate(maxAckSize, v)
			pl.ack = ack
			pl.length = ack.Length(v)
		}
		p.appendPathAcks(pl, acks, carrier, maxAckSize, now, true, v)
		return
	}

	hasData := p.framer.HasData()
	// RFC 9000 Table 3: CRYPTO frames are forbidden in 0-RTT packets (ackAllowed == false).
	hasPostHandshakeCrypto := ackAllowed && p.cryptoStreamManager.HasData(protocol.Encryption1RTT)
	hasRetransmission := p.retransmissionQueue.HasData(protocol.Encryption1RTT)

	pl.streamFrames = streamStorage
	onlyIfQueued := !hasRetransmission && !hasData && !hasPostHandshakeCrypto
	if ackAllowed {
		if ack := p.appDataAck(acks, carrier, now, onlyIfQueued, maxAckSize, v); ack != nil {
			ack.Truncate(maxAckSize, v)
			pl.ack = ack
			pl.length += ack.Length(v)
		}
	}

	if ackAllowed {
		p.appendPathAcks(pl, acks, carrier, maxAckSize, now, onlyIfQueued, v)
		// This packer also composes 0-RTT, where ackAllowed is false.
		// Keep extension frames out of the shared control/retransmission queues.
		if p.ackFrequency != nil {
			f := p.ackFrequency.AppendRequest(now, maxPayloadSize-pl.length, v)
			if f.Frame != nil {
				pl.frames = append(pl.frames, f)
				pl.length += f.Frame.Length(v)
			}
		}
	}
	if p.datagramQueue != nil {
		allowDiscard := allowDatagramDiscard && !p.holdDatagrams && pl.ack == nil && len(pl.frames) == 0
		f, discarded := p.datagramQueue.popFitting(maxPayloadSize-pl.length, allowDiscard, v)
		pl.discardedDatagram = discarded
		if f != nil {
			pl.frames = append(pl.frames, ackhandler.Frame{Frame: f})
			pl.length += f.Length(v)
		}
	}

	if hasRetransmission {
		for {
			remainingLen := maxPayloadSize - pl.length
			if remainingLen < protocol.MinStreamFrameSize {
				break
			}
			f := p.retransmissionQueue.GetFrame(protocol.Encryption1RTT, remainingLen, v)
			if f == nil {
				break
			}
			pl.frames = append(pl.frames, ackhandler.Frame{Frame: f, Handler: p.retransmissionQueue.AckHandler(protocol.Encryption1RTT)})
			pl.length += f.Length(v)
		}
	}

	startLen := len(pl.frames)
	if hasData {
		var controlLen protocol.ByteCount
		pl.frames, controlLen = p.framer.AppendControlFrames(pl.frames, maxPayloadSize-pl.length, now, v)
		pl.length += controlLen
	}
	if hasPostHandshakeCrypto {
		pl.newCryptoStart = len(pl.frames)
		for {
			cf := p.cryptoStreamManager.GetPostHandshakeData(maxPayloadSize - pl.length)
			if cf == nil {
				break
			}
			pl.frames = append(pl.frames, ackhandler.Frame{
				Frame:   cf,
				Handler: p.retransmissionQueue.AckHandler(protocol.Encryption1RTT),
			})
			pl.length += cf.Length(v)
		}
		pl.newCryptoEnd = len(pl.frames)
	}
	if hasData {
		var streamLen protocol.ByteCount
		pl.frames, pl.streamFrames, streamLen = p.framer.AppendStreamFrames(pl.frames, pl.streamFrames, maxPayloadSize-pl.length, v)
		pl.length += streamLen
		// add handlers for the control frames that were added
		for i := startLen; i < len(pl.frames); i++ {
			if pl.frames[i].Handler != nil {
				continue
			}
			switch pl.frames[i].Frame.(type) {
			case *wire.PathChallengeFrame, *wire.PathResponseFrame:
				// Path probing is currently not supported, therefore we don't need to set the OnAcked callback yet.
				// PATH_CHALLENGE and PATH_RESPONSE are never retransmitted.
			default:
				// we might be packing a 0-RTT packet, but we need to use the 1-RTT ack handler anyway
				pl.frames[i].Handler = p.retransmissionQueue.AckHandler(protocol.Encryption1RTT)
			}
		}
	}
	// Give retransmissions and STREAM/control data their ordinary turn before
	// filling the remaining jumbo space with more DATAGRAMs.
	if packDatagrams && p.datagramQueue != nil {
		p.appendQueuedDatagrams(pl, maxPayloadSize, v)
	}
}

// appendQueuedDatagrams leaves the first non-fitting frame for the next packet.
func (p *packetPacker) appendQueuedDatagrams(pl *payload, limit protocol.ByteCount, v protocol.Version) {
	for _, frame := range pl.frames {
		if d, ok := frame.Frame.(*wire.DatagramFrame); ok && !d.DataLenPresent {
			return
		}
	}
	for {
		f := p.datagramQueue.Peek()
		if f == nil || !f.DataLenPresent || f.Length(v) > limit-pl.length {
			return
		}
		if !p.datagramQueue.popExpected(f) {
			return
		}
		pl.frames = append(pl.frames, ackhandler.Frame{Frame: f})
		pl.length += f.Length(v)
	}
}

func (p *packetPacker) PackPTOProbePacket(
	encLevel protocol.EncryptionLevel,
	maxPacketSize protocol.ByteCount,
	addPingIfEmpty bool,
	now monotime.Time,
	v protocol.Version,
) (*coalescedPacket, error) {
	return p.packPTOProbePacket(nil, ackhandler.AckCarriage{}, encLevel, maxPacketSize, addPingIfEmpty, now, v)
}

func (p *packetPacker) packPTOProbePacket(
	route *pathRoute,
	acks ackhandler.AckCarriage,
	encLevel protocol.EncryptionLevel,
	maxPacketSize protocol.ByteCount,
	addPingIfEmpty bool,
	now monotime.Time,
	v protocol.Version,
) (*coalescedPacket, error) {
	if encLevel == protocol.Encryption1RTT {
		return p.packPTOProbePacket1RTT(route, acks, maxPacketSize, addPingIfEmpty, now, v)
	}

	var sealer handshake.LongHeaderSealer
	//nolint:exhaustive // Probe packets are never sent for 0-RTT.
	switch encLevel {
	case protocol.EncryptionInitial:
		var err error
		sealer, err = p.cryptoSetup.GetInitialSealer()
		if err != nil {
			return nil, err
		}
	case protocol.EncryptionHandshake:
		var err error
		sealer, err = p.cryptoSetup.GetHandshakeSealer()
		if err != nil {
			return nil, err
		}
	default:
		panic("unknown encryption level")
	}
	hdr, pl := p.maybeGetCryptoPacket(
		maxPacketSize-protocol.ByteCount(sealer.Overhead()),
		encLevel,
		now,
		addPingIfEmpty,
		false,
		v,
	)
	if pl.length == 0 {
		return nil, nil
	}
	size := p.longHeaderPacketLength(hdr, pl, v) + protocol.ByteCount(sealer.Overhead())
	if size > maxPacketSize {
		return nil, fmt.Errorf("packet too large (%d bytes, allowed %d bytes)", size, maxPacketSize)
	}
	buffer := getPacketBufferForCeiling(packetCeiling(maxPacketSize))
	packet := &coalescedPacket{buffer: buffer}
	var padding protocol.ByteCount
	if encLevel == protocol.EncryptionInitial {
		padding = p.initialPaddingLen(pl.frames, size, maxPacketSize)
	}

	longHdrPacket, err := p.appendLongHeaderPacket(ackhandler.PacketContext{}, buffer, hdr, pl, padding, encLevel, sealer, v)
	if err != nil {
		buffer.Release()
		return nil, err
	}
	packet.longHdrPackets = []*longHeaderPacket{longHdrPacket}
	return packet, nil
}

func (p *packetPacker) packPTOProbePacket1RTT(route *pathRoute, acks ackhandler.AckCarriage, maxPacketSize protocol.ByteCount, addPingIfEmpty bool, now monotime.Time, v protocol.Version) (*coalescedPacket, error) {
	s, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return nil, err
	}
	kp := s.KeyPhase()
	context, numbers, connID, willRotate := p.peekShortHeaderIdentity(route)
	pn, pnLen := numbers.PeekPacketNumber(protocol.Encryption1RTT)
	var immediate *wire.ImmediateAckFrame
	if p.ackFrequency != nil {
		immediate = &wire.ImmediateAckFrame{}
	}
	pl, connID, committed := p.selectShortHeaderPayload(
		route, acks, s, connID, willRotate, pnLen, maxPacketSize,
		shortHeaderSend{immediate: immediate, addPingIfEmpty: addPingIfEmpty}, now, v, nil,
	)
	if immediate != nil && (pl.length > 0 || addPingIfEmpty) {
		pl.frames = append(pl.frames, ackhandler.Frame{Frame: immediate, Handler: emptyHandler{}})
		pl.length += immediate.Length(v)
		*p.pingCount(route) = 0
	}
	if pl.length == 0 {
		if !addPingIfEmpty {
			return nil, nil
		}
		ping := &wire.PingFrame{}
		pl.frames = append(pl.frames, ackhandler.Frame{Frame: ping, Handler: emptyHandler{}})
		pl.length += ping.Length(v)
		// An ordinary connection keeps its inherited count here.
		if route != nil || p.multipath {
			*p.pingCount(route) = 0
		}
	}
	if !committed && willRotate {
		connID = p.commitShortHeaderConnID(route, connID)
	}
	buffer := getPacketBufferForCeiling(packetCeiling(maxPacketSize))
	packet := &coalescedPacket{buffer: buffer}
	shp, err := p.appendShortHeaderPacket(context, buffer, connID, pn, pnLen, kp, pl, 0, maxPacketSize, s, false, v)
	if err != nil {
		buffer.Release()
		return nil, err
	}
	packet.shortHdrPacket = &shp
	return packet, nil
}

// packPingPacket1RTT packs an ack-eliciting PING on route with any queued ACKs and
// nothing else: the framer, retransmission and DATAGRAM queues keep their frames.
func (p *packetPacker) packPingPacket1RTT(route *pathRoute, acks ackhandler.AckCarriage, maxPacketSize protocol.ByteCount, now monotime.Time, v protocol.Version) (*coalescedPacket, error) {
	s, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return nil, err
	}
	kp := s.KeyPhase()
	context, numbers, connID := p.shortHeaderIdentity(route)
	pn, pnLen := numbers.PeekPacketNumber(protocol.Encryption1RTT)
	hdrLen := wire.ShortHeaderLen(connID, pnLen)
	ping := &wire.PingFrame{}
	var pl payload
	p.composeNextPacketInto(route, acks, maxPacketSize-protocol.ByteCount(s.Overhead())-hdrLen-ping.Length(v), true, true, false, false, now, v, nil, &pl)
	pl.frames = append(pl.frames, ackhandler.Frame{Frame: ping, Handler: emptyHandler{}})
	pl.length += ping.Length(v)
	*p.pingCount(route) = 0
	buffer := getPacketBufferForCeiling(packetCeiling(maxPacketSize))
	packet := &coalescedPacket{buffer: buffer}
	shp, err := p.appendShortHeaderPacket(context, buffer, connID, pn, pnLen, kp, pl, 0, maxPacketSize, s, false, v)
	if err != nil {
		buffer.Release()
		return nil, err
	}
	packet.shortHdrPacket = &shp
	return packet, nil
}

func (p *packetPacker) PackMTUProbePacket(ping ackhandler.Frame, size protocol.ByteCount, v protocol.Version) (shortHeaderPacket, *packetBuffer, error) {
	return p.packMTUProbePacket(nil, ping, size, v)
}

func (p *packetPacker) packMTUProbePacket(route *pathRoute, ping ackhandler.Frame, size protocol.ByteCount, v protocol.Version) (shortHeaderPacket, *packetBuffer, error) {
	pl := payload{
		frames: []ackhandler.Frame{ping},
		length: ping.Frame.Length(v),
	}
	buffer := getPacketBufferForCeiling(packetCeiling(size))
	s, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		buffer.Release()
		return shortHeaderPacket{}, nil, err
	}
	context, numbers, connID := p.shortHeaderIdentity(route)
	pn, pnLen := numbers.PeekPacketNumber(protocol.Encryption1RTT)
	padding := size - p.shortHeaderPacketLength(connID, pnLen, pl) - protocol.ByteCount(s.Overhead())
	kp := s.KeyPhase()
	packet, err := p.appendShortHeaderPacket(context, buffer, connID, pn, pnLen, kp, pl, padding, size, s, true, v)
	if err != nil {
		buffer.Release()
		return shortHeaderPacket{}, nil, err
	}
	return packet, buffer, nil
}

func (p *packetPacker) PackPathProbePacket(connID protocol.ConnectionID, frames []ackhandler.Frame, v protocol.Version) (shortHeaderPacket, *packetBuffer, error) {
	prepared, buffer, err := p.preparePathProbePacket(connID, frames, protocol.MinInitialPacketSize, v)
	if err != nil || buffer == nil {
		return shortHeaderPacket{}, buffer, err
	}
	packet, err := p.commitShortHeaderPacket(buffer, prepared)
	if err != nil {
		buffer.Release()
		return shortHeaderPacket{}, nil, err
	}
	return packet, buffer, nil
}

// preparePathProbePacket leaves bytes unsealed. Emission commits encryption and
// the packet number after final policy checks and exact byte reservation.
func (p *packetPacker) preparePathProbePacket(connID protocol.ConnectionID, frames []ackhandler.Frame, maxPacketSize protocol.ByteCount, v protocol.Version) (preparedShortHeaderPacket, *packetBuffer, error) {
	return p.preparePathProbePacketOn(p.pathZeroContext(), connID, frames, maxPacketSize, v)
}

// packetNumbersOn resolves only admitted recovery. Path zero keeps the captured manager.
func (p *packetPacker) packetNumbersOn(id protocol.PathID) (packetNumberManager, error) {
	if id == 0 {
		return p.pnManager, nil
	}
	if h, ok := p.pnManager.(interface {
		RecoveryOnPath(protocol.PathID) ackhandler.SentPacketHandler
	}); ok {
		if path := h.RecoveryOnPath(id); path != nil {
			return path, nil
		}
	}
	return nil, fmt.Errorf("packetPacker BUG: no packet numbers for path %d", id)
}

func (p *packetPacker) preparePathProbePacketOn(context ackhandler.PacketContext, connID protocol.ConnectionID, frames []ackhandler.Frame, maxPacketSize protocol.ByteCount, v protocol.Version) (preparedShortHeaderPacket, *packetBuffer, error) {
	numbers, err := p.packetNumbersOn(context.PathID)
	if err != nil {
		return preparedShortHeaderPacket{}, nil, err
	}
	pn, pnLen := numbers.PeekPacketNumber(protocol.Encryption1RTT)
	// Path validation is padded only to the minimum, regardless of amplification allowance.
	buf := getPacketBuffer()
	s, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		buf.Release()
		return preparedShortHeaderPacket{}, nil, err
	}
	var l protocol.ByteCount
	for _, f := range frames {
		l += f.Frame.Length(v)
	}
	payload := payload{
		frames: frames,
		length: l,
	}
	size := min(protocol.MinInitialPacketSize, maxPacketSize)
	packetLen := p.shortHeaderPacketLength(connID, pnLen, payload) + protocol.ByteCount(s.Overhead())
	if packetLen > size {
		buf.Release()
		return preparedShortHeaderPacket{}, nil, nil
	}
	padding := size - packetLen
	packet, err := p.prepareShortHeaderPacket(context, buf, connID, pn, pnLen, s.KeyPhase(), payload, padding, size, s, false, v)
	if err != nil {
		buf.Release()
		return preparedShortHeaderPacket{}, nil, err
	}
	packet.IsPathProbePacket = true
	return packet, buf, err
}

func (p *packetPacker) getLongHeader(encLevel protocol.EncryptionLevel, v protocol.Version) *wire.ExtendedHeader {
	pn, pnLen := p.pnManager.PeekPacketNumber(encLevel)
	hdr := &wire.ExtendedHeader{
		PacketNumber:    pn,
		PacketNumberLen: pnLen,
	}
	hdr.Version = v
	hdr.SrcConnectionID = p.srcConnID
	hdr.DestConnectionID = p.destConnID.Get()

	//nolint:exhaustive // 1-RTT packets are not long header packets.
	switch encLevel {
	case protocol.EncryptionInitial:
		hdr.Type = protocol.PacketTypeInitial
		hdr.Token = p.token
	case protocol.EncryptionHandshake:
		hdr.Type = protocol.PacketTypeHandshake
	case protocol.Encryption0RTT:
		hdr.Type = protocol.PacketType0RTT
	}
	return hdr
}

func (p *packetPacker) appendLongHeaderPacket(context ackhandler.PacketContext, buffer *packetBuffer, header *wire.ExtendedHeader, pl payload, padding protocol.ByteCount, encLevel protocol.EncryptionLevel, sealer sealer, v protocol.Version) (*longHeaderPacket, error) {
	var paddingLen protocol.ByteCount
	pnLen := protocol.ByteCount(header.PacketNumberLen)
	if pl.length < 4-pnLen {
		paddingLen = 4 - pnLen - pl.length
	}
	paddingLen += padding
	header.Length = pnLen + protocol.ByteCount(sealer.Overhead()) + pl.length + paddingLen

	startLen := len(buffer.Data)
	raw := buffer.Data[startLen:]
	raw, err := header.Append(raw, v)
	if err != nil {
		return nil, err
	}
	payloadOffset := protocol.ByteCount(len(raw))

	raw, err = p.appendPacketPayload(raw, &pl, paddingLen, v)
	if err != nil {
		return nil, err
	}
	raw, err = p.encryptPacket(raw, sealer, header.PacketNumber, payloadOffset, pnLen)
	if err != nil {
		return nil, err
	}
	buffer.Data = buffer.Data[:len(buffer.Data)+len(raw)]

	if pn := p.pnManager.PopPacketNumber(encLevel); pn != header.PacketNumber {
		return nil, fmt.Errorf("packetPacker BUG: Peeked and Popped packet numbers do not match: expected %d, got %d", pn, header.PacketNumber)
	}
	return &longHeaderPacket{
		context:      context,
		header:       header,
		ack:          pl.ack,
		frames:       pl.frames,
		streamFrames: pl.streamFrames,
		length:       protocol.ByteCount(len(raw)),
	}, nil
}

func (p *packetPacker) appendShortHeaderPacket(
	context ackhandler.PacketContext,
	buffer *packetBuffer,
	connID protocol.ConnectionID,
	pn protocol.PacketNumber,
	pnLen protocol.PacketNumberLen,
	kp protocol.KeyPhaseBit,
	pl payload,
	padding, maxPacketSize protocol.ByteCount,
	sealer sealer,
	isMTUProbePacket bool,
	v protocol.Version,
) (shortHeaderPacket, error) {
	short, ok := sealer.(handshake.ShortHeaderSealer)
	if !ok {
		return shortHeaderPacket{}, handshake.ErrKeysDropped
	}
	var packet shortHeaderPacket
	if err := p.appendShortHeaderPacketInto(context, nil, buffer, connID, pn, pnLen, kp, &pl, padding, maxPacketSize, short, isMTUProbePacket, v, &packet); err != nil {
		return shortHeaderPacket{}, err
	}
	return packet, nil
}

func (p *packetPacker) appendShortHeaderPacketInto(
	context ackhandler.PacketContext,
	numbers packetNumberManager,
	buffer *packetBuffer,
	connID protocol.ConnectionID,
	pn protocol.PacketNumber,
	pnLen protocol.PacketNumberLen,
	kp protocol.KeyPhaseBit,
	pl *payload,
	padding, maxPacketSize protocol.ByteCount,
	sealer handshake.ShortHeaderSealer,
	isMTUProbePacket bool,
	v protocol.Version,
	dst *shortHeaderPacket,
) error {
	seal, err := p.prepareShortHeaderPayload(context, buffer, connID, pn, pnLen, kp, pl, padding, maxPacketSize, sealer, isMTUProbePacket, v)
	if err != nil {
		return err
	}
	if generation, ok := seal.sealer.(interface{ KeyGeneration() protocol.KeyPhase }); ok {
		context.KeyGeneration = generation.KeyGeneration()
	}
	raw, err := p.encryptPacket(buffer.Data[seal.bufferStart:], seal.sealer, pn, seal.payloadOffset, protocol.ByteCount(pnLen))
	if err != nil {
		return err
	}
	buffer.Data = buffer.Data[:seal.bufferStart+len(raw)]
	if numbers == nil {
		numbers, err = p.packetNumbersOn(context.PathID)
		if err != nil {
			return err
		}
	}
	if newPN := numbers.PopPacketNumber(protocol.Encryption1RTT); newPN != pn {
		return fmt.Errorf("packetPacker BUG: Peeked and Popped packet numbers do not match: expected %d, got %d", pn, newPN)
	}
	*dst = shortHeaderPacket{
		Context: context, PacketNumber: pn, PacketNumberLen: pnLen,
		KeyPhase: kp, StreamFrames: pl.streamFrames, Frames: pl.frames,
		Ack: pl.ack, Length: seal.length, DestConnID: connID,
		IsPathMTUProbePacket: isMTUProbePacket,
	}
	return nil
}

// Probe preparation can be abandoned before the emission commitment boundary.
// Other short-header construction retains its existing immediate commitment.
func (p *packetPacker) prepareShortHeaderPacket(
	context ackhandler.PacketContext,
	buffer *packetBuffer,
	connID protocol.ConnectionID,
	pn protocol.PacketNumber,
	pnLen protocol.PacketNumberLen,
	kp protocol.KeyPhaseBit,
	pl payload,
	padding, maxPacketSize protocol.ByteCount,
	sealer sealer,
	isMTUProbePacket bool,
	v protocol.Version,
) (preparedShortHeaderPacket, error) {
	short, ok := sealer.(handshake.ShortHeaderSealer)
	if !ok {
		return preparedShortHeaderPacket{}, handshake.ErrKeysDropped
	}
	seal, err := p.prepareShortHeaderPayload(context, buffer, connID, pn, pnLen, kp, &pl, padding, maxPacketSize, short, isMTUProbePacket, v)
	if err != nil {
		return preparedShortHeaderPacket{}, err
	}
	return preparedShortHeaderPacket{
		shortHeaderPacket: shortHeaderPacket{
			Context: context, PacketNumber: pn, PacketNumberLen: pnLen,
			KeyPhase: kp, StreamFrames: pl.streamFrames, Frames: pl.frames,
			Ack: pl.ack, Length: seal.length, DestConnID: connID,
			IsPathMTUProbePacket: isMTUProbePacket,
		},
		bufferStart: seal.bufferStart, payloadOffset: seal.payloadOffset, sealer: seal.sealer,
	}, nil
}

// shortHeaderSeal contains only serialization state, not a second packet value.

func (p *packetPacker) prepareShortHeaderPayload(
	context ackhandler.PacketContext,
	buffer *packetBuffer,
	connID protocol.ConnectionID,
	pn protocol.PacketNumber,
	pnLen protocol.PacketNumberLen,
	kp protocol.KeyPhaseBit,
	pl *payload,
	padding, maxPacketSize protocol.ByteCount,
	short handshake.ShortHeaderSealer,
	isMTUProbePacket bool,
	v protocol.Version,
) (shortHeaderSeal, error) {
	selected, err := handshake.ShortHeaderSealerForPath(short, context.PathID)
	if err != nil {
		return shortHeaderSeal{}, err
	}
	paddingLen := shortHeaderPaddingLen(pnLen, pl.length) + padding

	startLen := len(buffer.Data)
	raw := buffer.Data[startLen:]
	raw, err = wire.AppendShortHeader(raw, connID, pn, pnLen, kp)
	if err != nil {
		return shortHeaderSeal{}, err
	}
	payloadOffset := protocol.ByteCount(len(raw))

	raw, err = p.appendPacketPayload(raw, pl, paddingLen, v)
	if err != nil {
		return shortHeaderSeal{}, err
	}
	length := protocol.ByteCount(len(raw) + selected.Overhead())
	if !isMTUProbePacket && length > maxPacketSize {
		return shortHeaderSeal{}, fmt.Errorf("PacketPacker BUG: packet too large (%d bytes, allowed %d bytes)", length, maxPacketSize)
	}
	buffer.Data = buffer.Data[:len(buffer.Data)+len(raw)]

	return shortHeaderSeal{bufferStart: startLen, payloadOffset: payloadOffset, length: length, sealer: selected}, nil
}

// This is the irreversible commitment boundary. No caller may abandon the
// prepared datagram after sealing without consuming its number and registering it.
func (p *packetPacker) commitShortHeaderPacket(buffer *packetBuffer, prepared preparedShortHeaderPacket) (shortHeaderPacket, error) {
	packet := prepared.shortHeaderPacket
	if generation, ok := prepared.sealer.(interface{ KeyGeneration() protocol.KeyPhase }); ok {
		packet.Context.KeyGeneration = generation.KeyGeneration()
	}
	raw, err := p.encryptPacket(buffer.Data[prepared.bufferStart:], prepared.sealer, packet.PacketNumber, prepared.payloadOffset, protocol.ByteCount(packet.PacketNumberLen))
	if err != nil {
		return shortHeaderPacket{}, err
	}
	buffer.Data = buffer.Data[:prepared.bufferStart+len(raw)]
	numbers, err := p.packetNumbersOn(packet.Context.PathID)
	if err != nil {
		return shortHeaderPacket{}, err
	}
	if newPN := numbers.PopPacketNumber(protocol.Encryption1RTT); newPN != packet.PacketNumber {
		return shortHeaderPacket{}, fmt.Errorf("packetPacker BUG: Peeked and Popped packet numbers do not match: expected %d, got %d", packet.PacketNumber, newPN)
	}
	return packet, nil
}

// appendPacketPayload serializes the payload of a packet into the raw byte slice.
// It modifies the order of payload.frames.
func (p *packetPacker) appendPacketPayload(raw []byte, pl *payload, paddingLen protocol.ByteCount, v protocol.Version) ([]byte, error) {
	payloadOffset := len(raw)
	if pl.ack != nil {
		var err error
		raw, err = pl.ack.Append(raw, v)
		if err != nil {
			return nil, err
		}
	}
	if paddingLen > 0 {
		raw = append(raw, make([]byte, paddingLen)...)
	}
	if len(pl.frames) > 0 {
		// Randomize control frames, but preserve the queue-relative order of packed
		// DATAGRAMs and the ascending offset order of newly sent 1-RTT CRYPTO frames.
		// Reverse partitioning and in-place rotation keep their order without extra storage.
		shuffle := len(pl.frames)
		datagrams := 0
		for _, frame := range pl.frames {
			if _, ok := frame.Frame.(*wire.DatagramFrame); ok {
				datagrams++
			}
		}
		newCryptoStart, newCryptoEnd := pl.newCryptoStart, pl.newCryptoEnd
		newCryptos := newCryptoEnd - newCryptoStart
		if datagrams > 1 {
			if newCryptos > 1 {
				// Keep non-DATAGRAM relative order intact so newly sent 1-RTT CRYPTO frames stay contiguous and ordered.
				for i, frame := range slices.Backward(pl.frames) {
					if _, ok := frame.Frame.(*wire.DatagramFrame); ok {
						shuffle--
						copy(pl.frames[i:shuffle], pl.frames[i+1:shuffle+1])
						pl.frames[shuffle] = frame
						if i < newCryptoStart {
							newCryptoStart--
							newCryptoEnd--
						}
					}
				}
			} else {
				for i := len(pl.frames) - 1; i >= 0; i-- {
					if _, ok := pl.frames[i].Frame.(*wire.DatagramFrame); ok {
						shuffle--
						pl.frames[i], pl.frames[shuffle] = pl.frames[shuffle], pl.frames[i]
					}
				}
			}
		}
		if newCryptos > 1 {
			if newCryptoEnd < shuffle {
				slices.Reverse(pl.frames[newCryptoStart:newCryptoEnd])
				slices.Reverse(pl.frames[newCryptoEnd:shuffle])
				slices.Reverse(pl.frames[newCryptoStart:shuffle])
			}
			shuffle -= newCryptos
		}
		if shuffle > 1 {
			p.rand.Shuffle(shuffle, func(i, j int) { pl.frames[i], pl.frames[j] = pl.frames[j], pl.frames[i] })
		}
		for _, f := range pl.frames {
			var err error
			raw, err = f.Frame.Append(raw, v)
			if err != nil {
				return nil, err
			}
			if datagram, ok := f.Frame.(*wire.DatagramFrame); ok && p.datagramQueue != nil {
				p.datagramQueue.recycleSendPayload(datagram)
			}
		}
	}
	for _, f := range pl.streamFrames {
		var err error
		raw, err = f.Frame.Append(raw, v)
		if err != nil {
			return nil, err
		}
	}

	if payloadSize := protocol.ByteCount(len(raw)-payloadOffset) - paddingLen; payloadSize != pl.length {
		return nil, fmt.Errorf("PacketPacker BUG: payload size inconsistent (expected %d, got %d bytes)", pl.length, payloadSize)
	}
	return raw, nil
}

func (p *packetPacker) encryptPacket(raw []byte, sealer sealer, pn protocol.PacketNumber, payloadOffset, pnLen protocol.ByteCount) ([]byte, error) {
	if short, ok := sealer.(handshake.ShortHeaderSealer); ok {
		if _, err := short.Seal(raw[payloadOffset:payloadOffset], raw[payloadOffset:], pn, raw[:payloadOffset]); err != nil {
			return nil, err
		}
	} else {
		_ = sealer.(handshake.LongHeaderSealer).Seal(raw[payloadOffset:payloadOffset], raw[payloadOffset:], pn, raw[:payloadOffset])
	}
	raw = raw[:len(raw)+sealer.Overhead()]
	// apply header protection
	pnOffset := payloadOffset - pnLen
	sealer.EncryptHeader(raw[pnOffset+4:pnOffset+4+16], &raw[0], raw[pnOffset:payloadOffset])
	return raw, nil
}

func (p *packetPacker) SetToken(token []byte) {
	p.token = token
}

type emptyHandler struct{}

var _ ackhandler.FrameHandler = emptyHandler{}

func (emptyHandler) OnAcked(wire.Frame) {}
func (emptyHandler) OnLost(wire.Frame)  {}

// appDataAck is path zero's 1-RTT ACK for a packet on carrier. The receive owner
// applies carriage; a source without carriage keeps ordinary selection.
func (p *packetPacker) appDataAck(acks ackhandler.AckCarriage, carrier protocol.PathID, now monotime.Time, onlyIfQueued bool, maxAckSize protocol.ByteCount, v protocol.Version) *wire.AckFrame {
	if rph, ok := p.acks.(*ackhandler.ReceivedPacketHandler); ok {
		if !rph.CanFitAppDataAck(maxAckSize, now, v) {
			return nil
		}
		return rph.GetAckFrameOn(acks, carrier, now, onlyIfQueued)
	}
	// ACK selection advances receive history. A negotiated ACK that needs
	// every range must stay pending when this packet has insufficient room.
	if source, ok := p.acks.(interface {
		CanFitAppDataAck(protocol.ByteCount, monotime.Time, protocol.Version) bool
	}); ok && !source.CanFitAppDataAck(maxAckSize, now, v) {
		return nil
	}
	if source, ok := p.acks.(interface {
		GetAckFrameOn(ackhandler.AckCarriage, protocol.PathID, monotime.Time, bool) *wire.AckFrame
	}); ok {
		return source.GetAckFrameOn(acks, carrier, now, onlyIfQueued)
	}
	return p.acks.GetAckFrame(protocol.Encryption1RTT, now, onlyIfQueued)
}

// appendPathAcks passes the carrier and the call's carriage to the receive owner,
// which alone selects. Sources without path views keep path-zero behavior.
func (p *packetPacker) appendPathAcks(pl *payload, acks ackhandler.AckCarriage, carrier protocol.PathID, maxSize protocol.ByteCount, now monotime.Time, onlyIfQueued bool, v protocol.Version) {
	if rph, ok := p.acks.(*ackhandler.ReceivedPacketHandler); ok {
		var length protocol.ByteCount
		pl.frames, length = rph.AppendPathAckFrames(pl.frames, maxSize-pl.length, now, onlyIfQueued, v, acks, carrier)
		pl.length += length
		return
	}
	source, ok := p.acks.(interface {
		AppendPathAckFrames([]ackhandler.Frame, protocol.ByteCount, monotime.Time, bool, protocol.Version, ackhandler.AckCarriage, protocol.PathID) ([]ackhandler.Frame, protocol.ByteCount)
	})
	if !ok {
		return
	}
	var length protocol.ByteCount
	pl.frames, length = source.AppendPathAckFrames(pl.frames, maxSize-pl.length, now, onlyIfQueued, v, acks, carrier)
	pl.length += length
}
