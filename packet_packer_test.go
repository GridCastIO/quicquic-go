package quic

import (
	"bytes"
	"crypto/rand"
	"errors"
	mrand "math/rand/v2"
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/congestion"
	"github.com/GridCastIO/quicquic-go/internal/handshake"
	"github.com/GridCastIO/quicquic-go/internal/mocks"
	mockackhandler "github.com/GridCastIO/quicquic-go/internal/mocks/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/qlog"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

const testPackerConnIDLen = 4

type staticDestConnID protocol.ConnectionID

func (id staticDestConnID) Get() protocol.ConnectionID { return protocol.ConnectionID(id) }
func (id staticDestConnID) Peek() (protocol.ConnectionID, bool) {
	return protocol.ConnectionID(id), false
}

type testPacketPacker struct {
	cryptoStreamManager *cryptoStreamManager
	packer              *packetPacker
	initialStream       *initialCryptoStream
	handshakeStream     *cryptoStream
	datagramQueue       *datagramQueue
	pnManager           *mockackhandler.MockSentPacketHandler
	sealingManager      *MockSealingManager
	framer              *MockFrameSource
	ackFramer           *MockAckFrameSource
	retransmissionQueue *retransmissionQueue
}

func newTestPacketPacker(t testing.TB, mockCtrl *gomock.Controller, pers protocol.Perspective) *testPacketPacker {
	destConnID := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	require.Equal(t, testPackerConnIDLen, destConnID.Len())
	initialStream := newInitialCryptoStream(pers == protocol.PerspectiveClient)
	handshakeStream := newCryptoStream()
	manager := &cryptoStreamManager{initialStream: initialStream, handshakeStream: handshakeStream, oneRTTStream: newCryptoStream()}
	pnManager := mockackhandler.NewMockSentPacketHandler(mockCtrl)
	framer := NewMockFrameSource(mockCtrl)
	ackFramer := NewMockAckFrameSource(mockCtrl)
	sealingManager := NewMockSealingManager(mockCtrl)
	datagramQueue := newDatagramQueue(func() {}, utils.DefaultLogger)
	retransmissionQueue := newRetransmissionQueue()
	return &testPacketPacker{
		cryptoStreamManager: manager,
		pnManager:           pnManager,
		initialStream:       initialStream,
		handshakeStream:     handshakeStream,
		sealingManager:      sealingManager,
		framer:              framer,
		ackFramer:           ackFramer,
		datagramQueue:       datagramQueue,
		retransmissionQueue: retransmissionQueue,
		packer: newPacketPacker(
			protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}),
			staticDestConnID(destConnID),
			manager,
			pnManager,
			retransmissionQueue,
			sealingManager,
			framer,
			ackFramer,
			datagramQueue,
			pers,
		),
	}
}

// newMockShortHeaderSealer returns a mock short header sealer that seals a short header packet
func newMockShortHeaderSealer(mockCtrl *gomock.Controller) *mocks.MockShortHeaderSealer {
	sealer := mocks.NewMockShortHeaderSealer(mockCtrl)
	sealer.EXPECT().KeyPhase().Return(protocol.KeyPhaseOne).AnyTimes()
	sealer.EXPECT().Overhead().Return(7).AnyTimes()
	sealer.EXPECT().EncryptHeader(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
	sealer.EXPECT().Seal(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(dst, src []byte, pn protocol.PacketNumber, associatedData []byte) ([]byte, error) {
		return append(src, bytes.Repeat([]byte{'s'}, sealer.Overhead())...), nil
	}).AnyTimes()
	return sealer
}

func parsePacket(t *testing.T, data []byte) (hdrs []*wire.ExtendedHeader, more []byte) {
	t.Helper()
	for len(data) > 0 {
		if !wire.IsLongHeaderPacket(data[0]) {
			break
		}
		hdr, _, more, err := wire.ParsePacket(data)
		require.NoError(t, err)
		extHdr, err := hdr.ParseExtended(data)
		require.NoError(t, err)
		require.GreaterOrEqual(t, extHdr.Length+protocol.ByteCount(extHdr.PacketNumberLen), protocol.ByteCount(4))
		data = more
		hdrs = append(hdrs, extHdr)
	}
	return hdrs, data
}

func parseShortHeaderPacket(t *testing.T, data []byte, connIDLen int) {
	t.Helper()
	l, _, pnLen, _, err := wire.ParseShortHeader(data, connIDLen)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(data)-l+int(pnLen), 4)
}

func expectAppendFrames(framer *MockFrameSource, controlFrames []ackhandler.Frame, streamFrames []ackhandler.StreamFrame) {
	framer.EXPECT().AppendControlFrames(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(cf []ackhandler.Frame, maxSize protocol.ByteCount, _ monotime.Time, v protocol.Version) ([]ackhandler.Frame, protocol.ByteCount) {
			var length protocol.ByteCount
			for _, f := range controlFrames {
				if length+f.Frame.Length(v) > maxSize {
					break
				}
				length += f.Frame.Length(v)
				cf = append(cf, f)
			}
			return cf, length
		},
	)
	framer.EXPECT().AppendStreamFrames(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(cf []ackhandler.Frame, sf []ackhandler.StreamFrame, maxSize protocol.ByteCount, v protocol.Version) ([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount) {
			var length protocol.ByteCount
			for _, f := range streamFrames {
				if length+f.Frame.Length(v) > maxSize {
					break
				}
				length += f.Frame.Length(v)
				sf = append(sf, f)
			}
			return cf, sf, length
		},
	)
}

func generateLargeACKFrame(t *testing.T, minSize protocol.ByteCount) *wire.AckFrame {
	t.Helper()

	ack := &wire.AckFrame{
		AckRanges: []wire.AckRange{{Smallest: 1, Largest: 1}},
		DelayTime: 42 * time.Millisecond,
	}
	var counter int
	for ack.Length(protocol.Version1) < minSize {
		counter++
		if counter > protocol.MaxNumAckRanges {
			t.Fatalf("max number of ACK ranges reached, size: %d", ack.Length(protocol.Version1))
		}
		pn := protocol.PacketNumber(1000 * counter)
		ack.AckRanges = append([]wire.AckRange{{Smallest: pn, Largest: pn + 100}}, ack.AckRanges...)
	}
	return ack
}

func TestPackLongHeaders(t *testing.T) {
	skipIfDisableScramblingEnvSet(t)

	t.Run("with Handshake ACK", func(t *testing.T) {
		testPackLongHeaders(t, true)
	})

	t.Run("without Handshake ACK", func(t *testing.T) {
		testPackLongHeaders(t, false)
	})
}

func testPackLongHeaders(t *testing.T, includeACK bool) {
	const maxPacketSize protocol.ByteCount = 1234
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveClient)
	token := make([]byte, 20)
	rand.Read(token)
	tp.packer.SetToken(token)
	now := monotime.Now()

	tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(0x24), protocol.PacketNumberLen3)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(0x24))
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen4)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().GetInitialSealer().Return(newTestLongHeaderSealer(), nil)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(newTestLongHeaderSealer(), nil)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionInitial, now, false)
	var numRanges int
	if includeACK {
		ack := generateLargeACKFrame(t, maxPacketSize-1000)
		numRanges = len(ack.AckRanges)
		tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionHandshake, now, false).Return(ack)
	} else {
		tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionHandshake, now, false)
		tp.sealingManager.EXPECT().Get0RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
	}
	clientHello, err := getClientHello("quic-go.net")
	require.NoError(t, err)
	tp.initialStream.Write(clientHello)
	tp.initialStream.Write(make([]byte, 900-len(clientHello))) // add some more data
	tp.packer.retransmissionQueue.addHandshake(&wire.PingFrame{})

	p, err := tp.packer.PackCoalescedPacket(false, maxPacketSize, now, protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, maxPacketSize, p.buffer.Len())
	require.Len(t, p.longHdrPackets, 2)
	require.Nil(t, p.shortHdrPacket)
	require.Equal(t, protocol.EncryptionInitial, p.longHdrPackets[0].EncryptionLevel())
	// the ClientHello is split into multiple frames
	require.GreaterOrEqual(t, len(p.longHdrPackets[0].frames), 3)
	for _, f := range p.longHdrPackets[0].frames {
		require.IsType(t, &wire.CryptoFrame{}, f.Frame)
	}
	require.Equal(t, protocol.EncryptionHandshake, p.longHdrPackets[1].EncryptionLevel())
	require.Len(t, p.longHdrPackets[1].frames, 1)
	require.IsType(t, &wire.PingFrame{}, p.longHdrPackets[1].frames[0].Frame)
	if includeACK {
		require.NotNil(t, p.longHdrPackets[1].ack)
		// the ACK frame was truncated
		require.Less(t, len(p.longHdrPackets[1].ack.AckRanges), numRanges)
	} else {
		require.Nil(t, p.longHdrPackets[1].ack)
	}

	hdrs, more := parsePacket(t, p.buffer.Data)
	require.Len(t, hdrs, 2)
	require.Equal(t, protocol.PacketTypeInitial, hdrs[0].Type)
	require.Equal(t, token, hdrs[0].Token)
	require.Equal(t, protocol.PacketNumber(0x24), hdrs[0].PacketNumber)
	require.Equal(t, protocol.PacketNumberLen3, hdrs[0].PacketNumberLen)
	require.Equal(t, protocol.PacketTypeHandshake, hdrs[1].Type)
	require.Nil(t, hdrs[1].Token)
	require.Equal(t, protocol.PacketNumber(0x42), hdrs[1].PacketNumber)
	require.Equal(t, protocol.PacketNumberLen4, hdrs[1].PacketNumberLen)
	require.Empty(t, more)
}

func TestPackCoalescedAckOnlyPacketNothingToSend(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveClient)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	// the packet number is not popped
	tp.sealingManager.EXPECT().GetInitialSealer().Return(newTestLongHeaderSealer(), nil)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(newTestLongHeaderSealer(), nil)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionInitial, gomock.Any(), true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionHandshake, gomock.Any(), true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true)
	p, err := tp.packer.PackCoalescedPacket(true, 1234, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Nil(t, p)
}

func TestPackInitialAckOnlyPacket(t *testing.T) {
	t.Run("client", func(t *testing.T) { testPackInitialAckOnlyPacket(t, protocol.PerspectiveClient) })
	t.Run("server", func(t *testing.T) { testPackInitialAckOnlyPacket(t, protocol.PerspectiveServer) })
}

func testPackInitialAckOnlyPacket(t *testing.T, pers protocol.Perspective) {
	const maxPacketSize protocol.ByteCount = 1234
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, pers)
	generation := uint64(7)
	tp.packer.pathZeroGeneration = &generation
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().GetInitialSealer().Return(newTestLongHeaderSealer(), nil)
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 10}}}
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionInitial, gomock.Any(), true).Return(ack)
	p, err := tp.packer.PackCoalescedPacket(true, maxPacketSize, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.NotNil(t, p)
	require.Len(t, p.longHdrPackets, 1)
	require.Equal(t, protocol.EncryptionInitial, p.longHdrPackets[0].EncryptionLevel())
	require.Equal(t, ack, p.longHdrPackets[0].ack)
	require.Empty(t, p.longHdrPackets[0].frames)
	// only the client needs to pad Initial packets
	switch pers {
	case protocol.PerspectiveClient:
		require.Equal(t, maxPacketSize, p.buffer.Len())
	case protocol.PerspectiveServer:
		require.Less(t, p.buffer.Len(), protocol.ByteCount(100))
	}
	hdrs, more := parsePacket(t, p.buffer.Data)
	require.Empty(t, more)
	require.Len(t, hdrs, 1)
	require.Equal(t, protocol.PacketTypeInitial, hdrs[0].Type)
	require.Equal(t, ackhandler.PacketContext{}, p.longHdrPackets[0].context)
}

func TestPack1RTTAckOnlyPacket(t *testing.T) {
	const maxPacketSize protocol.ByteCount = 1300
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveClient)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 10}}}
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(ack)
	p, buffer, err := tp.packer.PackAckOnlyPacket(maxPacketSize, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, ack, p.Ack)
	require.Empty(t, p.Frames)
	parsePacket(t, buffer.Data)
}

func TestPack0RTTPacket(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveClient)
	generation := uint64(7)
	tp.packer.pathZeroGeneration = &generation
	tp.sealingManager.EXPECT().GetInitialSealer().Return(newTestLongHeaderSealer(), nil)
	tp.sealingManager.EXPECT().Get0RTTSealer().Return(newTestLongHeaderSealer(), nil)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionInitial, gomock.Any(), true)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption0RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption0RTT).Return(protocol.PacketNumber(0x42))
	cf := ackhandler.Frame{Frame: &wire.MaxDataFrame{MaximumData: 0x1337}}
	tp.framer.EXPECT().HasData().Return(true)
	// TODO: check sizes
	tp.framer.EXPECT().AppendControlFrames(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(fs []ackhandler.Frame, _ protocol.ByteCount, _ monotime.Time, _ protocol.Version) ([]ackhandler.Frame, protocol.ByteCount) {
			return append(fs, cf), cf.Frame.Length(protocol.Version1)
		},
	)
	tp.framer.EXPECT().AppendStreamFrames(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(fs []ackhandler.Frame, sf []ackhandler.StreamFrame, _ protocol.ByteCount, _ protocol.Version) ([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount) {
			return fs, sf, 0
		},
	)
	p, err := tp.packer.PackCoalescedPacket(false, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.NotNil(t, p)
	require.Len(t, p.longHdrPackets, 1)
	require.Equal(t, protocol.PacketType0RTT, p.longHdrPackets[0].header.Type)
	require.Equal(t, protocol.Encryption0RTT, p.longHdrPackets[0].EncryptionLevel())
	require.Len(t, p.longHdrPackets[0].frames, 1)
	require.Equal(t, cf.Frame, p.longHdrPackets[0].frames[0].Frame)
	require.NotNil(t, p.longHdrPackets[0].frames[0].Handler)
	require.Equal(t, ackhandler.PacketContext{TupleGeneration: 7}, p.longHdrPackets[0].context)
}

// ACK frames can't be sent in 0-RTT packets

func TestPack0RTTPacketNoACK(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveClient)
	tp.sealingManager.EXPECT().GetInitialSealer().Return(newTestLongHeaderSealer(), nil)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionInitial, gomock.Any(), true)
	// no further calls to get an ACK frame
	p, err := tp.packer.PackCoalescedPacket(true, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Nil(t, p)
}

func TestPackCoalescedAppData(t *testing.T) {
	t.Run("with large ACK", func(t *testing.T) {
		testPackCoalescedAppData(t, true)
	})

	t.Run("without ACK", func(t *testing.T) {
		testPackCoalescedAppData(t, false)
	})
}

func testPackCoalescedAppData(t *testing.T, withAck bool) {
	const maxPacketSize protocol.ByteCount = 1234

	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(0x24), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(0x24))
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(newTestLongHeaderSealer(), nil)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.framer.EXPECT().HasData().Return(true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionHandshake, gomock.Any(), false)

	var numRanges int
	if withAck {
		// The ACK is too large and needs to be truncated
		ack := generateLargeACKFrame(t, maxPacketSize-1000)
		numRanges = len(ack.AckRanges)
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false).Return(ack)
	} else {
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
	}

	handshakeData := make([]byte, 1000)
	rand.Read(handshakeData)
	tp.handshakeStream.Write(handshakeData)
	expectAppendFrames(tp.framer, nil, []ackhandler.StreamFrame{{Frame: &wire.StreamFrame{Data: []byte("foobar")}}})

	p, err := tp.packer.PackCoalescedPacket(false, maxPacketSize, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Len(t, p.longHdrPackets, 1)
	require.Equal(t, protocol.EncryptionHandshake, p.longHdrPackets[0].EncryptionLevel())
	require.Len(t, p.longHdrPackets[0].frames, 1)
	require.Equal(t, handshakeData, p.longHdrPackets[0].frames[0].Frame.(*wire.CryptoFrame).Data)
	require.NotNil(t, p.shortHdrPacket)
	require.Empty(t, p.shortHdrPacket.Frames)
	if withAck {
		require.NotNil(t, p.shortHdrPacket.Ack)
		require.Less(t, len(p.shortHdrPacket.Ack.AckRanges), numRanges)
		require.LessOrEqual(t, len(p.buffer.Data), int(maxPacketSize))
		require.Empty(t, p.shortHdrPacket.StreamFrames)
	} else {
		require.Nil(t, p.shortHdrPacket.Ack)
		require.Less(t, len(p.buffer.Data), int(maxPacketSize))
		require.Len(t, p.shortHdrPacket.StreamFrames, 1)
		require.Equal(t, []byte("foobar"), p.shortHdrPacket.StreamFrames[0].Frame.Data)
	}

	hdrs, more := parsePacket(t, p.buffer.Data)
	require.Len(t, hdrs, 1)
	require.Equal(t, protocol.PacketTypeHandshake, hdrs[0].Type)
	require.NotEmpty(t, more)
	parseShortHeaderPacket(t, more, testPackerConnIDLen)
}

func TestPackConnectionCloseCoalesced(t *testing.T) {
	t.Run("client", func(t *testing.T) { testPackConnectionCloseCoalesced(t, protocol.PerspectiveClient) })
	t.Run("server", func(t *testing.T) { testPackConnectionCloseCoalesced(t, protocol.PerspectiveServer) })
}

func testPackConnectionCloseCoalesced(t *testing.T, pers protocol.Perspective) {
	const maxPacketSize protocol.ByteCount = 1234
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, pers)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(1))
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(2), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(2))
	tp.sealingManager.EXPECT().GetInitialSealer().Return(newTestLongHeaderSealer(), nil)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(newTestLongHeaderSealer(), nil)
	switch pers {
	case protocol.PerspectiveClient:
		tp.sealingManager.EXPECT().Get0RTTSealer().Return(newTestLongHeaderSealer(), nil)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption0RTT).Return(protocol.PacketNumber(3), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption0RTT).Return(protocol.PacketNumber(3))
	case protocol.PerspectiveServer:
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(3), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(3))
	}
	p, err := tp.packer.PackApplicationClose(&qerr.ApplicationError{
		ErrorCode:    0x1337,
		ErrorMessage: "foobar",
	}, maxPacketSize, protocol.Version1)
	require.NoError(t, err)
	switch pers {
	case protocol.PerspectiveClient:
		require.Len(t, p.longHdrPackets, 3)
		require.Nil(t, p.shortHdrPacket)
	case protocol.PerspectiveServer:
		require.Len(t, p.longHdrPackets, 2)
		require.NotNil(t, p.shortHdrPacket)
	}
	// for Initial packets, the error code is replace with a transport error of type APPLICATION_ERROR
	require.Equal(t, protocol.PacketTypeInitial, p.longHdrPackets[0].header.Type)
	require.Equal(t, protocol.PacketNumber(1), p.longHdrPackets[0].header.PacketNumber)
	require.Len(t, p.longHdrPackets[0].frames, 1)
	require.IsType(t, &wire.ConnectionCloseFrame{}, p.longHdrPackets[0].frames[0].Frame)
	ccf := p.longHdrPackets[0].frames[0].Frame.(*wire.ConnectionCloseFrame)
	require.False(t, ccf.IsApplicationError)
	require.Equal(t, uint64(qerr.ApplicationErrorErrorCode), ccf.ErrorCode)
	require.Empty(t, ccf.ReasonPhrase)
	// for Handshake packets, the error code is replace with a transport error of type APPLICATION_ERROR
	require.Equal(t, protocol.PacketTypeHandshake, p.longHdrPackets[1].header.Type)
	require.Equal(t, protocol.PacketNumber(2), p.longHdrPackets[1].header.PacketNumber)
	require.Len(t, p.longHdrPackets[1].frames, 1)
	require.IsType(t, &wire.ConnectionCloseFrame{}, p.longHdrPackets[1].frames[0].Frame)
	ccf = p.longHdrPackets[1].frames[0].Frame.(*wire.ConnectionCloseFrame)
	require.False(t, ccf.IsApplicationError)
	require.Equal(t, uint64(qerr.ApplicationErrorErrorCode), ccf.ErrorCode)
	require.Empty(t, ccf.ReasonPhrase)

	// for application-data packet number space (1-RTT for the server, 0-RTT for the client),
	// the application-level error code is sent

	switch pers {
	case protocol.PerspectiveClient:
		require.Equal(t, protocol.PacketNumber(3), p.longHdrPackets[2].header.PacketNumber)
		require.Len(t, p.longHdrPackets[2].frames, 1)
		require.IsType(t, &wire.ConnectionCloseFrame{}, p.longHdrPackets[2].frames[0].Frame)
		ccf = p.longHdrPackets[2].frames[0].Frame.(*wire.ConnectionCloseFrame)
	case protocol.PerspectiveServer:
		require.Equal(t, protocol.PacketNumber(3), p.shortHdrPacket.PacketNumber)
		require.Len(t, p.shortHdrPacket.Frames, 1)
		require.IsType(t, &wire.ConnectionCloseFrame{}, p.shortHdrPacket.Frames[0].Frame)
		ccf = p.shortHdrPacket.Frames[0].Frame.(*wire.ConnectionCloseFrame)
	}
	require.True(t, ccf.IsApplicationError)
	require.Equal(t, uint64(0x1337), ccf.ErrorCode)
	require.Equal(t, "foobar", ccf.ReasonPhrase)

	// the client needs to pad this packet to the max packet size
	switch pers {
	case protocol.PerspectiveClient:
		require.Equal(t, maxPacketSize, p.buffer.Len())
	case protocol.PerspectiveServer:
		require.Less(t, p.buffer.Len(), protocol.ByteCount(100))
	}
}

// Regression for https://github.com/quic-go/quic-go/issues/5857.
// Adapted from upstream commit fcb5bedbbcd74a3a80cd247f9f02660b98fc36f6.
func TestPackConnectionCloseCoalescedClient1RTT(t *testing.T) {
	const maxPacketSize protocol.ByteCount = protocol.MaxPacketBufferSize
	ctrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
	tp.sealingManager.EXPECT().GetInitialSealer().Return(newTestLongHeaderSealer(), nil)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(newTestLongHeaderSealer(), nil)
	tp.sealingManager.EXPECT().Get0RTTSealer().Return(nil, handshake.ErrKeysDropped)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(ctrl), nil)
	for i, level := range []protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake, protocol.Encryption1RTT} {
		pn := protocol.PacketNumber(i + 1)
		tp.pnManager.EXPECT().PeekPacketNumber(level).Return(pn, protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(level).Return(pn)
	}
	observed := observeConstructionBuffer(t)
	p, err := tp.packer.PackApplicationClose(&qerr.ApplicationError{ErrorMessage: "connection closed"}, maxPacketSize, protocol.Version1)
	require.NoError(t, err)
	defer func() {
		p.buffer.Release()
		require.Zero(t, (*observed).refCount)
	}()
	require.Same(t, *observed, p.buffer)
	require.Len(t, p.longHdrPackets, 2)
	require.NotNil(t, p.shortHdrPacket)
	require.Equal(t, protocol.PacketTypeInitial, p.longHdrPackets[0].header.Type)
	require.Equal(t, protocol.PacketTypeHandshake, p.longHdrPackets[1].header.Type)
	require.Equal(t, protocol.PacketNumber(1), p.longHdrPackets[0].header.PacketNumber)
	require.Equal(t, protocol.PacketNumber(2), p.longHdrPackets[1].header.PacketNumber)
	require.Equal(t, protocol.PacketNumber(3), p.shortHdrPacket.PacketNumber)
	require.Equal(t, maxPacketSize, p.buffer.Len())
	hdrs, more := parsePacket(t, p.buffer.Data)
	require.Len(t, hdrs, 2)
	require.NotEmpty(t, more)
	parseShortHeaderPacket(t, more, testPackerConnIDLen)
}

func TestPackConnectionCloseCryptoError(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(newTestLongHeaderSealer(), nil)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
	quicErr := qerr.NewLocalCryptoError(0x42, errors.New("crypto error"))
	quicErr.FrameType = 0x1234
	p, err := tp.packer.PackConnectionClose(quicErr, protocol.MaxByteCount, protocol.Version1)
	require.NoError(t, err)
	require.Len(t, p.longHdrPackets, 1)
	require.Equal(t, protocol.PacketTypeHandshake, p.longHdrPackets[0].header.Type)
	require.Len(t, p.longHdrPackets[0].frames, 1)
	require.IsType(t, &wire.ConnectionCloseFrame{}, p.longHdrPackets[0].frames[0].Frame)
	ccf := p.longHdrPackets[0].frames[0].Frame.(*wire.ConnectionCloseFrame)
	require.False(t, ccf.IsApplicationError)
	require.Equal(t, uint64(0x100+0x42), ccf.ErrorCode)
	require.Equal(t, uint64(0x1234), ccf.FrameType)
	// for crypto errors, the reason phrase is cleared
	require.Empty(t, ccf.ReasonPhrase)
}

func TestPackConnectionClose1RTT(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysDropped)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	// expect no framer.PopStreamFrames
	p, err := tp.packer.PackConnectionClose(&qerr.TransportError{
		ErrorCode:    qerr.CryptoBufferExceeded,
		ErrorMessage: "foo",
	}, protocol.MaxByteCount, protocol.Version1)
	require.NoError(t, err)
	require.Empty(t, p.longHdrPackets)
	require.Len(t, p.shortHdrPacket.Frames, 1)
	require.IsType(t, &wire.ConnectionCloseFrame{}, p.shortHdrPacket.Frames[0].Frame)
	ccf := p.shortHdrPacket.Frames[0].Frame.(*wire.ConnectionCloseFrame)
	require.False(t, ccf.IsApplicationError)
	require.Equal(t, uint64(qerr.CryptoBufferExceeded), ccf.ErrorCode)
	require.Equal(t, "foo", ccf.ReasonPhrase)
}

func TestPack1RTTPacketNothingToSend(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	// don't expect any calls to PopPacketNumber
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true)
	tp.framer.EXPECT().HasData()
	_, err := tp.packer.AppendPacket(getPacketBuffer(), protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.ErrorIs(t, err, errNothingToPack)
}

func TestPack1RTTPacketWithData(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.framer.EXPECT().HasData().Return(true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
	f := &wire.StreamFrame{
		StreamID: 5,
		Data:     []byte{0xde, 0xca, 0xfb, 0xad},
	}
	expectAppendFrames(
		tp.framer,
		[]ackhandler.Frame{
			{Frame: &wire.ResetStreamFrame{}, Handler: &mtuFinderAckHandler{}}, // set any non-nil ackhandler.FrameHandler
			{Frame: &wire.MaxDataFrame{}},
		},
		[]ackhandler.StreamFrame{{Frame: f}},
	)
	buffer := getPacketBuffer()
	buffer.Data = append(buffer.Data, []byte("foobar")...)
	p, err := tp.packer.AppendPacket(buffer, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	b, err := f.Append(nil, protocol.Version1)
	require.NoError(t, err)
	require.Len(t, p.StreamFrames, 1)
	var sawResetStream, sawMaxData bool
	for _, frame := range p.Frames {
		switch frame.Frame.(type) {
		case *wire.ResetStreamFrame:
			sawResetStream = true
			require.Equal(t, frame.Handler, &mtuFinderAckHandler{})
		case *wire.MaxDataFrame:
			sawMaxData = true
			require.NotNil(t, frame.Handler)
			require.NotEqual(t, frame.Handler, &mtuFinderAckHandler{})
		}
	}
	require.True(t, sawResetStream)
	require.True(t, sawMaxData)
	require.Equal(t, f.StreamID, p.StreamFrames[0].Frame.StreamID)
	require.Equal(t, buffer.Data[:6], []byte("foobar")) // make sure the packet was actually appended
	require.Contains(t, string(buffer.Data), string(b))
}

func TestPack1RTTPacketWithACK(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Largest: 42, Smallest: 1}}}
	tp.framer.EXPECT().HasData()
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(ack)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	p, err := tp.packer.AppendPacket(getPacketBuffer(), protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, ack, p.Ack)
}

func TestPackPathChallengeAndPathResponse(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.framer.EXPECT().HasData().Return(true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
	frames := []ackhandler.Frame{
		{Frame: &wire.PathChallengeFrame{}},
		{Frame: &wire.PathResponseFrame{}},
		{Frame: &wire.DataBlockedFrame{}},
	}
	expectAppendFrames(tp.framer, frames, nil)
	buffer := getPacketBuffer()
	p, err := tp.packer.AppendPacket(buffer, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Len(t, p.Frames, 3)
	var sawPathChallenge, sawPathResponse bool
	for _, f := range p.Frames {
		switch f.Frame.(type) {
		case *wire.PathChallengeFrame:
			sawPathChallenge = true
			// this means that the frame won't be retransmitted.
			require.Nil(t, f.Handler)
		case *wire.PathResponseFrame:
			sawPathResponse = true
			// this means that the frame won't be retransmitted.
			require.Nil(t, f.Handler)
		default:
			require.NotNil(t, f.Handler)
		}
	}
	require.True(t, sawPathChallenge)
	require.True(t, sawPathResponse)
	require.NotZero(t, buffer.Len())
}

func TestPackDatagramFrames(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)

	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.datagramQueue.Add(&wire.DatagramFrame{
		DataLenPresent: true,
		Data:           []byte("foobar"),
	})
	tp.framer.EXPECT().HasData()
	buffer := getPacketBuffer()
	p, err := tp.packer.AppendPacket(buffer, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Len(t, p.Frames, 1)
	require.IsType(t, &wire.DatagramFrame{}, p.Frames[0].Frame)
	require.Equal(t, []byte("foobar"), p.Frames[0].Frame.(*wire.DatagramFrame).Data)
	require.NotEmpty(t, buffer.Data)
}

type trackingDestConnID struct {
	cid   protocol.ConnectionID
	onGet func()
}

func (t *trackingDestConnID) Peek() (protocol.ConnectionID, bool) { return t.cid, true }
func (t *trackingDestConnID) Get() protocol.ConnectionID {
	if t.onGet != nil {
		t.onGet()
	}
	return t.cid
}

func TestPackDatagramOwnershipTransferOnSeal(t *testing.T) {
	t.Run("DATAGRAM-only extraction fails cleanly without clearing ping count or committing DCID", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
		c := newOwnedDatagramTestConn()
		c.datagramQueue = tp.datagramQueue
		c.setPeerDatagramLimit(65535)

		cid := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
		getCalls := 0
		tp.packer.destConnID = &trackingDestConnID{cid: cid, onGet: func() { getCalls++ }}

		require.NoError(t, c.SendDatagramOwnedContextV1(t.Context(), []byte("discarded-head")))
		tp.packer.numNonAckElicitingAcks = 3

		var dropped int
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
		// Seal deterministically after datagramQueue.Peek() and before datagramPayload()'s popExpected().
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).DoAndReturn(func(protocol.EncryptionLevel) (protocol.PacketNumber, protocol.PacketNumberLen) {
			dropped = c.SealAndDiscardUnsentDatagramsV1(nil)
			return protocol.PacketNumber(0x42), protocol.PacketNumberLen2
		})

		buf := getPacketBuffer()
		defer buf.Release()
		p, err := tp.packer.AppendDatagramPacket(nil, buf, protocol.MaxPacketBufferSize, protocol.Version1)
		require.ErrorIs(t, err, errNothingToPack)
		require.Empty(t, p.Frames)
		require.Empty(t, buf.Data)
		require.Equal(t, 1, dropped)
		require.EqualValues(t, 1, tp.datagramQueue.sendDrops.Load())
		require.Equal(t, 3, tp.packer.numNonAckElicitingAcks)
		require.Zero(t, getCalls, "must not commit destination CID when DATAGRAM extraction fails")
	})

	t.Run("jumbo follower extraction never packs frames counted as discarded", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
		c := newOwnedDatagramTestConn()
		c.datagramQueue = tp.datagramQueue
		c.setPeerDatagramLimit(65535)

		const total = 32
		for i := range total {
			require.NoError(t, tp.datagramQueue.Add(&wire.DatagramFrame{
				DataLenPresent: true,
				Data:           []byte{byte(i)},
			}))
		}

		// Race jumbo follower extraction against concurrent SealAndDiscardUnsentDatagramsV1.
		// Every frame must be either packed or counted as discarded, never both or neither.
		var dropped int
		done := make(chan struct{})
		go func() {
			defer close(done)
			dropped = c.SealAndDiscardUnsentDatagramsV1(nil)
		}()

		pl := payload{}
		tp.packer.appendQueuedDatagrams(&pl, protocol.MaxPacketBufferSize*8, protocol.Version1)
		<-done

		require.Equal(t, total, len(pl.frames)+dropped)
		require.EqualValues(t, dropped, tp.datagramQueue.sendDrops.Load())
		var expectedLen protocol.ByteCount
		for i, frame := range pl.frames {
			df := frame.Frame.(*wire.DatagramFrame)
			require.Equal(t, []byte{byte(i)}, df.Data)
			expectedLen += df.Length(protocol.Version1)
		}
		require.Equal(t, expectedLen, pl.length)
	})
}

func TestPackCopiedDatagramReusesPayload(t *testing.T) {
	for _, mode := range []string{"copied", "owned", "debug"} {
		t.Run(mode, func(t *testing.T) {
			mockCtrl := gomock.NewController(t)
			tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
			c := newOwnedDatagramTestConn()
			c.datagramQueue = tp.datagramQueue
			c.setPeerDatagramLimit(65535)
			logger := utils.DefaultLogger.WithPrefix("test")
			logger.SetLogLevel(utils.LogLevelNothing)
			if mode == "debug" {
				logger.SetLogLevel(utils.LogLevelDebug)
			}
			c.datagramQueue.logger = logger

			original := bytes.Repeat([]byte{0x42}, 1190)
			supplied := bytes.Clone(original)
			if mode == "owned" {
				require.NoError(t, c.SendDatagramOwnedContextV1(t.Context(), supplied))
			} else {
				require.NoError(t, c.SendDatagramContext(t.Context(), supplied))
				supplied[0] = 0x24
			}
			frame := c.datagramQueue.Peek()
			require.Equal(t, original, frame.Data)
			backing := &frame.Data[0]
			if mode == "owned" {
				require.Same(t, &supplied[0], backing)
			}

			tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true)
			tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
			tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
			tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
			tp.framer.EXPECT().HasData()
			buffer := getPacketBuffer()
			defer buffer.Release()
			packet, err := tp.packer.AppendPacket(buffer, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
			require.NoError(t, err)
			require.Len(t, packet.Frames, 1)
			require.Same(t, frame, packet.Frames[0].Frame)
			require.True(t, packet.IsAckEliciting())
			require.Nil(t, packet.Frames[0].Handler)

			replacement := bytes.Repeat([]byte{0x93}, len(original))
			require.NoError(t, c.SendDatagram(replacement))
			next := c.datagramQueue.Peek()
			require.Equal(t, replacement, next.Data)
			if mode == "copied" {
				require.Nil(t, frame.Data)
				require.Same(t, backing, &next.Data[0])
				_, err := frame.Append(nil, c.version)
				require.Error(t, err)
			} else {
				require.Equal(t, original, frame.Data)
				require.NotSame(t, backing, &next.Data[0])
			}
			require.Equal(t, &qlog.DatagramFrame{Length: int64(len(original))}, toQlogFrame(frame).Frame)
			decoded := decodeGSOTestPacket(t, testPackerConnIDLen, buffer.Data)
			require.Equal(t, [][]byte{original}, decoded.datagrams)
		})
	}
}

func TestPackLargeDatagramFrame(t *testing.T) {
	// If a packet contains an ACK, and doesn't have enough space for the DATAGRAM frame,
	// it should be skipped. It will be packed in the next packet.
	const maxPacketSize = 1000
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(&wire.AckFrame{AckRanges: []wire.AckRange{{Largest: 100}}})
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	f := &wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, maxPacketSize-10)}
	tp.datagramQueue.Add(f)
	tp.framer.EXPECT().HasData()
	buffer := getPacketBuffer()
	p, err := tp.packer.AppendPacket(buffer, maxPacketSize, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.NotNil(t, p.Ack)
	require.Empty(t, p.Frames)
	require.NotEmpty(t, buffer.Data)
	require.Equal(t, f, tp.datagramQueue.Peek()) // make sure the frame is still there

	// Now try packing again, but with a smaller packet size.
	// The DATAGRAM frame should now be dropped, as we can't expect to ever be able tosend it out.
	const newMaxPacketSize = maxPacketSize - 10
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x43), protocol.PacketNumberLen2)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.framer.EXPECT().HasData()
	buffer = getPacketBuffer()
	p, err = tp.packer.AppendPacket(buffer, newMaxPacketSize, monotime.Now(), protocol.Version1)
	require.ErrorIs(t, err, errNothingToPack)
	require.Nil(t, tp.datagramQueue.Peek()) // make sure the frame is gone
}

func TestPackRetransmissions(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	f := &wire.CryptoFrame{Data: []byte("Initial")}
	tp.retransmissionQueue.addInitial(f)
	tp.retransmissionQueue.addHandshake(&wire.CryptoFrame{Data: []byte("Handshake")})
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().GetInitialSealer().Return(newTestLongHeaderSealer(), nil)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionInitial, gomock.Any(), false)
	p, err := tp.packer.PackCoalescedPacket(false, 1000, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Len(t, p.longHdrPackets, 1)
	require.Equal(t, protocol.EncryptionInitial, p.longHdrPackets[0].EncryptionLevel())
	require.Len(t, p.longHdrPackets[0].frames, 1)
	require.Equal(t, f, p.longHdrPackets[0].frames[0].Frame)
	require.NotNil(t, p.longHdrPackets[0].frames[0].Handler)
}

func packMaxNumNonAckElicitingAcks(t *testing.T, tp *testPacketPacker, mockCtrl *gomock.Controller, maxPacketSize protocol.ByteCount) {
	t.Helper()
	for range protocol.MaxNonAckElicitingAcks {
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
		tp.framer.EXPECT().HasData().Return(true)
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false).Return(
			&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 1}}},
		)
		expectAppendFrames(tp.framer, nil, nil)
		p, err := tp.packer.AppendPacket(getPacketBuffer(), maxPacketSize, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.NotNil(t, p.Ack)
		require.Empty(t, p.Frames)
	}
}

func TestPackEvery20thPacketAckEliciting(t *testing.T) {
	const maxPacketSize = 1000
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)

	// send the maximum number of non-ACK-eliciting packets
	packMaxNumNonAckElicitingAcks(t, tp, mockCtrl, maxPacketSize)

	// Now there's nothing to send, so we shouldn't generate a packet just to send a PING
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
	tp.framer.EXPECT().HasData().Return(true)
	expectAppendFrames(tp.framer, nil, nil)
	_, err := tp.packer.AppendPacket(getPacketBuffer(), maxPacketSize, monotime.Now(), protocol.Version1)
	require.ErrorIs(t, err, errNothingToPack)

	// Now we have an ACK to send. We should bundle a PING to make the packet ack-eliciting.
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.framer.EXPECT().HasData().Return(true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false).Return(
		&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 1}}},
	)
	expectAppendFrames(tp.framer, nil, nil)
	p, err := tp.packer.AppendPacket(getPacketBuffer(), maxPacketSize, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Len(t, p.Frames, 1)
	require.Equal(t, &wire.PingFrame{}, p.Frames[0].Frame)
	require.Nil(t, p.Frames[0].Handler) // make sure the PING is not retransmitted if lost

	// make sure the next packet doesn't contain another PING
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.framer.EXPECT().HasData().Return(true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false).Return(
		&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 1}}},
	)
	expectAppendFrames(tp.framer, nil, nil)
	p, err = tp.packer.AppendPacket(getPacketBuffer(), maxPacketSize, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.NotNil(t, p.Ack)
	require.Empty(t, p.Frames)
}

func TestPackLongHeaderPadToAtLeast4Bytes(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen1)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(0x42))

	sealer := newTestLongHeaderSealer()
	tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(sealer, nil)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
	tp.retransmissionQueue.addHandshake(&wire.PingFrame{})
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionHandshake, gomock.Any(), false)

	packet, err := tp.packer.PackCoalescedPacket(false, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.NotNil(t, packet)
	require.Len(t, packet.longHdrPackets, 1)
	require.Nil(t, packet.shortHdrPacket)

	hdr, _, _, err := wire.ParsePacket(packet.buffer.Data)
	require.NoError(t, err)
	data := packet.buffer.Data
	extHdr, err := hdr.ParseExtended(data)
	require.NoError(t, err)
	require.Equal(t, protocol.PacketNumberLen1, extHdr.PacketNumberLen)

	data = data[extHdr.ParsedLen():]
	require.Len(t, data, 4-1 /* packet number length */ +sealer.Overhead())
	// first bytes should be 2 PADDING frames...
	require.Equal(t, []byte{0, 0}, data[:2])
	// ...followed by the PING frame
	frameParser := wire.NewFrameParser(false, false, false)

	frameType, lt, err := frameParser.ParseType(data[2:], protocol.EncryptionHandshake)
	require.NoError(t, err)
	require.Equal(t, 1, lt)
	frame, l, err := frameParser.ParseLessCommonFrame(frameType, data[2+lt:], protocol.Version1)
	require.NoError(t, err)
	require.IsType(t, &wire.PingFrame{}, frame)
	require.Zero(t, l)
	require.Equal(t, sealer.Overhead(), len(data)-2-lt)
}

func TestPackShortHeaderPadToAtLeast4Bytes(t *testing.T) {
	// small stream ID, such that only a single byte is consumed
	f := &wire.StreamFrame{StreamID: 0x10, Fin: true}
	require.Equal(t, protocol.ByteCount(2), f.Length(protocol.Version1))

	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen1)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
	sealer := newMockShortHeaderSealer(mockCtrl)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
	tp.framer.EXPECT().HasData().Return(true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
	expectAppendFrames(tp.framer, nil, []ackhandler.StreamFrame{{Frame: f}})

	buffer := getPacketBuffer()
	_, err := tp.packer.AppendPacket(buffer, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	// cut off the tag that the mock sealer added
	buffer.Data = buffer.Data[:buffer.Len()-protocol.ByteCount(sealer.Overhead())]
	data := buffer.Data

	l, _, pnLen, _, err := wire.ParseShortHeader(data, testPackerConnIDLen)
	require.NoError(t, err)
	payload := data[l:]
	require.Equal(t, protocol.PacketNumberLen1, pnLen)
	require.Equal(t, 4-1 /* packet number length */, len(payload))
	// the first byte of the payload should be a PADDING frame...
	require.Equal(t, byte(0), payload[0])

	// ... followed by the STREAM frame
	frameParser := wire.NewFrameParser(false, false, false)
	frameType, l, err := frameParser.ParseType(payload[1:], protocol.Encryption1RTT)
	require.NoError(t, err)
	require.Equal(t, 1, l)
	require.True(t, frameType.IsStreamFrameType())

	frame, frameLen, err := wire.ParseStreamFrame(payload[1+l:], frameType, protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, f, frame)
	require.Equal(t, len(payload)-2, frameLen)
}

func TestPackInitialProbePacket(t *testing.T) {
	t.Run("client", func(t *testing.T) {
		t.Setenv(disableClientHelloScramblingEnv, "true")
		testPackProbePacket(t, protocol.EncryptionInitial, protocol.PerspectiveClient)
	})
	t.Run("server", func(t *testing.T) {
		testPackProbePacket(t, protocol.EncryptionInitial, protocol.PerspectiveServer)
	})
}

func TestPackHandshakeProbePacket(t *testing.T) {
	t.Run("client", func(t *testing.T) {
		testPackProbePacket(t, protocol.EncryptionHandshake, protocol.PerspectiveClient)
	})
	t.Run("server", func(t *testing.T) {
		testPackProbePacket(t, protocol.EncryptionHandshake, protocol.PerspectiveServer)
	})
}

func testPackProbePacket(t *testing.T, encLevel protocol.EncryptionLevel, perspective protocol.Perspective) {
	const maxPacketSize protocol.ByteCount = 1234
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, perspective)

	var cryptoData []byte
	switch encLevel {
	case protocol.EncryptionInitial:
		tp.sealingManager.EXPECT().GetInitialSealer().Return(newTestLongHeaderSealer(), nil)
		var err error
		cryptoData, err = getClientHello("")
		require.NoError(t, err)
		tp.packer.cryptoStreamManager.initialStream.Write(cryptoData)
	case protocol.EncryptionHandshake:
		tp.sealingManager.EXPECT().GetHandshakeSealer().Return(newTestLongHeaderSealer(), nil)
		cryptoData = []byte("foobar")
		tp.packer.cryptoStreamManager.handshakeStream.Write(cryptoData)
	}
	tp.ackFramer.EXPECT().GetAckFrame(encLevel, gomock.Any(), false)
	tp.pnManager.EXPECT().PeekPacketNumber(encLevel).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(encLevel).Return(protocol.PacketNumber(0x42))

	p, err := tp.packer.PackPTOProbePacket(encLevel, maxPacketSize, false, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.NotNil(t, p)
	require.Len(t, p.longHdrPackets, 1)
	packet := p.longHdrPackets[0]
	require.Equal(t, encLevel, packet.EncryptionLevel())
	if encLevel == protocol.EncryptionInitial {
		require.GreaterOrEqual(t, p.buffer.Len(), protocol.ByteCount(protocol.MinInitialPacketSize))
		require.Equal(t, maxPacketSize, p.buffer.Len())
	}
	require.Len(t, packet.frames, 1)
	require.Equal(t, cryptoData, packet.frames[0].Frame.(*wire.CryptoFrame).Data)
	hdrs, more := parsePacket(t, p.buffer.Data)
	require.Len(t, hdrs, 1)
	switch encLevel {
	case protocol.EncryptionInitial:
		require.Equal(t, protocol.PacketTypeInitial, hdrs[0].Type)
	case protocol.EncryptionHandshake:
		require.Equal(t, protocol.PacketTypeHandshake, hdrs[0].Type)
	}
	require.Empty(t, more)
}

func TestPack1RTTProbePacket(t *testing.T) {
	const maxPacketSize protocol.ByteCount = 999

	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
	tp.framer.EXPECT().HasData().Return(true)
	tp.framer.EXPECT().AppendControlFrames(gomock.Any(), gomock.Any(), gomock.Any(), protocol.Version1).DoAndReturn(
		func(cf []ackhandler.Frame, _ protocol.ByteCount, _ monotime.Time, _ protocol.Version) ([]ackhandler.Frame, protocol.ByteCount) {
			return cf, 0
		},
	)
	tp.framer.EXPECT().AppendStreamFrames(gomock.Any(), gomock.Any(), gomock.Any(), protocol.Version1).DoAndReturn(
		func(cf []ackhandler.Frame, sf []ackhandler.StreamFrame, size protocol.ByteCount, v protocol.Version) ([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount) {
			f, split := (&wire.StreamFrame{Data: make([]byte, 2*maxPacketSize)}).MaybeSplitOffFrame(size, v)
			require.True(t, split)
			return cf, append(sf, ackhandler.StreamFrame{Frame: f}), f.Length(v)
		},
	)

	p, err := tp.packer.PackPTOProbePacket(protocol.Encryption1RTT, maxPacketSize, false, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.NotNil(t, p)
	require.True(t, p.IsOnlyShortHeaderPacket())
	require.Empty(t, p.longHdrPackets)
	require.NotNil(t, p.shortHdrPacket)
	packet := p.shortHdrPacket
	require.Empty(t, packet.Frames)
	require.Len(t, packet.StreamFrames, 1)
	require.Equal(t, maxPacketSize, packet.Length)
}

func TestAckFrequencyPacksOnlyAt1RTTAndExpeditesProbe(t *testing.T) {
	ctrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
	now := monotime.Now()
	rtt := utils.NewRTTStats()
	rtt.SetMaxAckDelay(25 * time.Millisecond)
	rtt.UpdateRTT(20*time.Millisecond, 0)
	minDelay := time.Millisecond
	conn := &Conn{
		handshakeConfirmed:         true,
		perspective:                protocol.PerspectiveClient,
		effectiveInitialPacketSize: 1200,
		peerParams:                 &wire.TransportParameters{MinAckDelay: &minDelay},
		sentPacketHandler:          ackhandler.NewSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger),
		emission:                   packetEmission{packer: tp.packer},
	}
	conn.enableAckFrequencySender(8)
	tp.framer.EXPECT().HasData().Return(false).AnyTimes()
	// Force the common application-data packer down its actual 0-RTT path,
	// even with a sender already installed. No control work is consumed.
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption0RTT).Return(protocol.PacketNumber(0), protocol.PacketNumberLen2)
	_, early := tp.packer.maybeGetAppDataPacketFor0RTT(newTestLongHeaderSealer(), 1200, now, protocol.Version1)
	require.Empty(t, early.frames)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(ctrl), nil)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(3), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(3))
	packet, err := tp.packer.PackPTOProbePacket(protocol.Encryption1RTT, 1200, true, now, protocol.Version1)
	require.NoError(t, err)
	t.Cleanup(packet.buffer.Release)
	var gotRequest, gotImmediate bool
	for _, f := range packet.shortHdrPacket.Frames {
		switch f.Frame.(type) {
		case *wire.AckFrequencyFrame:
			gotRequest = true
		case *wire.ImmediateAckFrame:
			gotImmediate = true
			f.Handler.OnLost(f.Frame)
		}
	}
	require.True(t, gotRequest)
	require.True(t, gotImmediate)
	require.False(t, tp.retransmissionQueue.HasData(protocol.Encryption1RTT))
}

type sizedAckSource struct {
	ackFrameSource
	ack *wire.AckFrame
}

func (s sizedAckSource) CanFitAppDataAck(size protocol.ByteCount, _ monotime.Time, v protocol.Version) bool {
	return s.ack.Length(v) <= size
}

func TestPackerPreservesNegotiatedAckWhenSpaceIsLimited(t *testing.T) {
	for _, onlyAck := range []bool{true, false} {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
		frame := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 25, Largest: 25}, {Smallest: 19, Largest: 20}, {Smallest: 7, Largest: 9}}}
		tp.packer.acks = sizedAckSource{tp.ackFramer, frame}
		tp.framer.EXPECT().HasData().Return(false).AnyTimes()
		// Reserve the byte the packer may need for its periodic PING.
		tp.packer.numNonAckElicitingAcks = protocol.MaxNonAckElicitingAcks
		now := monotime.Now()
		limit := frame.Length(protocol.Version1)
		var pl payload
		tp.packer.composeNextPacketInto(nil, ackhandler.AckCarriage{}, limit, onlyAck, true, false, false, now, protocol.Version1, nil, &pl)
		require.Nil(t, pl.ack)
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, now, true).Return(frame)
		pl = payload{}
		tp.packer.composeNextPacketInto(nil, ackhandler.AckCarriage{}, limit+1, onlyAck, true, false, false, now, protocol.Version1, nil, &pl)
		require.Same(t, frame, pl.ack)
		require.Len(t, frame.AckRanges, 3)
	}
}

func TestPackerSolicitsProofOfAmbiguousAck(t *testing.T) {
	ctrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
	frame := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 25, Largest: 25}, {Smallest: 19, Largest: 20}, {Smallest: 7, Largest: 9}}}
	tp.packer.acks = sizedAckSource{tp.ackFramer, frame}
	tp.packer.needsAckSubmissionPing = func() bool { return true }
	tp.packer.selectedAckNeedsPing = func() bool { return true }
	now := monotime.Now()
	limit := frame.Length(protocol.Version1)
	pack := func(size protocol.ByteCount) payload {
		return tp.packer.maybeGetAppDataPacket(nil, ackhandler.AckCarriage{}, size, true, true, false, false, now, protocol.Version1, nil)
	}
	require.Nil(t, pack(limit).ack, "room for the complete protected report and its PING is required")
	for _, counter := range []int{0, protocol.MaxNonAckElicitingAcks} {
		tp.packer.numNonAckElicitingAcks = counter
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, now, true).Return(frame)
		pl := pack(limit + 1)
		require.Same(t, frame, pl.ack)
		require.Len(t, pl.frames, 1)
		require.IsType(t, &wire.PingFrame{}, pl.frames[0].Frame)
		require.Equal(t, limit+1, pl.length)
	}
	tp.framer.EXPECT().HasData().Return(true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, now, false).Return(frame)
	data := ackhandler.StreamFrame{Frame: &wire.StreamFrame{Data: []byte("application data")}}
	expectAppendFrames(tp.framer, nil, []ackhandler.StreamFrame{data})
	pl := tp.packer.maybeGetAppDataPacket(nil, ackhandler.AckCarriage{}, 1200, false, true, false, false, now, protocol.Version1, nil)
	require.Same(t, frame, pl.ack)
	require.Equal(t, []ackhandler.StreamFrame{data}, pl.streamFrames)
	require.Empty(t, pl.frames, "STREAM already solicits peer feedback")
}

func TestPackerKeepsRegularAckSeparateFromProofRetry(t *testing.T) {
	config := &Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true}
	require.NoError(t, config.ConfigureAckFrequencyV1(true, 0))
	c := newConfiguredEmissionTestConnection(t, false, config).conn
	h := &c.receivedPacketHandler
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond}))
	pack := func(at monotime.Time, largest protocol.PacketNumber) (*packetBuffer, []ackhandler.Frame) {
		t.Helper()
		buf := getPacketBuffer()
		t.Cleanup(buf.Release)
		receipt, err := c.emission.appendPacket(buf, 1200, false, protocol.ECNNon, at)
		require.NoError(t, err)
		hdr, _, _, _, err := wire.ParseShortHeader(buf.Data, c.connIDManager.Get().Len())
		require.NoError(t, err)
		payload := buf.Data[hdr : len(buf.Data)-7] // transparent fixture tag
		parser := wire.NewFrameParser(false, false, true)
		typ, n, err := parser.ParseType(payload, protocol.Encryption1RTT)
		require.NoError(t, err)
		require.True(t, typ.IsAckFrameType())
		ack, _, err := parser.ParseAckFrame(typ, payload[n:], protocol.Encryption1RTT, protocol.Version1)
		require.NoError(t, err)
		require.Equal(t, largest, ack.LargestAcked())
		return buf, receipt.frames
	}

	now := monotime.Now()
	require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	first, frames := pack(now, 0)
	require.Empty(t, frames)
	require.NotNil(t, first.ackReport)
	first.uncertainAckReport()
	retryAt := h.GetAlarmTimeout()
	regularAt := now.Add(time.Millisecond)
	require.True(t, retryAt.After(regularAt))
	require.NoError(t, h.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption1RTT, regularAt, true))
	regular, frames := pack(regularAt, 1)
	require.Nil(t, regular.ackReport, "regular feedback leaves the earlier carrier eligible for proof")
	require.Empty(t, frames, "regular feedback does not solicit an extra peer ACK")
	retry, frames := pack(retryAt, 1)
	require.NotNil(t, retry.ackReport)
	require.Len(t, frames, 1)
	require.IsType(t, &wire.PingFrame{}, frames[0].Frame)
}

// A control-only announcement packs a PING with any queued ACK and reads no
// payload: the framer (whose mock expects nothing), retransmissions and DATAGRAMs
// stay queued.
func TestPackPingPacket1RTT(t *testing.T) {
	const maxPacketSize protocol.ByteCount = 1234
	for _, withAck := range []bool{true, false} {
		name := "PING alone"
		if withAck {
			name = "ACK and PING"
		}
		t.Run(name, func(t *testing.T) {
			mockCtrl := gomock.NewController(t)
			tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveClient)
			tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
			tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
			tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x42))
			var ack *wire.AckFrame
			if withAck {
				ack = &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 10}}}
			}
			tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(ack)
			tp.retransmissionQueue.addAppData(&wire.MaxDataFrame{MaximumData: 0x1337})
			require.NoError(t, tp.datagramQueue.Add(&wire.DatagramFrame{Data: []byte("foobar")}))

			p, err := tp.packer.packPingPacket1RTT(nil, ackhandler.AckCarriage{}, maxPacketSize, monotime.Now(), protocol.Version1)
			require.NoError(t, err)
			require.True(t, p.IsOnlyShortHeaderPacket())
			packet := p.shortHdrPacket
			require.Equal(t, ack, packet.Ack)
			require.Len(t, packet.Frames, 1)
			require.IsType(t, &wire.PingFrame{}, packet.Frames[0].Frame)
			require.Empty(t, packet.StreamFrames)
			require.True(t, packet.IsAckEliciting())
			require.LessOrEqual(t, packet.Length, maxPacketSize)
			require.Equal(t, packet.Length, p.buffer.Len())
			require.True(t, tp.retransmissionQueue.HasData(protocol.Encryption1RTT), "retransmissions stay queued")
			require.NotNil(t, tp.datagramQueue.Peek(), "and so does the DATAGRAM")
		})
	}
}

func TestPackPTOProbePacketNothingToPack(t *testing.T) {
	t.Run("Initial", func(t *testing.T) {
		testPackPTOProbePacketNothingToPack(t, protocol.EncryptionInitial)
	})
	t.Run("Handshake", func(t *testing.T) {
		testPackPTOProbePacketNothingToPack(t, protocol.EncryptionHandshake)
	})
	t.Run("1-RTT", func(t *testing.T) {
		testPackPTOProbePacketNothingToPack(t, protocol.Encryption1RTT)
	})
}

func testPackPTOProbePacketNothingToPack(t *testing.T, encLevel protocol.EncryptionLevel) {
	const maxPacketSize protocol.ByteCount = 1234
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)

	switch encLevel {
	case protocol.EncryptionInitial:
		tp.sealingManager.EXPECT().GetInitialSealer().Return(newTestLongHeaderSealer(), nil).Times(2)
	case protocol.EncryptionHandshake:
		tp.sealingManager.EXPECT().GetHandshakeSealer().Return(newTestLongHeaderSealer(), nil).Times(2)
	case protocol.Encryption1RTT:
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil).Times(2)
		tp.framer.EXPECT().HasData().Times(2)
	}
	tp.pnManager.EXPECT().PeekPacketNumber(encLevel).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2).MaxTimes(2)
	tp.ackFramer.EXPECT().GetAckFrame(encLevel, gomock.Any(), true).Times(2)

	// don't force a PING to be sent
	packet, err := tp.packer.PackPTOProbePacket(encLevel, maxPacketSize, false, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Nil(t, packet)

	// now force a PING to be sent
	tp.pnManager.EXPECT().PopPacketNumber(encLevel).Return(protocol.PacketNumber(0x42))
	packet, err = tp.packer.PackPTOProbePacket(encLevel, maxPacketSize, true, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.NotNil(t, packet)
	var frames []ackhandler.Frame
	switch encLevel {
	case protocol.EncryptionInitial, protocol.EncryptionHandshake:
		require.Len(t, packet.longHdrPackets, 1)
		require.Nil(t, packet.shortHdrPacket)
		require.Equal(t, encLevel, packet.longHdrPackets[0].EncryptionLevel())
		frames = packet.longHdrPackets[0].frames
	case protocol.Encryption1RTT:
		require.Empty(t, packet.longHdrPackets)
		require.NotNil(t, packet.shortHdrPacket)
		frames = packet.shortHdrPacket.Frames
	}

	require.Len(t, frames, 1)
	require.Equal(t, &wire.PingFrame{}, frames[0].Frame)
	require.Equal(t, emptyHandler{}, frames[0].Handler)
}

func TestPackMTUProbePacket(t *testing.T) {
	const (
		maxPacketSize   protocol.ByteCount = 1000
		probePacketSize                    = maxPacketSize + 42
	)

	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveClient)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x43), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x43))
	ping := ackhandler.Frame{Frame: &wire.PingFrame{}}
	p, buffer, err := tp.packer.PackMTUProbePacket(ping, probePacketSize, protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, probePacketSize, p.Length)
	require.Equal(t, protocol.PacketNumber(0x43), p.PacketNumber)
	require.Len(t, buffer.Data, int(probePacketSize))
	require.True(t, p.IsPathMTUProbePacket)
	require.False(t, p.IsPathProbePacket)
}

func TestPackPathProbePacket(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x43), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(0x43))

	p, buf, err := tp.packer.PackPathProbePacket(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		[]ackhandler.Frame{
			{Frame: &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}},
			{Frame: &wire.PathResponseFrame{Data: [8]byte{8, 7, 6, 5, 4, 3, 2, 1}}},
		},
		protocol.Version1,
	)
	require.NoError(t, err)
	require.Equal(t, protocol.PacketNumber(0x43), p.PacketNumber)
	require.Nil(t, p.Ack)
	require.Empty(t, p.StreamFrames)
	require.Len(t, p.Frames, 2)
	// the frame order is randomized
	frames := []wire.Frame{p.Frames[0].Frame, p.Frames[1].Frame}
	require.Contains(t, frames, &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}})
	require.Contains(t, frames, &wire.PathResponseFrame{Data: [8]byte{8, 7, 6, 5, 4, 3, 2, 1}})
	require.Len(t, buf.Data, protocol.MinInitialPacketSize)
	require.True(t, p.IsPathProbePacket)
	require.False(t, p.IsPathMTUProbePacket)
}

// Transparent long-header protection for lifecycle fixtures. Its shape matches
// the existing short-header fixture without introducing a fallible long seal.
type testLongHeaderSealer struct{}

func (testLongHeaderSealer) Seal(dst, src []byte, _ protocol.PacketNumber, _ []byte) []byte {
	return append(src, bytes.Repeat([]byte{'s'}, 7)...)
}
func (testLongHeaderSealer) Overhead() int                       { return 7 }
func (testLongHeaderSealer) EncryptHeader([]byte, *byte, []byte) {}
func newTestLongHeaderSealer() handshake.LongHeaderSealer        { return testLongHeaderSealer{} }

// parseSerializedPayloadFrames decodes every non-PADDING frame from unencrypted
// serialized packet payload bytes (excluding the 7-byte transparent sealer tag).
func parseSerializedPayloadFrames(t *testing.T, payload []byte, encLevel protocol.EncryptionLevel) []wire.Frame {
	t.Helper()
	parser := wire.NewFrameParser(true, false, false)
	var frames []wire.Frame
	for len(payload) > 0 {
		typ, n, err := parser.ParseType(payload, encLevel)
		require.NoError(t, err)
		payload = payload[n:]
		if typ == 0 {
			continue
		}
		var frame wire.Frame
		switch {
		case typ == wire.FrameTypeAck || typ == wire.FrameTypeAckECN:
			frame, n, err = parser.ParseAckFrame(typ, payload, encLevel, protocol.Version1)
		case typ.IsStreamFrameType():
			frame, n, err = parser.ParseStreamFrame(typ, payload, protocol.Version1)
		case typ.IsDatagramFrameType():
			frame, n, err = parser.ParseDatagramFrame(typ, payload, protocol.Version1)
		default:
			frame, n, err = parser.ParseLessCommonFrame(typ, payload, protocol.Version1)
		}
		require.NoError(t, err)
		payload = payload[n:]
		frames = append(frames, frame)
	}
	return frames
}

func parseSerializedShortHeaderFrames(t *testing.T, raw []byte, connIDLen int) []wire.Frame {
	t.Helper()
	hdrLen, _, _, _, err := wire.ParseShortHeader(raw, connIDLen)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(raw)-hdrLen, 7)
	return parseSerializedPayloadFrames(t, raw[hdrLen:len(raw)-7], protocol.Encryption1RTT)
}

func parseSerializedLongHeaderFrames(t *testing.T, raw []byte, encLevel protocol.EncryptionLevel) []wire.Frame {
	t.Helper()
	hdr, _, _, err := wire.ParsePacket(raw)
	require.NoError(t, err)
	extHdr, err := hdr.ParseExtended(raw)
	require.NoError(t, err)
	start := int(extHdr.ParsedLen())
	end := start + int(extHdr.Length) - int(extHdr.PacketNumberLen) - 7
	require.GreaterOrEqual(t, end, start)
	return parseSerializedPayloadFrames(t, raw[start:end], encLevel)
}

func TestPackPostHandshakeCryptoSerializedAscendingOrder(t *testing.T) {
	for _, tc := range []struct {
		name              string
		maxPacketSize     protocol.ByteCount
		payloadSize       int
		expectMultiInPkt  bool
		expectMultiplePkt bool
	}{
		{
			name:              "standard 1200B packets",
			maxPacketSize:     1200,
			payloadSize:       5432,
			expectMultiInPkt:  true,
			expectMultiplePkt: true,
		},
		{
			name:              "jumbo 9000B packets",
			maxPacketSize:     8957,
			payloadSize:       20500,
			expectMultiInPkt:  true,
			expectMultiplePkt: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveServer)
			tp.packer.rand = *mrand.New(mrand.NewPCG(7, 11))
			sealer := newMockShortHeaderSealer(ctrl)
			tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil).AnyTimes()
			tp.framer.EXPECT().HasData().Return(false).AnyTimes()

			payload := make([]byte, tc.payloadSize)
			for i := range payload {
				payload[i] = byte(i*31 + 7)
			}
			require.NoError(t, tp.cryptoStreamManager.Write(protocol.Encryption1RTT, payload))

			var (
				pn                protocol.PacketNumber = 10
				expectedOffset    protocol.ByteCount
				packetCount       int
				maxCryptoInPacket int
				reconstructed     []byte
				firstCryptoFrame  ackhandler.Frame
			)
			for {
				tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(pn, protocol.PacketNumberLen2)
				hasMore := tp.cryptoStreamManager.HasData(protocol.Encryption1RTT)
				if hasMore {
					tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(pn)
					// Pending 1-RTT CRYPTO must allow ACK piggybacking (onlyIfQueued == false).
					tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
				} else {
					tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true)
				}
				buf := getPacketBufferForCeiling(packetCeiling(tc.maxPacketSize))
				pkt, err := tp.packer.AppendPacket(buf, tc.maxPacketSize, monotime.Now(), protocol.Version1)
				if errors.Is(err, errNothingToPack) {
					buf.Release()
					break
				}
				require.NoError(t, err)
				pn++
				packetCount++

				// Verify serialized wire frames directly from the packet buffer.
				wireFrames := parseSerializedShortHeaderFrames(t, buf.Data, testPackerConnIDLen)
				var cryptoInPacket int
				for _, wf := range wireFrames {
					cf, ok := wf.(*wire.CryptoFrame)
					if !ok {
						continue
					}
					cryptoInPacket++
					require.Equal(t, expectedOffset, cf.Offset, "wire CRYPTO offsets must be strictly ascending and contiguous")
					require.LessOrEqual(t, cf.Length(protocol.Version1), protocol.ByteCount(protocol.MaxPostHandshakeCryptoFrameSize))
					expectedOffset += protocol.ByteCount(len(cf.Data))
					reconstructed = append(reconstructed, cf.Data...)
				}
				buf.Release()
				require.Greater(t, cryptoInPacket, 0)
				if cryptoInPacket > maxCryptoInPacket {
					maxCryptoInPacket = cryptoInPacket
				}
				for _, af := range pkt.Frames {
					if _, ok := af.Frame.(*wire.CryptoFrame); ok {
						require.NotNil(t, af.Handler, "new 1-RTT CRYPTO frames must retain retransmission handler")
						if firstCryptoFrame.Frame == nil {
							firstCryptoFrame = af
						}
					}
				}
			}
			require.Equal(t, payload, reconstructed)
			require.False(t, tp.cryptoStreamManager.HasData(protocol.Encryption1RTT))
			if tc.expectMultiInPkt {
				require.Greater(t, maxCryptoInPacket, 1, "expected at least one packet with multiple serialized CRYPTO frames")
			}
			if tc.expectMultiplePkt {
				require.Greater(t, packetCount, 1, "expected multi-packet drain")
			}

			// Verify OnLost routes the frame back to the 1-RTT retransmission queue.
			require.NotNil(t, firstCryptoFrame.Frame)
			firstCryptoFrame.Handler.OnLost(firstCryptoFrame.Frame)
			require.True(t, tp.retransmissionQueue.HasData(protocol.Encryption1RTT))
		})
	}
}

func TestPackPostHandshakeCryptoPreservesDatagramAndRetransmissionOrder(t *testing.T) {
	for iter := range 20 {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveServer)
		tp.packer.rand = *mrand.New(mrand.NewPCG(uint64(iter+1), uint64(iter*17+3)))
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(42), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(42))
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(ctrl), nil)
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
		tp.framer.EXPECT().HasData().Return(true)

		// Queue retransmissions, control frames, newly sent 1-RTT CRYPTO, a trailing
		// DATA_BLOCKED frame from AppendStreamFrames (exercising newCryptoEnd < shuffle),
		// and multiple DATAGRAMs into one jumbo packet.
		retransCrypto := &wire.CryptoFrame{Offset: 90000, Data: []byte("retrans-crypto")}
		tp.retransmissionQueue.addAppData(retransCrypto)
		tp.retransmissionQueue.addAppData(&wire.PingFrame{})
		tp.framer.EXPECT().AppendControlFrames(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
			func(cf []ackhandler.Frame, _ protocol.ByteCount, _ monotime.Time, v protocol.Version) ([]ackhandler.Frame, protocol.ByteCount) {
				f1 := &wire.HandshakeDoneFrame{}
				f2 := &wire.MaxDataFrame{MaximumData: 4096}
				return append(cf, ackhandler.Frame{Frame: f1}, ackhandler.Frame{Frame: f2}), f1.Length(v) + f2.Length(v)
			},
		)
		tp.framer.EXPECT().AppendStreamFrames(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
			func(cf []ackhandler.Frame, sf []ackhandler.StreamFrame, _ protocol.ByteCount, v protocol.Version) ([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount) {
				blocked := &wire.DataBlockedFrame{MaximumData: 8192}
				return append(cf, ackhandler.Frame{Frame: blocked}), sf, blocked.Length(v)
			},
		)
		require.NoError(t, tp.cryptoStreamManager.Write(protocol.Encryption1RTT, bytes.Repeat([]byte{'c'}, 3500)))
		for i := range 3 {
			require.NoError(t, tp.datagramQueue.Add(&wire.DatagramFrame{
				DataLenPresent: true,
				Data:           bytes.Repeat([]byte{byte(i + 1)}, 1000),
			}))
		}

		buf := getPacketBufferForCeiling(8972)
		_, err := tp.packer.AppendPacket(buf, 8957, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		wireFrames := parseSerializedShortHeaderFrames(t, buf.Data, testPackerConnIDLen)

		var (
			sawRetransCrypto bool
			sawDataBlocked   bool
			newOffsets       []protocol.ByteCount
			datagramIDs      []byte
		)
		for _, wf := range wireFrames {
			switch f := wf.(type) {
			case *wire.CryptoFrame:
				if f.Offset == retransCrypto.Offset {
					sawRetransCrypto = true
				} else {
					newOffsets = append(newOffsets, f.Offset)
				}
			case *wire.DataBlockedFrame:
				sawDataBlocked = true
			case *wire.DatagramFrame:
				datagramIDs = append(datagramIDs, f.Data[0])
			}
		}
		buf.Release()
		require.True(t, sawRetransCrypto, "retransmitted CRYPTO frame must be selected")
		require.True(t, sawDataBlocked, "post-CRYPTO DATA_BLOCKED frame must be preserved after rotation")
		require.Len(t, newOffsets, 4, "expected 4 newly sent 1-RTT CRYPTO frames in jumbo packet")
		for i := 1; i < len(newOffsets); i++ {
			require.Greater(t, newOffsets[i], newOffsets[i-1], "newly sent 1-RTT CRYPTO wire offsets must remain ascending (iter %d)", iter)
		}
		require.Equal(t, []byte{1, 2, 3}, datagramIDs, "DATAGRAM wire order must remain FIFO (iter %d)", iter)
	}
}

func TestPackInitialAndHandshakeRetainShuffleBehavior(t *testing.T) {
	t.Run("Initial with ClientHello scrambling", func(t *testing.T) {
		skipIfDisableScramblingEnvSet(t)

		clientHello, err := getClientHello("quic-go.net")
		require.NoError(t, err)

		// Verify ClientHello scrambling still produces multiple Initial CRYPTO frames
		// with out-of-order cut offsets, and multi-frame Initial packets still shuffle.
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
		tp.packer.rand = *mrand.New(mrand.NewPCG(1, 2))
		tp.sealingManager.EXPECT().GetInitialSealer().Return(newTestLongHeaderSealer(), nil).AnyTimes()
		tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
		tp.sealingManager.EXPECT().Get0RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
		tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionInitial, gomock.Any(), false).AnyTimes()
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2).AnyTimes()
		tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(1)).AnyTimes()

		var sawShuffledOrder, sawScrambledCut bool
		for range 32 {
			*tp.initialStream = *newInitialCryptoStream(true)
			_, err := tp.initialStream.Write(clientHello)
			require.NoError(t, err)
			p, err := tp.packer.PackCoalescedPacket(false, 1452, monotime.Now(), protocol.Version1)
			require.NoError(t, err)
			require.NotNil(t, p)
			wireFrames := parseSerializedLongHeaderFrames(t, p.buffer.Data, protocol.EncryptionInitial)
			p.buffer.Release()
			var offsets []protocol.ByteCount
			for _, wf := range wireFrames {
				if cf, ok := wf.(*wire.CryptoFrame); ok {
					offsets = append(offsets, cf.Offset)
				}
			}
			require.GreaterOrEqual(t, len(offsets), 2, "ClientHello scrambling must emit multiple CRYPTO frames")
			if offsets[0] != 0 {
				sawShuffledOrder = true
			}
			for i := 1; i < len(offsets); i++ {
				if offsets[i] < offsets[i-1] {
					sawScrambledCut = true
				}
			}
		}
		require.True(t, sawScrambledCut, "ClientHello scrambling must remain active")
		require.True(t, sawShuffledOrder, "multi-frame Initial packets must retain shuffle behavior")
	})

	t.Run("Handshake multi-frame shuffle", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveServer)
		tp.packer.rand = *mrand.New(mrand.NewPCG(3, 5))
		tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped).AnyTimes()
		tp.sealingManager.EXPECT().GetHandshakeSealer().Return(newTestLongHeaderSealer(), nil).AnyTimes()
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
		tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionHandshake, gomock.Any(), false).AnyTimes()
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2).AnyTimes()
		tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(1)).AnyTimes()

		seenOrders := make(map[[2]protocol.ByteCount]bool)
		for range 32 {
			tp.retransmissionQueue.addHandshake(&wire.CryptoFrame{Offset: 0, Data: []byte("first")})
			tp.retransmissionQueue.addHandshake(&wire.CryptoFrame{Offset: 5, Data: []byte("second")})
			p, err := tp.packer.PackCoalescedPacket(false, 1200, monotime.Now(), protocol.Version1)
			require.NoError(t, err)
			require.NotNil(t, p)
			wireFrames := parseSerializedLongHeaderFrames(t, p.buffer.Data, protocol.EncryptionHandshake)
			p.buffer.Release()
			var offsets [2]protocol.ByteCount
			var n int
			for _, wf := range wireFrames {
				if cf, ok := wf.(*wire.CryptoFrame); ok {
					offsets[n] = cf.Offset
					n++
				}
			}
			require.Equal(t, 2, n)
			seenOrders[offsets] = true
		}
		require.Len(t, seenOrders, 2, "multi-frame Handshake packets must retain shuffle behavior")
	})
}

func TestPackPostHandshakeCryptoEligibilityAndPTO(t *testing.T) {
	ticket := bytes.Repeat([]byte{'t'}, 600)

	t.Run("0-RTT and ACK-only leave pending ticket for 1-RTT", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
		require.NoError(t, tp.cryptoStreamManager.Write(protocol.Encryption1RTT, ticket))

		// 0-RTT coalesced pack must not emit CRYPTO frames or consume oneRTTStream.
		tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped)
		tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
		tp.sealingManager.EXPECT().Get0RTTSealer().Return(newTestLongHeaderSealer(), nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption0RTT).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption0RTT).Return(protocol.PacketNumber(1))
		tp.framer.EXPECT().HasData().Return(true)
		expectAppendFrames(tp.framer, []ackhandler.Frame{{Frame: &wire.MaxDataFrame{MaximumData: 100}}}, nil)

		p0, err := tp.packer.PackCoalescedPacket(false, 1200, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.NotNil(t, p0)
		require.Len(t, p0.longHdrPackets, 1)
		for _, wf := range parseSerializedLongHeaderFrames(t, p0.buffer.Data, protocol.Encryption0RTT) {
			_, isCrypto := wf.(*wire.CryptoFrame)
			require.False(t, isCrypto, "0-RTT packet must not carry CRYPTO frames")
		}
		p0.buffer.Release()
		require.True(t, tp.cryptoStreamManager.HasData(protocol.Encryption1RTT))

		// ACK-only PackAckOnlyPacket must leave pending ticket untouched.
		sealer := newMockShortHeaderSealer(ctrl)
		ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 1}}}
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(2), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(2))
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(ack)
		ackPkt, ackBuf, err := tp.packer.PackAckOnlyPacket(1200, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.Equal(t, ack, ackPkt.Ack)
		require.Empty(t, ackPkt.Frames)
		ackBuf.Release()
		require.True(t, tp.cryptoStreamManager.HasData(protocol.Encryption1RTT))

		// Coalesced onlyAck=true must leave pending ticket untouched.
		tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped)
		tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysDropped)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(3), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(3))
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(ack)
		coalAck, err := tp.packer.PackCoalescedPacket(true, 1200, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.NotNil(t, coalAck)
		require.Empty(t, coalAck.shortHdrPacket.Frames)
		coalAck.buffer.Release()
		require.True(t, tp.cryptoStreamManager.HasData(protocol.Encryption1RTT))

		// Bare-probe packPingPacket1RTT must leave pending ticket untouched.
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(4), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(4))
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(nil)
		pingPkt, err := tp.packer.packPingPacket1RTT(nil, ackhandler.AckCarriage{}, 1200, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.Len(t, pingPkt.shortHdrPacket.Frames, 1)
		require.IsType(t, &wire.PingFrame{}, pingPkt.shortHdrPacket.Frames[0].Frame)
		pingPkt.buffer.Release()
		require.True(t, tp.cryptoStreamManager.HasData(protocol.Encryption1RTT))

		// Now 1-RTT AppendPacket receives the full untouched ticket starting at offset 0.
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(5), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(5))
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false).Return(nil)
		tp.framer.EXPECT().HasData().Return(false)
		buf := getPacketBuffer()
		defer buf.Release()
		_, err = tp.packer.AppendPacket(buf, 1200, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		wireFrames := parseSerializedShortHeaderFrames(t, buf.Data, testPackerConnIDLen)
		require.Len(t, wireFrames, 1)
		cf, ok := wireFrames[0].(*wire.CryptoFrame)
		require.True(t, ok)
		require.Equal(t, protocol.ByteCount(0), cf.Offset)
		require.Equal(t, ticket, cf.Data)
		require.False(t, tp.cryptoStreamManager.HasData(protocol.Encryption1RTT))
	})

	t.Run("1-RTT PTO probe prioritizes retransmission then drains pending ticket", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveServer)
		sealer := newMockShortHeaderSealer(ctrl)
		require.NoError(t, tp.cryptoStreamManager.Write(protocol.Encryption1RTT, ticket))

		// Retransmission fills a tight PTO probe first; pending ticket stays queued.
		retrans := &wire.CryptoFrame{Offset: 4096, Data: bytes.Repeat([]byte{'r'}, 250)}
		tp.retransmissionQueue.addAppData(retrans)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(10), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(10))
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false).Return(nil)
		tp.framer.EXPECT().HasData().Return(false)
		// Tight maxPacketSize leaves < 128 bytes after retrans, so pending 600B ticket waits.
		p1, err := tp.packer.PackPTOProbePacket(protocol.Encryption1RTT, 300, true, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.NotNil(t, p1)
		wf1 := parseSerializedShortHeaderFrames(t, p1.buffer.Data, testPackerConnIDLen)
		p1.buffer.Release()
		require.Len(t, wf1, 1)
		require.Equal(t, retrans, wf1[0])
		require.True(t, tp.cryptoStreamManager.HasData(protocol.Encryption1RTT))

		// Next PTO probe with no retransmission packs pending 1-RTT CRYPTO instead of a bare PING.
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(11), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(11))
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false).Return(nil)
		tp.framer.EXPECT().HasData().Return(false)
		p2, err := tp.packer.PackPTOProbePacket(protocol.Encryption1RTT, 1200, true, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.NotNil(t, p2)
		wf2 := parseSerializedShortHeaderFrames(t, p2.buffer.Data, testPackerConnIDLen)
		p2.buffer.Release()
		require.Len(t, wf2, 1)
		cf, ok := wf2[0].(*wire.CryptoFrame)
		require.True(t, ok)
		require.Equal(t, protocol.ByteCount(0), cf.Offset)
		require.Equal(t, ticket, cf.Data)
		require.False(t, tp.cryptoStreamManager.HasData(protocol.Encryption1RTT))
	})
}

func TestPackPostHandshakeCryptoCompetesWithControlAndStream(t *testing.T) {
	ctrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveServer)
	fr := newTestFramerWithSendCredit()
	tp.packer.framer = fr
	sealer := newMockShortHeaderSealer(ctrl)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil).AnyTimes()
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false).Return(nil).AnyTimes()

	// Queue control frames, a ticket sized to leave a short final tail (< 128 B), and active stream data.
	// With a 64 B token (67 B frame) + 1 B HANDSHAKE_DONE + 1000 B first CRYPTO frame inside a 1200 B
	// packet (7 B header + 7 B mock tag => 1186 B payload), 118 B (< 128 B floor) remains for the 54 B tail.
	tokenFrame := &wire.NewTokenFrame{Token: bytes.Repeat([]byte{'k'}, 64)}
	doneFrame := &wire.HandshakeDoneFrame{}
	require.Less(t, protocol.ByteCount(1200-7-7)-tokenFrame.Length(protocol.Version1)-doneFrame.Length(protocol.Version1)-protocol.MaxPostHandshakeCryptoFrameSize, protocol.MinStreamFrameSize)
	fr.QueueControlFrame(tokenFrame)
	fr.QueueControlFrame(doneFrame)
	ticket := bytes.Repeat([]byte{'t'}, 1050) // packet 1 takes 1000B (996B data), leaving 54B short tail
	require.NoError(t, tp.cryptoStreamManager.Write(protocol.Encryption1RTT, ticket))

	stream := newLiveMockStreamFrameGetter(ctrl)
	stream.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	streamRemaining := 300
	stream.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).DoAndReturn(
		func(maxSize protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame, bool) {
			f := &wire.StreamFrame{StreamID: 4, DataLenPresent: true}
			n := min(f.MaxDataLen(maxSize, v), protocol.ByteCount(streamRemaining))
			f.Data = bytes.Repeat([]byte{'s'}, int(n))
			streamRemaining -= int(n)
			return ackhandler.StreamFrame{Frame: f}, nil, streamRemaining > 0
		},
	)
	fr.AddActiveStream(4, stream)

	// Packet 1 (1200 B): control frames (HANDSHAKE_DONE + NEW_TOKEN) fit first, then ticket CRYPTO.
	// Remaining room after control + 1000B CRYPTO is < 128 B, so stream data waits; the 54B short
	// final tail fits in that remaining room and drains cleanly!
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(1))
	buf1 := getPacketBuffer()
	defer buf1.Release()
	pkt1, err := tp.packer.AppendPacket(buf1, 1200, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	wf1 := parseSerializedShortHeaderFrames(t, buf1.Data, testPackerConnIDLen)
	var sawDone, sawToken bool
	var cryptoBytes []byte
	var expectedOffset protocol.ByteCount
	for _, wf := range wf1 {
		switch f := wf.(type) {
		case *wire.HandshakeDoneFrame:
			sawDone = true
		case *wire.NewTokenFrame:
			sawToken = true
		case *wire.CryptoFrame:
			require.Equal(t, expectedOffset, f.Offset)
			expectedOffset += protocol.ByteCount(len(f.Data))
			cryptoBytes = append(cryptoBytes, f.Data...)
		}
	}
	require.True(t, sawDone, "HANDSHAKE_DONE must not be delayed behind ticket CRYPTO")
	require.True(t, sawToken, "NEW_TOKEN must not be delayed behind ticket CRYPTO")
	require.Equal(t, ticket, cryptoBytes, "short final tail must drain cleanly")
	require.Empty(t, pkt1.StreamFrames, "stream data must not starve ticket CRYPTO")
	require.False(t, tp.cryptoStreamManager.HasData(protocol.Encryption1RTT))

	// Packet 2: once ticket drained, stream data proceeds.
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(2), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(2))
	buf2 := getPacketBuffer()
	defer buf2.Release()
	pkt2, err := tp.packer.AppendPacket(buf2, 1200, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Len(t, pkt2.StreamFrames, 1)
	require.Equal(t, 300, len(pkt2.StreamFrames[0].Frame.Data))

	// Also verify the 128-byte floor under control competition: when a control frame leaves < 128 B
	// and a larger ticket (> 128 B) is queued, no tiny opportunistic CRYPTO fragment is emitted.
	require.NoError(t, tp.cryptoStreamManager.Write(protocol.Encryption1RTT, bytes.Repeat([]byte{'z'}, 500)))
	fr.QueueControlFrame(&wire.NewTokenFrame{Token: bytes.Repeat([]byte{'n'}, 200)})
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(3), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(3))
	buf3 := getPacketBuffer()
	defer buf3.Release()
	// 300 B packet minus header/tag (~14B) minus 203B NEW_TOKEN leaves ~83B (< 128B floor).
	_, err = tp.packer.AppendPacket(buf3, 300, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	for _, wf := range parseSerializedShortHeaderFrames(t, buf3.Data, testPackerConnIDLen) {
		_, isCrypto := wf.(*wire.CryptoFrame)
		require.False(t, isCrypto, "must not emit tiny <128B CRYPTO fragment when more data remains")
	}
	require.True(t, tp.cryptoStreamManager.HasData(protocol.Encryption1RTT))
}

func TestPacketPackerDeliveryLimitationPostHandshakeCrypto(t *testing.T) {
	ctrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveServer)
	f := newFramer(nil)
	f.enableDeliveryObservations()
	tp.packer.framer = f

	require.Equal(t, congestion.SendApplicationLimited, tp.packer.deliveryLimitation())
	require.NoError(t, tp.cryptoStreamManager.Write(protocol.Encryption1RTT, []byte("pending-ticket")))
	require.Equal(t, congestion.SendUnknown, tp.packer.deliveryLimitation())

	cf := tp.cryptoStreamManager.GetPostHandshakeData(protocol.MaxPostHandshakeCryptoFrameSize)
	require.NotNil(t, cf)
	require.Equal(t, congestion.SendApplicationLimited, tp.packer.deliveryLimitation())
}

func TestPacketPackerDoesNotRotateDestConnIDOnEmptyPack(t *testing.T) {
	initialCID := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	longSpareCID := protocol.ParseConnectionID(bytes.Repeat([]byte{0xab}, 20))
	spareToken := protocol.StatelessResetToken{0xab, 0xcd}

	newArmedManager := func(t *testing.T) (*connIDManager, *[]wire.Frame, *[]protocol.StatelessResetToken) {
		t.Helper()
		var frames []wire.Frame
		var tokens []protocol.StatelessResetToken
		m := newConnIDManager(
			initialCID,
			func(tok protocol.StatelessResetToken) { tokens = append(tokens, tok) },
			func(protocol.StatelessResetToken) {},
			func(f wire.Frame) { frames = append(frames, f) },
			nil,
		)
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			ConnectionID:        longSpareCID,
			StatelessResetToken: spareToken,
		}))
		m.SetHandshakeComplete()
		return m, &frames, &tokens
	}

	assertUntouched := func(t *testing.T, m *connIDManager, frames *[]wire.Frame, tokens *[]protocol.StatelessResetToken) {
		t.Helper()
		require.Zero(t, m.activeSequenceNumber, "active CID must stay at sequence 0")
		require.Equal(t, initialCID, m.activeConnectionID)
		require.Len(t, m.queue, 1, "spare CID must remain queued")
		require.Empty(t, *frames, "must not queue RETIRE_CONNECTION_ID")
		require.Empty(t, *tokens, "must not arm spare stateless reset token")
	}

	t.Run("appendPacket ordinary empty", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
		m, frames, tokens := newArmedManager(t)
		tp.packer.destConnID = m
		sealer := newMockShortHeaderSealer(ctrl)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)
		tp.framer.EXPECT().HasData().Return(false)
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(nil)

		buf := getPacketBuffer()
		defer buf.Release()
		_, err := tp.packer.AppendPacket(buf, 1200, monotime.Now(), protocol.Version1)
		require.ErrorIs(t, err, errNothingToPack)
		assertUntouched(t, m, frames, tokens)
	})

	t.Run("appendPacket onlyAck empty", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
		m, frames, tokens := newArmedManager(t)
		tp.packer.destConnID = m
		sealer := newMockShortHeaderSealer(ctrl)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(nil)

		_, buf, err := tp.packer.PackAckOnlyPacket(1200, monotime.Now(), protocol.Version1)
		require.ErrorIs(t, err, errNothingToPack)
		require.Nil(t, buf)
		assertUntouched(t, m, frames, tokens)
	})

	t.Run("appendPreparedPacket ordinary empty", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
		m, frames, tokens := newArmedManager(t)
		tp.packer.destConnID = m
		sealer := newMockShortHeaderSealer(ctrl)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)
		tp.framer.EXPECT().HasData().Return(false)
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(nil)

		buf := getPacketBuffer()
		defer buf.Release()
		prepared := ackhandler.PreparePacket()
		defer prepared.Discard()
		var header nativeHeaderFacts
		err := tp.packer.appendPreparedPacketProtected(nil, ackhandler.AckCarriage{}, buf, 1200, false, monotime.Now(), protocol.Version1, &prepared, &header, nil)
		require.ErrorIs(t, err, errNothingToPack)
		assertUntouched(t, m, frames, tokens)
	})

	t.Run("appendPreparedPacket datagramOnly non-fitting", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
		m, frames, tokens := newArmedManager(t)
		tp.packer.destConnID = m
		sealer := newMockShortHeaderSealer(ctrl)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)
		require.NoError(t, tp.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: bytes.Repeat([]byte{'d'}, 1190)}))

		buf := getPacketBuffer()
		defer buf.Release()
		prepared := ackhandler.PreparePacket()
		defer prepared.Discard()
		var header nativeHeaderFacts
		err := tp.packer.appendPreparedPacketProtected(nil, ackhandler.AckCarriage{}, buf, 1200, true, monotime.Now(), protocol.Version1, &prepared, &header, nil)
		require.ErrorIs(t, err, errNothingToPack)
		require.NotNil(t, tp.datagramQueue.Peek(), "non-fitting datagram must stay queued")
		assertUntouched(t, m, frames, tokens)
	})

	t.Run("AppendDatagramPacket non-fitting", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
		m, frames, tokens := newArmedManager(t)
		tp.packer.destConnID = m
		sealer := newMockShortHeaderSealer(ctrl)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)
		require.NoError(t, tp.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: bytes.Repeat([]byte{'d'}, 1190)}))

		buf := getPacketBuffer()
		defer buf.Release()
		_, err := tp.packer.AppendDatagramPacket(nil, buf, 1200, protocol.Version1)
		require.ErrorIs(t, err, errNothingToPack)
		require.NotNil(t, tp.datagramQueue.Peek())
		assertUntouched(t, m, frames, tokens)
	})

	t.Run("PackCoalescedPacket empty 1-RTT", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
		m, frames, tokens := newArmedManager(t)
		tp.packer.destConnID = m
		sealer := newMockShortHeaderSealer(ctrl)
		tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped)
		tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysDropped)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)
		tp.framer.EXPECT().HasData().Return(false)
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(nil)

		pkt, err := tp.packer.PackCoalescedPacket(false, 1200, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.Nil(t, pkt)
		assertUntouched(t, m, frames, tokens)
	})

	t.Run("packPTOProbePacket1RTT empty without ping", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
		m, frames, tokens := newArmedManager(t)
		tp.packer.destConnID = m
		sealer := newMockShortHeaderSealer(ctrl)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)
		tp.framer.EXPECT().HasData().Return(false)
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(nil)

		pkt, err := tp.packer.PackPTOProbePacket(protocol.Encryption1RTT, 1200, false, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.Nil(t, pkt)
		assertUntouched(t, m, frames, tokens)
	})

	t.Run("datagramRoom does not rotate", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
		m, frames, tokens := newArmedManager(t)
		tp.packer.destConnID = m
		sealer := newMockShortHeaderSealer(ctrl)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)

		room, ok := tp.packer.datagramRoom(nil, 1200)
		require.True(t, ok)
		require.Equal(t, 1200-wire.ShortHeaderLen(longSpareCID, protocol.PacketNumberLen2)-protocol.ByteCount(sealer.Overhead()), room)
		assertUntouched(t, m, frames, tokens)
	})

	t.Run("non-empty ordinary pack commits rotated longer CID with exact header sizing", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
		m, frames, tokens := newArmedManager(t)
		tp.packer.destConnID = m
		sealer := newMockShortHeaderSealer(ctrl)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(1))
		tp.framer.EXPECT().HasData().Return(false)
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(nil)

		// Fill exact payload room for the rotated 20-byte CID; would overflow if sized for the 4-byte initial CID.
		maxPayload := 1200 - wire.ShortHeaderLen(longSpareCID, protocol.PacketNumberLen2) - protocol.ByteCount(sealer.Overhead())
		// DatagramFrame with DataLenPresent=false has 1-byte type header.
		require.NoError(t, tp.datagramQueue.Add(&wire.DatagramFrame{Data: bytes.Repeat([]byte{'x'}, int(maxPayload-1))}))

		buf := getPacketBuffer()
		defer buf.Release()
		pkt, err := tp.packer.AppendPacket(buf, 1200, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.Equal(t, longSpareCID, pkt.DestConnID)
		require.Equal(t, protocol.ByteCount(1200), buf.Len())
		require.EqualValues(t, 1, m.activeSequenceNumber)
		require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 0}}, *frames)
		require.Equal(t, []protocol.StatelessResetToken{spareToken}, *tokens)
	})
}

func TestPacketPackerEmptyRetryKeepsNextOversizedDatagram(t *testing.T) {
	ctrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveServer)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newAEAD16ShortSealer(ctrl), nil)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(42), protocol.PacketNumberLen2)
	tp.framer.EXPECT().HasData().Return(false).Times(2)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(nil).Times(2)
	require.NoError(t, tp.datagramQueue.Add(&wire.DatagramFrame{Data: make([]byte, 1200)}))
	next := &wire.DatagramFrame{Data: make([]byte, 1200)}
	gets := 0
	tp.packer.destConnID = &trackingDestConnID{cid: protocol.ParseConnectionID([]byte{1, 2, 3, 4}), onGet: func() {
		gets++
		// A concurrent sender may refill the queue between attempts.
		require.Nil(t, tp.datagramQueue.Peek())
		require.NoError(t, tp.datagramQueue.Add(next))
	}}
	buf := getPacketBuffer()
	defer buf.Release()
	_, err := tp.packer.AppendPacket(buf, 1200, monotime.Now(), protocol.Version1)
	require.ErrorIs(t, err, errNothingToPack)
	require.Empty(t, buf.Data)
	require.Equal(t, 1, gets)
	require.Same(t, next, tp.datagramQueue.Peek())
}

func TestPackCoalescedHandshakeAppendFailureBeforeShortHeaderCommit(t *testing.T) {
	ctrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveServer)
	gets := 0
	tp.packer.destConnID = &trackingDestConnID{cid: protocol.ParseConnectionID([]byte{1, 2, 3, 4}), onGet: func() { gets++ }}
	tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(newTestLongHeaderSealer(), nil)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newAEAD16ShortSealer(ctrl), nil)
	tp.handshakeStream.Write([]byte("handshake"))
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionHandshake, gomock.Any(), false).Return(nil)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(7), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(8))
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(42), protocol.PacketNumberLen2)
	tp.framer.EXPECT().HasData().Return(false)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(nil)
	require.NoError(t, tp.datagramQueue.Add(&wire.DatagramFrame{Data: []byte("fits")}))
	packet, err := tp.packer.PackCoalescedPacket(false, 1200, monotime.Now(), protocol.Version1)
	require.ErrorContains(t, err, "Peeked and Popped packet numbers do not match")
	require.Nil(t, packet)
	require.Nil(t, tp.datagramQueue.Peek(), "1-RTT payload selected before Handshake append")
	require.Equal(t, 1, gets, "only the Handshake header may commit")
}

func TestPacketPackerDiscardOnFixedRoute(t *testing.T) {
	ctrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveServer)
	// A short path-zero CID would fit this frame. Only the supplied path's
	// longer ID and packet number space may participate in the attempt.
	tp.packer.destConnID = &trackingDestConnID{cid: protocol.ParseConnectionID([]byte{1, 2, 3, 4}), onGet: func() { t.Fatal("committed path zero") }}
	numbers := mockackhandler.NewMockSentPacketHandler(ctrl)
	route := &pathRoute{context: ackhandler.PacketContext{PathID: 1}, connID: protocol.ParseConnectionID(bytes.Repeat([]byte{0xee}, 20)), recovery: numbers}
	numbers.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(42), protocol.PacketNumberLen2)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newAEAD16ShortSealer(ctrl), nil)
	tp.framer.EXPECT().HasData().Return(false)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(nil)
	require.NoError(t, tp.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, 1163)}))
	buf := getPacketBuffer()
	defer buf.Release()
	_, err := tp.packer.appendPacket(route, ackhandler.AckCarriage{}, buf, false, 1200, monotime.Now(), protocol.Version1)
	require.ErrorIs(t, err, errNothingToPack)
	require.Nil(t, tp.datagramQueue.Peek())
	require.Empty(t, buf.Data)
}
