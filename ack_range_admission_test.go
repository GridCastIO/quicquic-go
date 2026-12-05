package quic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/qlog"
	"github.com/GridCastIO/quicquic-go/qlogwriter/jsontext"
	"github.com/GridCastIO/quicquic-go/testutils/events"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestAckRangePressureBeforeDatagramDelivery(t *testing.T) {
	for _, level := range []protocol.EncryptionLevel{protocol.Encryption0RTT, protocol.Encryption1RTT} {
		t.Run(level.String(), func(t *testing.T) {
			ctrl := gomock.NewController(t)
			unpacker := NewMockUnpacker(ctrl)
			tc := newServerTestConnection(t, ctrl, &Config{EnableDatagrams: true}, false, connectionOptUnpacker(unpacker))
			tc.conn.peerParams = &wire.TransportParameters{}
			tracker := tc.receivedPacketHandler()
			tracker.EnableAckFrequency(time.Millisecond, tc.conn.rttStats)
			require.NoError(t, tracker.HandleAckFrequency(&wire.AckFrequencyFrame{
				AckElicitingThreshold: 1000,
				RequestMaxAckDelay:    time.Second,
			}))
			// The 1-RTT policy request can overtake reordered 0-RTT packets
			// from the same application packet number space.
			now := monotime.Now()
			require.NoError(t, tracker.ReceivedPacket(1000, protocol.ECNNon, protocol.Encryption1RTT, now, true))
			for i := range protocol.MaxNumAckRanges - 1 {
				require.NoError(t, tracker.ReceivedPacket(protocol.PacketNumber(2*i), protocol.ECNNon, level, now, true))
			}

			receive := func(pn protocol.PacketNumber) bool {
				t.Helper()
				data := []byte{0x31, 1, 'x'} // DATAGRAM with explicit length.
				packet := receivedPacket{remoteAddr: tc.remoteAddr, rcvTime: now, buffer: getPacketBuffer()}
				packet.buffer.Split() // one sibling view still owns this coalesced datagram
				var processed bool
				var err error
				if level == protocol.Encryption0RTT {
					hdr := &wire.Header{Type: protocol.PacketType0RTT, DestConnectionID: tc.conn.handshakeDestConnID, SrcConnectionID: tc.conn.handshakeDestConnID}
					packet.data = []byte{0xc0}
					unpacker.EXPECT().UnpackLongHeader(hdr, packet.data).Return(&unpackedPacket{
						hdr:             &wire.ExtendedHeader{Header: *hdr, PacketNumber: pn, PacketNumberLen: protocol.PacketNumberLen2},
						encryptionLevel: level, data: data,
					}, nil)
					processed, err = tc.conn.handleLongHeaderPacket(packet, hdr, 0)
				} else {
					packet.data, err = wire.AppendShortHeader(nil, tc.srcConnID, pn, protocol.PacketNumberLen2, protocol.KeyPhaseZero)
					require.NoError(t, err)
					unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), now, packet.data).Return(pn, protocol.PacketNumberLen2, protocol.KeyPhaseZero, data, nil)
					processed, err = tc.conn.handleShortHeaderPacket(packet, true, 0)
				}
				require.NoError(t, err)
				require.Equal(t, 1, packet.buffer.refCount)
				packet.buffer.Release()
				return processed
			}

			require.False(t, receive(800))
			require.EqualValues(t, 1, tc.conn.UnprocessedPacketDropsV1())
			require.Zero(t, tc.conn.datagramQueue.receiveQueueLen(), "refusal must precede DATAGRAM delivery")
			ack := tracker.GetAckFrame(protocol.Encryption1RTT, now, true)
			require.NotNil(t, ack)
			require.True(t, ack.AcksPacket(0))
			require.True(t, ack.AcksPacket(1000))
			require.False(t, ack.AcksPacket(800))
			receipt := tracker.TakeAckSubmission(0)
			require.NotNil(t, receipt)
			receipt.Complete(true, now)

			require.True(t, receive(802), "a new packet can be processed after reporting pending ranges")
			got, err := tc.conn.ReceiveDatagram(t.Context())
			require.NoError(t, err)
			require.Equal(t, []byte("x"), got)
		})
	}
}

func TestAckRangePressureReservesElicitingPacket(t *testing.T) {
	tc := newServerTestConnection(t, nil, nil, false)
	h := tc.receivedPacketHandler()
	h.EnableAckFrequency(time.Millisecond, tc.conn.rttStats)
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{AckElicitingThreshold: 1000, RequestMaxAckDelay: time.Second}))
	for i := range protocol.MaxNumAckRanges - 1 {
		require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(2*i), protocol.ECNNon, protocol.Encryption1RTT, monotime.Now(), false))
	}
	// The wire encoding acknowledges PN 0, with a zero ACK delay and no gaps.
	tc.conn.sentPacketHandler.SentPacket(monotime.Now(), 0, protocol.InvalidPacketNumber, nil, nil, protocol.Encryption1RTT, protocol.ECNNon, 50, false, false)
	ack := []byte{0, 2, 0, 0, 0, 0}
	for _, tcCase := range []struct {
		name    string
		payload []byte
		want    packetAdmission
	}{
		{"padding", []byte{0, 0}, packetRefused},
		{"ack then padding", append(slices.Clone(ack), 0), packetRefusedAfterACK},
		{"ack then ping", append(slices.Clone(ack), 1), packetAdmitted},
		{"connection close", []byte{0x1c, 0, 0, 0}, packetAdmitted},
	} {
		t.Run(tcCase.name, func(t *testing.T) {
			got, err := tc.conn.admitReceivedPacket(tcCase.payload, protocol.Encryption1RTT, 0, 800, monotime.Now())
			require.NoError(t, err)
			require.Equal(t, tcCase.want, got)
		})
	}
	// A bad ACK body must preserve the normal parser error, not be mistaken
	// for an ACK-only packet that can be quietly dropped.
	_, err := tc.conn.admitReceivedPacket([]byte{2}, protocol.Encryption1RTT, 0, 800, monotime.Now())
	var frameErr *TransportError
	require.ErrorAs(t, err, &frameErr)
	require.Equal(t, FrameEncodingError, frameErr.ErrorCode)
}

func TestAckRangePressureFirstRequestAdmission(t *testing.T) {
	conn := newServerTestConnection(t, nil, &Config{EnableDatagrams: true}, false).conn
	conn.frameParser = *wire.NewFrameParser(true, false, true)
	h := &conn.receivedPacketHandler
	h.EnableAckFrequency(time.Millisecond, conn.rttStats)
	now := monotime.Now()
	for i := range protocol.MaxNumAckRanges {
		require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(2*i), protocol.ECNNon, protocol.Encryption1RTT, now, false))
	}
	// The STREAM payload contains the ACK_FREQUENCY type bytes but no such frame.
	stream, err := (&wire.StreamFrame{StreamID: 2, Data: []byte{0x40, 0xaf}, DataLenPresent: true}).Append(nil, protocol.Version1)
	require.NoError(t, err)
	ordinary := append(slices.Clone(stream), 0x31, 1, 'd')
	for _, level := range []protocol.EncryptionLevel{protocol.Encryption1RTT, protocol.Encryption0RTT} {
		allowed, err := conn.admitReceivedPacket(ordinary, level, 0, 500, now)
		require.NoError(t, err)
		require.Equal(t, packetAdmitted, allowed, "advertising preserves ordinary admission at capacity")
	}

	request := &wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond, AckElicitingThreshold: 15}
	mixed, err := request.Append(slices.Clone(ordinary), protocol.Version1)
	require.NoError(t, err)
	// A terminal packet cannot add another receive range. Leave close and
	// malformed-frame ordering to the ordinary frame handler.
	for _, suffix := range [][]byte{{0x1c, 0, 0, 0}, {2}} {
		allowed, err := conn.admitReceivedPacket(append(slices.Clone(mixed), suffix...), protocol.Encryption1RTT, 0, 500, now)
		require.NoError(t, err)
		require.Equal(t, packetAdmitted, allowed)
	}
	invalid, err := (&wire.AckFrequencyFrame{RequestMaxAckDelay: 0}).Append(nil, protocol.Version1)
	require.NoError(t, err)
	_, err = conn.admitReceivedPacket(invalid, protocol.Encryption1RTT, 0, 500, now)
	var refused *TransportError
	require.ErrorAs(t, err, &refused)
	require.Equal(t, ProtocolViolation, refused.ErrorCode)

	allowed, err := conn.admitReceivedPacket(mixed, protocol.Encryption1RTT, 0, 500, now)
	require.NoError(t, err)
	require.Equal(t, packetRefused, allowed, "refuse the entire first-request carrier before STREAM or DATAGRAM delivery")
	ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, ack)
	require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
	require.False(t, ack.AcksPacket(500))
	receipt := h.TakeAckSubmission(0)
	require.NotNil(t, receipt)
	receipt.Complete(true, now)
	require.False(t, h.IsPotentiallyDuplicateOnPath(0, 501))
	allowed, err = conn.admitReceivedPacket(mixed, protocol.Encryption1RTT, 0, 501, now)
	require.NoError(t, err)
	require.Equal(t, packetAdmitted, allowed, "a retransmitted first request can now activate the policy")
}

func TestAckRangePressureRemoteClose(t *testing.T) {
	for _, app := range []bool{false, true} {
		name := "transport"
		if app {
			name = "application"
		}
		t.Run(name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			unpacker := NewMockUnpacker(ctrl)
			tc := newServerTestConnection(t, ctrl, nil, false, connectionOptUnpacker(unpacker))
			c := tc.conn
			c.peerParams = &wire.TransportParameters{MaxBidiStreamNum: 1}
			c.streamsMap.HandleTransportParameters(c.peerParams)
			stream, err := c.OpenStream()
			require.NoError(t, err)
			now := monotime.Now()
			require.NoError(t, stream.receiveStr.handleStreamFrame(&wire.StreamFrame{Data: []byte("received before close"), Fin: true}, now))

			h := tc.receivedPacketHandler()
			h.EnableAckFrequency(time.Millisecond, c.rttStats)
			require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{AckElicitingThreshold: 1000, RequestMaxAckDelay: time.Second}))
			for i := range protocol.MaxNumAckRanges {
				require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(2*i), protocol.ECNNon, protocol.Encryption1RTT, now, true))
			}
			const pn protocol.PacketNumber = 500
			receive := func(data []byte) error {
				p := getShortHeaderPacket(t, tc.remoteAddr, tc.srcConnID, pn, data)
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), p.rcvTime, p.data).Return(pn, protocol.PacketNumberLen2, protocol.KeyPhaseOne, data, nil)
				processed, err := c.handleOnePacket(p, 0)
				require.False(t, processed)
				return err
			}

			closeFrame := &wire.ConnectionCloseFrame{IsApplicationError: app, ReasonPhrase: "done"}
			if app {
				closeFrame.ErrorCode = 7
			}
			b, err := closeFrame.Append(nil, protocol.Version1)
			require.NoError(t, err)
			// A decoded ACK for an unsent packet preceding CLOSE has its ordinary
			// transport error. Admission cannot terminate at the first CLOSE it sees.
			earlier := receive(append([]byte{2, 1, 0, 0, 0}, b...))
			var te *TransportError
			require.ErrorAs(t, earlier, &te)
			require.Equal(t, ProtocolViolation, te.ErrorCode)
			require.False(t, te.Remote)

			err = receive(append([]byte{0, 1}, b...)) // PADDING and PING, then CLOSE.
			if app {
				var ae *ApplicationError
				require.ErrorAs(t, err, &ae)
				require.True(t, ae.Remote)
				require.EqualValues(t, 7, ae.ErrorCode)
				require.Equal(t, "done", ae.ErrorMessage)
			} else {
				require.ErrorAs(t, err, &te)
				require.True(t, te.Remote)
				require.Equal(t, NoError, te.ErrorCode)
				require.Equal(t, "done", te.ErrorMessage)
			}
			tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
			c.handleCloseError(&closeError{err: err})
			got, err := io.ReadAll(stream)
			require.NoError(t, err)
			require.Equal(t, "received before close", string(got))
			require.Zero(t, c.UnprocessedPacketDropsV1())
		})
	}
}

func TestAckRangePressureFirstFeedbackOnSocket(t *testing.T) {
	for _, test := range []struct {
		name    string
		request wire.Frame
		pn      protocol.PacketNumber
		dropped uint64
	}{
		{"defer first ACK_FREQUENCY", &wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond, AckElicitingThreshold: 15}, 500, 1},
		{"report first IMMEDIATE_ACK", &wire.ImmediateAckFrame{}, 1, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, err)
			defer socket.Close()
			var connIDLen int
			synctest.Test(t, func(t *testing.T) {
				config := &Config{DisablePathMTUDiscovery: true}
				require.NoError(t, config.ConfigureAckFrequencyV1(true, 0))
				tc := newConfiguredEmissionTestConnection(t, false, config)
				c := tc.conn
				c.peerParams = &wire.TransportParameters{}
				connIDLen = c.connIDManager.Get().Len()
				unpacker := NewMockUnpacker(gomock.NewController(t))
				c.unpacker = unpacker
				writes := 0
				tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b []byte, _ uint16, _ protocol.ECN) error {
					_, err := socket.WriteToUDP(b, socket.LocalAddr().(*net.UDPAddr))
					writes++
					return err
				}).AnyTimes()
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
				now := monotime.Now()
				for i := range protocol.MaxNumAckRanges {
					require.NoError(t, c.receivedPacketHandler.ReceivedPacket(protocol.PacketNumber(10+2*i), protocol.ECNNon, protocol.Encryption1RTT, now, false))
				}
				done := make(chan error, 1)
				go func() { done <- c.run() }()
				defer func() {
					c.destroy(nil)
					synctest.Wait()
					require.NoError(t, <-done)
				}()
				synctest.Wait()
				require.Zero(t, writes)

				data, err := test.request.Append(nil, protocol.Version1)
				require.NoError(t, err)
				p := getShortHeaderPacket(t, tc.remoteAddr, tc.srcConnID, test.pn, data)
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), p.rcvTime, p.data).Return(test.pn, protocol.PacketNumberLen2, protocol.KeyPhaseOne, data, nil)
				c.handlePacket(p)
				synctest.Wait() // no timer advance, second packet, or external send wakeup
				require.EqualValues(t, test.dropped, c.UnprocessedPacketDropsV1())
				require.Positive(t, writes, "the first feedback must reach the socket immediately")
			})

			require.NoError(t, socket.SetReadDeadline(time.Now().Add(time.Second)))
			var datagram [1500]byte
			n, _, err := socket.ReadFromUDP(datagram[:])
			require.NoError(t, err)
			frames, err := decodeSchedulingFrames(datagram[:n], connIDLen)
			require.NoError(t, err)
			require.NotEmpty(t, frames)
			ack, ok := frames[0].(*wire.AckFrame)
			require.True(t, ok)
			require.Equal(t, test.dropped == 0, ack.AcksPacket(test.pn))
			if test.dropped > 0 {
				require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
				for i := range protocol.MaxNumAckRanges {
					require.True(t, ack.AcksPacket(protocol.PacketNumber(10+2*i)))
				}
			}
		})
	}
}

func TestAckRangeAdmissionKeepsReceiptAtPacketBoundary(t *testing.T) {
	c := newEmissionTestConnection(t, false).conn
	h := &c.receivedPacketHandler
	h.EnableAckFrequency(time.Millisecond, c.rttStats)
	now := monotime.Now()
	// The incoming packet also acknowledges an earlier ACK for packet 0.
	c.sentPacketHandler.SentPacket(now, 0, 0, nil, nil, protocol.Encryption1RTT, protocol.ECNNon, 50, false, false)
	fillProtectedAckRanges(t, h)
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
	report := h.TakeAckSubmission(1)
	require.NotNil(t, report)

	const pn protocol.PacketNumber = 1
	require.False(t, h.IsPotentiallyDuplicateOnPath(0, pn))
	written := make(chan struct{})
	go func() {
		report.Complete(true, now)
		close(written)
	}()
	<-written // writer finishes after duplicate detection and before admission
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 0}}}
	payload, err := ack.Append(nil, protocol.Version1)
	require.NoError(t, err)
	payload, err = (&wire.DatagramFrame{Data: []byte("late")}).Append(payload, protocol.Version1)
	require.NoError(t, err)
	allowed, err := c.admitReceivedPacket(payload, protocol.Encryption1RTT, 0, pn, now)
	require.NoError(t, err)
	require.Equal(t, packetAdmitted, allowed)
	_, _, err = c.handleUnpackedShortHeaderPacket(c.connIDManager.Get(), pn, payload, protocol.ECNNon, now, nil)
	require.NoError(t, err)
	msg, err := c.ReceiveDatagram(t.Context())
	require.NoError(t, err)
	require.Equal(t, "late", string(msg))

	// The next duplicate check can retire the submitted half of the old
	// history. The next ACK must still include the newly delivered packet.
	require.True(t, h.IsPotentiallyDuplicateOnPath(0, 3))
	next := h.GetAckFrame(protocol.Encryption1RTT, now, false)
	require.NotNil(t, next)
	require.True(t, next.AcksPacket(pn))
}

func TestAckRangeAdmissionRequiresPeerAckOfReportCarrier(t *testing.T) {
	config := &Config{DisablePathMTUDiscovery: true}
	require.NoError(t, config.ConfigureAckFrequencyV1(true, 0))
	c := newServerTestConnection(t, nil, config, false).conn
	h := &c.receivedPacketHandler
	now := monotime.Now()
	fillProtectedAckRanges(t, h)
	report := h.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, report)
	const carrier protocol.PacketNumber = 1
	for _, level := range []protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake, protocol.Encryption1RTT} {
		for pn := range protocol.PacketNumber(3) {
			largest := protocol.InvalidPacketNumber
			if level == protocol.Encryption1RTT && pn == carrier {
				largest = report.LargestAcked()
			}
			c.sentPacketHandler.SentPacket(now, pn, largest, nil, nil, level, protocol.ECNNon, 50, false, false)
		}
	}
	receipt := h.TakeAckSubmission(carrier)
	require.NotNil(t, receipt)
	receipt.Uncertain(now)

	covering := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: carrier, Largest: carrier}}}
	for _, level := range []protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake} {
		require.NoError(t, c.handleAckFrame(covering, level, now))
	}
	// A valid 1-RTT ACK has a gap at the carrier. Another covers the
	// carrier but also acknowledges an unsent packet and fails validation.
	require.NoError(t, c.handleAckFrame(&wire.AckFrame{AckRanges: []wire.AckRange{
		{Smallest: 2, Largest: 2}, {Smallest: 0, Largest: 0},
	}}, protocol.Encryption1RTT, now))
	require.ErrorIs(t, c.handleAckFrame(&wire.AckFrame{AckRanges: []wire.AckRange{
		{Smallest: carrier, Largest: 3},
	}}, protocol.Encryption1RTT, now), &TransportError{ErrorCode: ProtocolViolation})
	require.False(t, h.IsPotentiallyDuplicateOnPath(0, 3), "the unconfirmed report cannot advance the duplicate floor")

	// The current packet passed duplicate detection before its ACK is
	// handled. Its packet number must still be recorded after confirmation.
	const incoming protocol.PacketNumber = 127
	require.False(t, h.IsPotentiallyDuplicateOnPath(0, incoming))
	require.NoError(t, c.handleAckFrame(covering, protocol.Encryption1RTT, now))
	allow, _ := h.AckRangeAdmission(300)
	require.False(t, allow, "peer confirmation leaves history intact during frame processing")
	require.NoError(t, h.ReceivedPacketOnPath(0, incoming, protocol.ECNNon, now, true))
	require.True(t, h.IsPotentiallyDuplicateOnPath(0, 3), "the accepted report releases old ranges at the next packet boundary")
	next := h.GetAckFrame(protocol.Encryption1RTT, now, false)
	require.NotNil(t, next)
	require.True(t, next.AcksPacket(incoming))
}

func TestAckRangePressurePeerConfirmationAtCapacity(t *testing.T) {
	config := &Config{EnableDatagrams: true, DisablePathMTUDiscovery: true}
	require.NoError(t, config.ConfigureAckFrequencyV1(true, 0))
	ctrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(ctrl)
	var recorder events.Recorder
	tc := newServerTestConnection(t, ctrl, config, false, connectionOptUnpacker(unpacker), connectionOptTracer(&recorder))
	c := tc.conn
	c.peerParams = &wire.TransportParameters{}
	h := &c.receivedPacketHandler
	fillProtectedAckRanges(t, h)
	now := monotime.Now()
	report := h.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, report)
	c.sentPacketHandler.SentPacket(now, 0, report.LargestAcked(), nil, nil, protocol.Encryption1RTT, protocol.ECNNon, 50, false, false)
	receipt := h.TakeAckSubmission(0)
	require.NotNil(t, receipt)
	receipt.Uncertain(now)

	receive := func(pn protocol.PacketNumber, payload []byte) bool {
		t.Helper()
		p := getShortHeaderPacket(t, tc.remoteAddr, tc.srcConnID, pn, payload)
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), p.rcvTime, p.data).Return(pn, protocol.PacketNumberLen2, protocol.KeyPhaseOne, payload, nil)
		processed, err := c.handleOnePacket(p, 0)
		require.NoError(t, err)
		return processed
	}
	ack, err := (&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 0}}}).Append([]byte{0}, protocol.Version1)
	require.NoError(t, err)
	ack = append(ack, 0) // pure ACK, with PADDING on both sides
	message, err := (&wire.DatagramFrame{DataLenPresent: true, Data: []byte("delivered")}).Append(nil, protocol.Version1)
	require.NoError(t, err)
	require.False(t, receive(300, append(slices.Clone(ack), message...)))
	require.False(t, receive(302, message))
	require.Zero(t, c.datagramQueue.receiveQueueLen())
	require.False(t, receive(304, ack), "the disjoint confirmation packet consumes no receive range")
	require.EqualValues(t, 3, c.UnprocessedPacketDropsV1())
	drops := recorder.Events(qlog.PacketDropped{})
	require.Len(t, drops, 3)
	for i, event := range drops {
		require.Equal(t, i == 2, event.(qlog.PacketDropped).RecoveryACKProcessed)
		require.Equal(t, qlog.PacketDropDOSPrevention, event.(qlog.PacketDropped).Trigger)
	}
	require.Empty(t, recorder.Events(qlog.PacketReceived{}))
	var buf bytes.Buffer
	require.NoError(t, drops[2].Encode(jsontext.NewEncoder(&buf), time.Time{}))
	var encoded map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &encoded))
	header := encoded["header"].(map[string]any)
	require.Equal(t, "1RTT", header["packet_type"])
	require.NotContains(t, header, "key_phase_bit")
	require.Equal(t, float64(304), header["packet_number"])
	require.Equal(t, tc.srcConnID.String(), header["dcid"])
	require.Equal(t, float64(tc.srcConnID.Len()), header["dcil"])
	require.Equal(t, "dos_prevention", encoded["trigger"])
	require.Equal(t, map[string]any{"recovery_ack_processed": true}, encoded["details"])
	require.True(t, receive(306, message), "validated peer feedback releases room for the next packet")
	data, err := c.ReceiveDatagram(t.Context())
	require.NoError(t, err)
	require.Equal(t, "delivered", string(data))
	next := h.GetAckFrame(protocol.Encryption1RTT, now, false)
	require.NotNil(t, next)
	require.True(t, next.AcksPacket(306))
	require.False(t, next.AcksPacket(304))
}

func TestAckRangePressureStandaloneAckReachesRecovery(t *testing.T) {
	for _, ranges := range []int{protocol.MaxNumAckRanges - 1, protocol.MaxNumAckRanges} {
		t.Run(fmt.Sprint(ranges), func(t *testing.T) {
			config := &Config{DisablePathMTUDiscovery: true}
			require.NoError(t, config.ConfigureAckFrequencyV1(true, 0))
			c := newServerTestConnection(t, nil, config, false).conn
			h := &c.receivedPacketHandler
			require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond}))
			now := monotime.Now()
			c.idleTimeout = time.Minute
			c.firstAckElicitingPacketAfterIdleSentTime = now
			c.keepAlivePingSent = true
			for i := range ranges {
				// An eliciting arrival is allowed to occupy the last slot.
				require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(2*i), protocol.ECNNon, protocol.Encryption1RTT, now, i == protocol.MaxNumAckRanges-1))
			}
			c.sentPacketHandler.SentPacket(now, 0, protocol.InvalidPacketNumber, nil, []ackhandler.Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 100, false, false)
			ack, err := (&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 0}}}).Append([]byte{0}, protocol.Version1)
			require.NoError(t, err)
			const incoming protocol.PacketNumber = 300
			require.False(t, h.IsPotentiallyDuplicateOnPath(0, incoming))
			received := now.Add(5 * time.Millisecond)
			payload := append(ack, 0)
			admitted, err := c.admitReceivedPacket(payload, protocol.Encryption1RTT, 0, incoming, received)
			require.NoError(t, err)
			require.Equal(t, packetRefusedAfterACK, admitted)
			require.Equal(t, 5*time.Millisecond, c.rttStats.LatestRTT())
			require.Equal(t, received.Add(c.idleTimeout), c.nextIdleTimeoutTime())
			require.True(t, c.firstAckElicitingPacketAfterIdleSentTime.IsZero())
			require.False(t, c.keepAlivePingSent)
			require.False(t, h.IsPotentiallyDuplicateOnPath(0, incoming))

			// The refused carrier can arrive again. Its repeated ACK must
			// leave the subsequent keepalive and idle deadline in place.
			c.firstAckElicitingPacketAfterIdleSentTime = received.Add(time.Millisecond)
			c.keepAlivePingSent = true
			deadline := c.nextIdleTimeoutTime()
			admitted, err = c.admitReceivedPacket(payload, protocol.Encryption1RTT, 0, incoming, received.Add(time.Second))
			require.NoError(t, err)
			require.Equal(t, packetRefusedAfterACK, admitted)
			require.Equal(t, deadline, c.nextIdleTimeoutTime())
			require.True(t, c.keepAlivePingSent)

			// Packet 1 was never sent. Recovery rejects this ACK.
			invalid, err := (&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 1}}}).Append(nil, protocol.Version1)
			require.NoError(t, err)
			admitted, err = c.admitReceivedPacket(invalid, protocol.Encryption1RTT, 0, incoming, received)
			require.ErrorIs(t, err, &TransportError{ErrorCode: ProtocolViolation})
			require.Equal(t, packetRefused, admitted)
		})
	}
}

func TestAckRangeReservationConfirmsOnlyCoveredReport(t *testing.T) {
	for _, ranges := range []int{protocol.MaxNumAckRanges - 1, protocol.MaxNumAckRanges} {
		t.Run(fmt.Sprint(ranges), func(t *testing.T) {
			config := &Config{DisablePathMTUDiscovery: true}
			require.NoError(t, config.ConfigureAckFrequencyV1(true, 0))
			c := newServerTestConnection(t, nil, config, false).conn
			h := &c.receivedPacketHandler
			require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond}))
			now := monotime.Now()
			c.idleTimeout = time.Minute
			c.firstAckElicitingPacketAfterIdleSentTime = now
			for i := range ranges {
				require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(4*i+2), protocol.ECNNon, protocol.Encryption1RTT, now, true))
			}
			report := h.GetAckFrame(protocol.Encryption1RTT, now, true)
			require.NotNil(t, report)
			for pn := range protocol.PacketNumber(6) {
				largest := protocol.InvalidPacketNumber
				if pn == 1 {
					largest = report.LargestAcked()
				}
				c.sentPacketHandler.SentPacket(now, pn, largest, nil, nil, protocol.Encryption1RTT, protocol.ECNNon, 50, false, false)
			}
			receipt := h.TakeAckSubmission(1)
			require.NotNil(t, receipt)
			receipt.Uncertain(now)
			// Recovery retires packets 0, 1 and 2 by packet threshold. A
			// later ACK of 1 can still supply the report's first peer proof.
			require.NoError(t, c.handleAckFrame(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 5, Largest: 5}}}, protocol.Encryption1RTT, now))

			incoming := protocol.PacketNumber(500)
			if ranges == protocol.MaxNumAckRanges {
				// At 64 ranges, either side of the last fully reported range
				// is also reserved after the preceding ranges were extended.
				for i := range protocol.MaxNumAckRanges/2 - 1 {
					require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(4*i+1), protocol.ECNNon, protocol.Encryption1RTT, now, false))
				}
				incoming = 4*(protocol.MaxNumAckRanges/2-1) + 1
			}
			for i, ackRanges := range [][]wire.AckRange{
				{{Smallest: 2, Largest: 2}, {Smallest: 0, Largest: 0}}, // gap at report carrier 1
				{{Smallest: 1, Largest: 1}},
			} {
				require.False(t, h.IsPotentiallyDuplicateOnPath(0, incoming))
				allow, needsEliciting := h.AckRangeAdmission(incoming)
				require.True(t, allow)
				require.True(t, needsEliciting, "a gapped ACK must leave the reservation in place")
				payload, err := (&wire.AckFrame{AckRanges: ackRanges}).Append(nil, protocol.Version1)
				require.NoError(t, err)
				received := now.Add(time.Duration(i+1) * time.Millisecond)
				admitted, err := c.admitReceivedPacket(payload, protocol.Encryption1RTT, 0, incoming, received)
				require.NoError(t, err)
				require.Equal(t, packetRefusedAfterACK, admitted)
				if i == 0 {
					require.Equal(t, now.Add(c.idleTimeout), c.nextIdleTimeoutTime())
				} else {
					require.Equal(t, received.Add(c.idleTimeout), c.nextIdleTimeoutTime())
				}
				incoming += 2
			}
			require.True(t, h.IsPotentiallyDuplicateOnPath(0, 3), "validated coverage must release the reported ranges")
		})
	}
}
