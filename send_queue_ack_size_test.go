//go:build linux || darwin || windows

package quic

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/testutils"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func newAckRefusalTestConnection(t *testing.T, config *Config) (*testConnection, *MockRawConn) {
	t.Helper()
	tc := newConfiguredEmissionTestConnection(t, false, config)
	raw := NewMockRawConn(gomock.NewController(t))
	raw.EXPECT().LocalAddr().Return(&net.UDPAddr{})
	raw.EXPECT().capabilities().Return(connCapabilities{}).AnyTimes()
	tc.conn.conn = newSendConn(raw, tc.remoteAddr, packetInfo{}, utils.DefaultLogger)
	tc.conn.initPacketEmission(tc.conn.emission.packer)
	return tc, raw
}

func queueImmediateAckWithFullHistory(t *testing.T, h *ackhandler.ReceivedPacketHandler) monotime.Time {
	t.Helper()
	start := monotime.Now()
	for i := range protocol.MaxNumAckRanges {
		require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(4+2*i), protocol.ECNNon, protocol.Encryption1RTT, start, false))
	}
	// Packet 0 is older than the full ordinary history and is owed by the one-shot.
	h.QueueImmediateAck()
	require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, start, true))
	// Join two ordinary ranges to leave room for the one-shot's range.
	require.NoError(t, h.ReceivedPacket(5, protocol.ECNNon, protocol.Encryption1RTT, start, false))
	return start
}

func TestOrdinaryAckRetriesRefusedJumboDatagram(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := &Config{InitialPacketSize: 1232, EnableDatagrams: true}
		require.NoError(t, config.ConfigureAckFrequencyV1(true, 0))
		tc, raw := newAckRefusalTestConnection(t, config)
		c := tc.conn
		setJumboRefusalEmission(t, c)
		fallbackMTU := c.mtuDiscoverer.StageOneSize()
		h := &c.receivedPacketHandler
		queueImmediateAckWithFullHistory(t, h)
		require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: bytes.Repeat([]byte{'x'}, 3000)}))
		var writes [][]byte
		var writeTimes []monotime.Time
		var refusedAt monotime.Time
		var fallbackApplied bool
		release := make(chan struct{})
		released := false
		raw.EXPECT().WritePacket(gomock.Any(), tc.remoteAddr, gomock.Any(), uint16(0), gomock.Any()).DoAndReturn(func(b []byte, _ net.Addr, _ []byte, _ uint16, _ protocol.ECN) (int, error) {
			writes = append(writes, bytes.Clone(b))
			writeTimes = append(writeTimes, monotime.Now())
			if len(b) > protocol.MaxPacketBufferSize {
				<-release
				refusedAt = monotime.Now()
				return 0, testutils.SendMsgSizeErr
			}
			if len(writes) == 2 {
				select {
				case <-c.PathMTUFallbackV1():
					fallbackApplied = true
				default:
				}
			}
			return len(b), nil
		}).AnyTimes()
		done := make(chan error, 1)
		go func() { done <- c.run() }()
		defer func() {
			if !released {
				close(release)
			}
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			c.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-done)
		}()
		c.scheduleSending()
		synctest.Wait()
		require.Len(t, writes, 1)
		require.Greater(t, len(writes[0]), protocol.MaxPacketBufferSize)
		close(release)
		released = true
		synctest.Wait()
		require.True(t, fallbackApplied, "fallback must have applied before the first retry")
		require.GreaterOrEqual(t, len(writes), 2)
		require.EqualValues(t, fallbackMTU, len(writes[1]), "the first fallback write uses the reduced size")
		require.Equal(t, refusedAt, writeTimes[1])
		require.Equal(t, fallbackMTU, c.maxPacketSize())
		parser := wire.NewFrameParser(true, false, true)
		reports := 0
		for i, data := range writes {
			hdr, _, _, _, err := wire.ParseShortHeader(data, c.connIDManager.Get().Len())
			require.NoError(t, err)
			frames := data[hdr : len(data)-7] // transparent test sealer's tag
			typ, n, err := parser.ParseType(frames, protocol.Encryption1RTT)
			require.NoError(t, err)
			if i == 1 {
				require.Equal(t, wire.FrameTypePing, typ, "the first fallback write confirms the reduced MTU")
			}
			if !typ.IsAckFrameType() && i != 0 {
				continue
			}
			require.True(t, typ.IsAckFrameType(), "write %d starts with frame %x", i, typ)
			ack, k, err := parser.ParseAckFrame(typ, frames[n:], protocol.Encryption1RTT, protocol.Version1)
			require.NoError(t, err)
			require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
			require.True(t, ack.AcksPacket(0), "the retry still owes the one-shot packet")
			for j := range protocol.MaxNumAckRanges {
				require.True(t, ack.AcksPacket(protocol.PacketNumber(4+2*j)))
			}
			if reports == 0 {
				typ, _, err := parser.ParseType(frames[n+k:], protocol.Encryption1RTT)
				require.NoError(t, err)
				require.True(t, typ.IsDatagramFrameType())
			} else {
				require.LessOrEqual(t, len(data), int(fallbackMTU))
				require.Equal(t, refusedAt, writeTimes[i], "the ACK retry does not wait for a PTO")
			}
			reports++
		}
		require.Equal(t, 2, reports)
	})
}

func TestOrdinaryJumboAckWaitsForConnectionMTUFeedback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := &Config{InitialPacketSize: 1232, EnableDatagrams: true}
		require.NoError(t, config.ConfigureAckFrequencyV1(true, 0))
		tc, raw := newAckRefusalTestConnection(t, config)
		c := tc.conn
		setJumboRefusalEmission(t, c)
		now := queueImmediateAckWithFullHistory(t, &c.receivedPacketHandler)
		fallbackMTU := c.mtuDiscoverer.StageOneSize()
		queueJumboDatagram := func() {
			t.Helper()
			require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, 3000)}))
		}
		queueJumboDatagram()

		type socketWrite struct {
			data []byte
			at   monotime.Time
		}
		var writes []socketWrite
		refuse := make(chan struct{})
		refused := false
		raw.EXPECT().WritePacket(gomock.Any(), tc.remoteAddr, gomock.Any(), uint16(0), gomock.Any()).DoAndReturn(func(b []byte, _ net.Addr, _ []byte, _ uint16, _ protocol.ECN) (int, error) {
			if len(writes) == 0 {
				<-refuse
				writes = append(writes, socketWrite{bytes.Clone(b), monotime.Now()})
				return 0, testutils.SendMsgSizeErr
			}
			writes = append(writes, socketWrite{bytes.Clone(b), monotime.Now()})
			return len(b), nil
		}).AnyTimes()
		workerDone := make(chan error, 1)
		go func() { workerDone <- c.emission.run() }()
		defer func() {
			if !refused {
				close(refuse)
			}
			c.emission.drain()
			require.NoError(t, <-workerDone)
		}()

		require.True(t, c.triggerSending(now).progress)
		synctest.Wait()
		queueJumboDatagram()
		// This send turn has already checked for feedback but has not packed yet.
		c.applyPacketSizeFallback(now)
		close(refuse)
		refused = true
		synctest.Wait()
		require.Len(t, writes, 1)
		require.Greater(t, len(writes[0].data), protocol.MaxPacketBufferSize)
		require.NotEmpty(t, c.packetSizeFeedback.wakeup)
		require.NotEmpty(t, c.sendingScheduled)

		parseFirstFrame := func(b []byte) (wire.FrameType, []byte) {
			t.Helper()
			hdr, _, _, _, err := wire.ParseShortHeader(b, c.connIDManager.Get().Len())
			require.NoError(t, err)
			frames := b[hdr : len(b)-7] // transparent test sealer's tag
			typ, n, err := wire.NewFrameParser(true, false, true).ParseType(frames, protocol.Encryption1RTT)
			require.NoError(t, err)
			return typ, frames[n:]
		}
		require.True(t, c.triggerSending(now).progress)
		synctest.Wait()
		require.Len(t, writes, 2)
		require.Greater(t, len(writes[1].data), protocol.MaxPacketBufferSize)
		typ, _ := parseFirstFrame(writes[1].data)
		require.True(t, typ.IsDatagramFrameType(), "the old-ceiling send must leave the protected ACK pending")

		c.applyPacketSizeFallback(now)
		require.Equal(t, fallbackMTU, c.maxPacketSize())
		require.NoError(t, c.triggerSending(now).err)
		require.NoError(t, c.triggerSending(now).err) // send after the confirmation PING
		synctest.Wait()
		require.GreaterOrEqual(t, len(writes), 4)
		typ, _ = parseFirstFrame(writes[2].data)
		require.Equal(t, wire.FrameTypePing, typ)
		require.EqualValues(t, fallbackMTU, len(writes[2].data))
		retry := writes[3]
		require.LessOrEqual(t, len(retry.data), int(fallbackMTU))
		require.Equal(t, writes[0].at, retry.at, "the ACK retry does not wait for a PTO")
		typ, frame := parseFirstFrame(retry.data)
		require.True(t, typ.IsAckFrameType())
		ack, _, err := wire.NewFrameParser(true, false, true).ParseAckFrame(typ, frame, protocol.Encryption1RTT, protocol.Version1)
		require.NoError(t, err)
		require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
		require.True(t, ack.AcksPacket(0), "the retry still owes the one-shot packet")
		for i := range protocol.MaxNumAckRanges {
			require.True(t, ack.AcksPacket(protocol.PacketNumber(4+2*i)))
		}
	})
}

func TestOrdinaryAckRepeatedSmallWriteRefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := &Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true}
		require.NoError(t, config.ConfigureAckFrequencyV1(true, 0))
		tc, raw := newAckRefusalTestConnection(t, config)
		c := tc.conn
		c.idleTimeout = time.Minute // keep the connection live beyond three PTOs
		h := &c.receivedPacketHandler
		start := queueImmediateAckWithFullHistory(t, h)
		pto := c.rttStats.PTO(true)
		var writes [][]byte
		var elapsed []time.Duration
		raw.EXPECT().WritePacket(gomock.Any(), tc.remoteAddr, gomock.Any(), uint16(0), gomock.Any()).DoAndReturn(func(b []byte, _ net.Addr, _ []byte, _ uint16, _ protocol.ECN) (int, error) {
			writes = append(writes, bytes.Clone(b))
			elapsed = append(elapsed, monotime.Now().Sub(start))
			switch len(writes) {
			case 1, 2, 3, 5:
				return 0, testutils.SendMsgSizeErr
			case 4, 6:
				return len(b), nil
			default:
				return 0, errors.New("unexpected write after ACK acceptance")
			}
		}).AnyTimes()
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		done := make(chan error, 1)
		go func() { done <- c.run() }()
		defer func() {
			c.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-done)
		}()
		c.scheduleSending()
		synctest.Wait()
		require.Equal(t, []time.Duration{0, 0}, elapsed)
		for count := 2; count <= 3; count++ {
			time.Sleep(pto - time.Nanosecond)
			synctest.Wait()
			require.Len(t, writes, count)
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			require.Len(t, writes, count+1)
		}
		require.Equal(t, []time.Duration{0, 0, pto, 2 * pto}, elapsed)
		require.Zero(t, h.GetAlarmTimeout())
		time.Sleep(pto)
		synctest.Wait()
		parser := wire.NewFrameParser(false, false, true)
		require.Len(t, writes, 4)
		for _, b := range writes {
			hdr, _, _, _, err := wire.ParseShortHeader(b, c.connIDManager.Get().Len())
			require.NoError(t, err)
			payload := b[hdr : len(b)-7] // transparent test sealer's tag
			typ, n, err := parser.ParseType(payload, protocol.Encryption1RTT)
			require.NoError(t, err)
			require.True(t, typ.IsAckFrameType())
			require.LessOrEqual(t, len(b), 1200)
			ack, _, err := parser.ParseAckFrame(typ, payload[n:], protocol.Encryption1RTT, protocol.Version1)
			require.NoError(t, err)
			require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
			require.True(t, ack.AcksPacket(0))
			require.True(t, ack.AcksPacket(5))
			for j := range protocol.MaxNumAckRanges {
				require.True(t, ack.AcksPacket(protocol.PacketNumber(4+2*j)))
			}
		}
		h.QueueImmediateAck()
		require.NoError(t, h.ReceivedPacket(200, protocol.ECNNon, protocol.Encryption1RTT, monotime.Now(), true))
		c.scheduleSending()
		synctest.Wait()
		require.Equal(t, []time.Duration{0, 0, pto, 2 * pto, 3 * pto, 3 * pto}, elapsed)
		require.Zero(t, h.GetAlarmTimeout())
	})
}

func TestSendQueueAckGSOFallback(t *testing.T) {
	if !platformSupportsGSO {
		t.Skip("scalar GSO fallback requires Linux")
	}
	for _, tc := range []struct {
		name            string
		segment         uint16
		carrier         int
		accepted        bool
		paced           bool
		pacedAfterRetry bool
		gsoWritten      int
		peerCanSettle   bool
	}{
		{name: "carrier accepted before refusal", segment: 3, carrier: 1, accepted: true},
		{name: "small carrier refused after accepted prefix", segment: 3, carrier: 2, paced: true},
		{name: "carrier follows refused segment", segment: 3, carrier: 3, pacedAfterRetry: true},
		{name: "jumbo carrier refused after accepted prefix", segment: 2000, carrier: 2},
		{name: "jumbo carrier with progress before scalar refusal", segment: 2000, carrier: 2, gsoWritten: 3000, peerCanSettle: true},
		{name: "jumbo carrier with progress before scalar fallback reaches it", segment: 2000, carrier: 3, gsoWritten: 5000, peerCanSettle: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				raw := NewMockRawConn(gomock.NewController(t))
				raw.EXPECT().LocalAddr()
				peer := &net.UDPAddr{}
				q := newSendQueue(newSendConn(raw, peer, packetInfo{}, utils.DefaultLogger), nil)
				buf := getLargePacketBuffer()
				size := int(tc.segment)
				for _, marker := range []byte{'a', 'b', 'c'} {
					buf.Data = append(buf.Data, bytes.Repeat([]byte{marker}, size)...)
				}
				h, _ := bindQueuedAck(t, buf, tc.carrier*size)
				now := monotime.Now()
				// Establish a first refusal so the next outcome is observable as
				// acceptance, a paced refusal, or an immediate retry.
				publishTestSizeRefusal(buf.ackReport.receipt, now)
				require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
				buf.ackReport.receipt = h.TakeAckSubmission(1)
				gomock.InOrder(
					raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), tc.segment, protocol.ECNNon).Return(tc.gsoWritten, errGSO),
					raw.EXPECT().WritePacket(buf.Data[:size], peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(size, nil),
					raw.EXPECT().WritePacket(buf.Data[size:2*size], peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(0, testutils.SendMsgSizeErr),
				)
				q.Send(buf, tc.segment, protocol.ECNNon, sendMetadata{})
				startAndFinishQueue(t, q, nil)
				if !tc.accepted {
					proof := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 1}}}
					require.Equal(t, tc.peerCanSettle, h.AcknowledgeAckSubmission(proof, now))
				}
				if tc.segment > protocol.MaxPacketBufferSize && !tc.peerCanSettle {
					receipt := h.JumboAckRefusalAwaitingMTU()
					require.NotNil(t, receipt)
					receipt.ReleaseJumboSizeRefusal()
				}
				alarm := h.GetAlarmTimeout()
				switch {
				case tc.accepted || tc.peerCanSettle:
					require.Zero(t, alarm)
				case tc.paced:
					require.True(t, alarm.After(now))
				default:
					require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
					publishTestSizeRefusal(h.TakeAckSubmission(2), now)
					deadline := now.Add(utils.NewRTTStats().PTO(true))
					if tc.pacedAfterRetry {
						require.Equal(t, deadline, h.GetAlarmTimeout())
						require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, deadline.Add(-time.Nanosecond), false))
					} else {
						require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
					}
				}
			})
		})
	}
}

func TestSendQueueAckSizeRefusal(t *testing.T) {
	for _, tc := range []struct {
		name          string
		segment       uint16
		length        int
		written       int
		paced         bool
		peerCanSettle bool
	}{
		{name: "small scalar", length: 100, paced: true},
		{name: "small segments", segment: 1200, length: 2401, paced: true},
		{name: "small scalar with ambiguous progress", length: 100, written: 50, peerCanSettle: true},
		{name: "jumbo segments with short tail", segment: 2000, length: 4001},
		{name: "jumbo segments with ambiguous progress", segment: 2000, length: 4000, written: 2000, peerCanSettle: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				raw := NewMockRawConn(gomock.NewController(t))
				raw.EXPECT().LocalAddr()
				peer := &net.UDPAddr{}
				q := newSendQueue(newSendConn(raw, peer, packetInfo{}, utils.DefaultLogger), nil)
				buf := getLargePacketBuffer()
				buf.Data = buf.Data[:tc.length]
				h, _ := bindQueuedAck(t, buf, tc.length)
				now := monotime.Now()
				pto := utils.NewRTTStats().PTO(true)
				publishTestSizeRefusal(buf.ackReport.receipt, now)
				require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
				buf.ackReport.receipt = h.TakeAckSubmission(1)
				raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), tc.segment, protocol.ECNNon).Return(tc.written, testutils.SendMsgSizeErr)
				q.Send(buf, tc.segment, protocol.ECNNon, sendMetadata{})
				startAndFinishQueue(t, q, nil)
				proof := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 1}}}
				require.Equal(t, tc.peerCanSettle, h.AcknowledgeAckSubmission(proof, now))
				switch {
				case tc.peerCanSettle:
					require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
					require.Zero(t, h.GetAlarmTimeout())
				case tc.paced:
					require.Equal(t, now.Add(pto), h.GetAlarmTimeout())
				default:
					receipt := h.JumboAckRefusalAwaitingMTU()
					require.NotNil(t, receipt)
					require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
					receipt.ReleaseJumboSizeRefusal()
					require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
					publishTestSizeRefusal(h.TakeAckSubmission(2), now)
					require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
				}
			})
		})
	}
}

type ackRefusalWriteCheckpoint struct {
	*sconn
	afterWrite func()
}

func (w *ackRefusalWriteCheckpoint) writeAuthorized(p []byte, gsoSize uint16, ecn protocol.ECN, permit submissionPermit, carrier *packetBuffer) error {
	err := w.sconn.writeAuthorized(p, gsoSize, ecn, permit, carrier)
	w.afterWrite()
	return err
}

func TestJumboAckRefusalWaitsForQueueFeedback(t *testing.T) {
	for _, test := range []struct {
		name       string
		proofFirst bool
	}{
		{"peer confirmation arrives before refusal", true},
		{"peer confirmation arrives after refusal", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := NewMockRawConn(gomock.NewController(t))
			raw.EXPECT().LocalAddr()
			peer := &net.UDPAddr{}
			conn := newSendConn(raw, peer, packetInfo{}, utils.DefaultLogger)
			buf := getLargePacketBuffer()
			buf.Data = buf.Data[:2000]
			h, wake := bindQueuedAck(t, buf, len(buf.Data))
			now := monotime.Now()
			proof := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 0}}}
			if test.proofFirst {
				require.True(t, h.AcknowledgeAckSubmission(proof, now))
			}

			feedback := &packetSizeFeedback{wakeup: make(chan struct{}, 1)}
			writer := &ackRefusalWriteCheckpoint{sconn: conn, afterWrite: func() {
				require.Empty(t, feedback.wakeup)
				require.Empty(t, wake, "the queue still needs to publish its size feedback")
				require.False(t, h.AcknowledgeAckSubmission(proof, now), "a recorded refusal rules out peer confirmation")
				require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
				require.Nil(t, h.JumboAckRefusalAwaitingMTU(), "the connection must capture only published refusals")
			}}
			queue := newSendQueue(writer, nil).(*sendQueue)
			queue.refusals = feedback
			raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(0, testutils.SendMsgSizeErr)
			queue.Send(buf, 0, protocol.ECNNon, sendMetadata{pathGeneration: 9})
			close(queue.closeCalled)
			require.NoError(t, queue.Run())

			require.Len(t, wake, 1)
			require.False(t, h.AcknowledgeAckSubmission(proof, now), "a published refusal rules out peer confirmation")
			require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true), "the connection must process feedback before retry")
			receipt := h.JumboAckRefusalAwaitingMTU()
			require.NotNil(t, receipt)
			generation, size, pending := feedback.take()
			require.True(t, pending, "feedback is available when the ACK owner wakes")
			require.EqualValues(t, 9, generation)
			require.EqualValues(t, 2000, size)
			receipt.ReleaseJumboSizeRefusal()
			retry := h.GetAckFrame(protocol.Encryption1RTT, monotime.Now(), true)
			require.NotNil(t, retry)
			require.True(t, retry.AcksPacket(0))
			require.Len(t, retry.AckRanges, protocol.MaxNumAckRanges)
		})
	}
}

func TestSmallAckRefusalPrecedesPeerProofDuringQueueFeedback(t *testing.T) {
	raw := NewMockRawConn(gomock.NewController(t))
	raw.EXPECT().LocalAddr()
	peer := &net.UDPAddr{}
	conn := newSendConn(raw, peer, packetInfo{}, utils.DefaultLogger)
	buf := getPacketWithContents([]byte("ack"))
	h, wake := bindQueuedAck(t, buf, len(buf.Data))
	raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(0, testutils.SendMsgSizeErr)
	require.ErrorIs(t, conn.writeAuthorized(buf.Data, 0, protocol.ECNNon, submissionPermit{}, buf), testutils.SendMsgSizeErr)
	now := monotime.Now()
	require.False(t, h.AcknowledgeAckSubmission(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 0}}}, now))
	require.Empty(t, wake)
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, false))
	buf.Release()
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, monotime.Now(), true))
}

func publishTestSizeRefusal(receipt *ackhandler.AckSubmission, at monotime.Time) {
	receipt.RecordSizeRefusal(at)
	receipt.PublishSizeRefusal()
}
