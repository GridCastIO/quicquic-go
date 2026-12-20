package quic

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"testing"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	mockackhandler "github.com/GridCastIO/quicquic-go/internal/mocks/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func newLiveMockStreamFrameGetter(ctrl *gomock.Controller) *MockStreamFrameGetter {
	ctrl.T.Helper()
	stream := NewMockStreamFrameGetter(ctrl)
	stream.EXPECT().isClosedForShutdown().Return(false).AnyTimes()
	return stream
}

func newTestFramerWithSendCredit() *framer {
	conn := newConnectionFlowController(0, 0, nil, nil, nil)
	conn.UpdateSendWindow(protocol.MaxByteCount)
	return newFramer(conn, nil)
}

func appendFramerFrames(
	f *framer,
	frames []ackhandler.Frame,
	streamFrames []ackhandler.StreamFrame,
	maxLen protocol.ByteCount,
	now monotime.Time,
	v protocol.Version,
) ([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount) {
	frames, controlLen := f.AppendControlFrames(frames, maxLen, now, v)
	frames, streamFrames, streamLen := f.AppendStreamFrames(frames, streamFrames, maxLen-controlLen, v)
	return frames, streamFrames, controlLen + streamLen
}

func TestFramerControlFrames(t *testing.T) {
	pc := &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 6, 7, 8}}
	mdf := &wire.MaxDataFrame{MaximumData: 1337}

	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	require.False(t, framer.HasData())
	framer.QueueControlFrame(pc)
	require.True(t, framer.HasData())
	framer.QueueControlFrame(mdf)
	frames, streamFrames, length := appendFramerFrames(framer,
		[]ackhandler.Frame{{Frame: &wire.PingFrame{}}},
		nil,
		protocol.MaxByteCount,
		monotime.Now(),
		protocol.Version1,
	)
	require.Len(t, frames, 3)
	require.Empty(t, streamFrames)
	require.Contains(t, frames, ackhandler.Frame{Frame: &wire.PingFrame{}})
	require.Contains(t, frames, ackhandler.Frame{Frame: pc})
	require.Contains(t, frames, ackhandler.Frame{Frame: mdf})
	require.Equal(t, length, pc.Length(protocol.Version1)+mdf.Length(protocol.Version1))
	require.False(t, framer.HasData())
}

func TestFramerMaxStreams(t *testing.T) {
	now := monotime.Now()
	uni17 := &wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: 17}
	bidi20 := &wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: 20}

	f := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	require.False(t, f.HasData())

	// Multiple increases per type coalesce to the highest limit; lower/equal updates are ignored.
	f.QueueMaxStreams(protocol.StreamTypeUni, 14)
	f.QueueMaxStreams(protocol.StreamTypeUni, 17)
	f.QueueMaxStreams(protocol.StreamTypeUni, 15)
	f.QueueMaxStreams(protocol.StreamTypeUni, 17)
	f.QueueMaxStreams(protocol.StreamTypeBidi, 10)
	f.QueueMaxStreams(protocol.StreamTypeBidi, 20)
	f.QueueMaxStreams(protocol.StreamTypeBidi, 19)
	require.True(t, f.HasData())

	// Insufficient room keeps both updates pending.
	frames, length := f.AppendControlFrames(nil, uni17.Length(protocol.Version1)-1, now, protocol.Version1)
	require.Empty(t, frames)
	require.Zero(t, length)
	require.True(t, f.HasData())

	// Room for only one frame packs uni and leaves bidi pending for the next packet.
	frames, length = f.AppendControlFrames(nil, uni17.Length(protocol.Version1), now, protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, uni17, frames[0].Frame)
	require.Equal(t, uni17.Length(protocol.Version1), length)
	require.True(t, f.HasData())
	uniFrame := frames[0]

	frames, length = f.AppendControlFrames(nil, protocol.MaxByteCount, now, protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, bidi20, frames[0].Frame)
	require.Equal(t, bidi20.Length(protocol.Version1), length)
	require.False(t, f.HasData())
	bidiFrame := frames[0]

	// When both fit in one packet, both types appear.
	uniFrame.Handler.OnLost(uniFrame.Frame)
	bidiFrame.Handler.OnLost(bidiFrame.Frame)
	require.True(t, f.HasData())
	retransmitted, length := f.AppendControlFrames(nil, protocol.MaxByteCount, now, protocol.Version1)
	require.Len(t, retransmitted, 2)
	require.Equal(t, uni17, retransmitted[0].Frame)
	require.Equal(t, bidi20, retransmitted[1].Frame)
	require.Equal(t, uni17.Length(protocol.Version1)+bidi20.Length(protocol.Version1), length)
	require.False(t, f.HasData())

	// Lower/equal updates after sending do not regress the latest limit or queue stale frames.
	f.QueueMaxStreams(protocol.StreamTypeUni, 16)
	f.QueueMaxStreams(protocol.StreamTypeUni, 17)
	f.QueueMaxStreams(protocol.StreamTypeBidi, 20)
	require.False(t, f.HasData())

	// Loss of current limit for one type still re-arms that type and leaves the other untouched.
	uniFrame.Handler.OnLost(uniFrame.Frame)
	require.True(t, f.HasData())
	retransmitted, _ = f.AppendControlFrames(nil, protocol.MaxByteCount, now, protocol.Version1)
	require.Equal(t, []ackhandler.Frame{uniFrame}, retransmitted)
	require.False(t, f.HasData())

	// Loss of an older limit while a higher limit is queued leaves the higher limit queued.
	f.QueueMaxStreams(protocol.StreamTypeUni, 23)
	uniFrame.Handler.OnLost(uniFrame.Frame)
	require.True(t, f.HasData())
	frames, _ = f.AppendControlFrames(nil, protocol.MaxByteCount, now, protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, &wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: 23}, frames[0].Frame)
	require.False(t, f.HasData())

	// Loss of a superseded limit after the higher limit was sent produces no stale frame.
	uniFrame.Handler.OnLost(uniFrame.Frame)
	require.False(t, f.HasData())

	// Same check for bidi: loss of superseded bidi leaves uni untouched, and loss of current bidi re-arms only bidi.
	f.QueueMaxStreams(protocol.StreamTypeBidi, 25)
	frames, _ = f.AppendControlFrames(nil, protocol.MaxByteCount, now, protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, &wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: 25}, frames[0].Frame)
	bidiFrame.Handler.OnLost(bidiFrame.Frame)
	require.False(t, f.HasData())
	frames[0].Handler.OnLost(frames[0].Frame)
	require.True(t, f.HasData())
	retransmitted, _ = f.AppendControlFrames(nil, protocol.MaxByteCount, now, protocol.Version1)
	require.Equal(t, frames, retransmitted)
	require.False(t, f.HasData())

	// If uni doesn't fit due to a larger varint limit, a smaller bidi still packs in the same packet.
	f.QueueMaxStreams(protocol.StreamTypeUni, 1<<14) // 1 + 4 = 5 bytes
	f.QueueMaxStreams(protocol.StreamTypeBidi, 26)   // 1 + 1 = 2 bytes
	frames, length = f.AppendControlFrames(nil, 2, now, protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, &wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: 26}, frames[0].Frame)
	require.Equal(t, protocol.ByteCount(2), length)
	require.True(t, f.HasData())
	frames, length = f.AppendControlFrames(nil, protocol.MaxByteCount, now, protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, &wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: 1 << 14}, frames[0].Frame)
	require.Equal(t, protocol.ByteCount(5), length)
	require.False(t, f.HasData())
}

func TestFramerMaxData(t *testing.T) {
	now := monotime.Now()
	fc := newConnectionFlowController(100, 100, nil, &utils.RTTStats{}, utils.DefaultLogger)
	f := newFramer(fc, nil)
	require.False(t, f.HasData())

	// Multiple updates before packing coalesce to the latest receive window.
	f.QueueMaxData()
	f.QueueMaxData()
	require.True(t, f.HasData())

	// Insufficient room keeps MAX_DATA queued.
	md := &wire.MaxDataFrame{MaximumData: 100}
	frames, length := f.AppendControlFrames(nil, md.Length(protocol.Version1)-1, now, protocol.Version1)
	require.Empty(t, frames)
	require.Zero(t, length)
	require.True(t, f.HasData())

	frames, length = f.AppendControlFrames(nil, protocol.MaxByteCount, now, protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, md, frames[0].Frame)
	require.Equal(t, md.Length(protocol.Version1), length)
	require.NotNil(t, frames[0].Handler)
	require.False(t, f.HasData())
	firstFrame := frames[0]

	// A lost frame superseded by a newer limit is not sent again.
	firstFrame.Handler.OnLost(&wire.MaxDataFrame{MaximumData: 50})
	require.False(t, f.HasData())

	// A lost frame carrying the latest limit is queued again and retransmitted.
	firstFrame.Handler.OnLost(firstFrame.Frame)
	require.True(t, f.HasData())
	retransmitted, _ := f.AppendControlFrames(nil, protocol.MaxByteCount, now, protocol.Version1)
	require.Equal(t, frames, retransmitted)
	require.False(t, f.HasData())

	// A lost current frame coalesces with a subsequent window increase before packing.
	firstFrame.Handler.OnLost(firstFrame.Frame)
	require.True(t, f.HasData())
	require.True(t, fc.AddBytesRead(80))
	require.Equal(t, protocol.ByteCount(180), fc.GetWindowUpdate(now))
	f.QueueMaxData()
	frames, _ = f.AppendControlFrames(nil, protocol.MaxByteCount, now, protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, &wire.MaxDataFrame{MaximumData: 180}, frames[0].Frame)
	require.False(t, f.HasData())

	// Once the receive window advanced, loss of the earlier frame is ignored.
	firstFrame.Handler.OnLost(firstFrame.Frame)
	require.False(t, f.HasData())
}

func TestFramerRetireConnectionID(t *testing.T) {
	m := newConnIDManager(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		nil,
	)
	// Retire connection IDs 0, 1, 2, 3 (2 bytes each) and 1<<14 (5 bytes on wire).
	for seq := range uint64(3) {
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber: seq + 1,
			RetirePriorTo:  seq + 1,
			ConnectionID:   protocol.ParseConnectionID([]byte{1, 2, 3, byte(seq)}),
		}))
	}
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber: 1 << 14,
		RetirePriorTo:  1 << 14,
		ConnectionID:   protocol.ParseConnectionID([]byte{4, 5, 6, 7}),
	}))
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber: (1 << 14) + 1,
		RetirePriorTo:  (1 << 14) + 1,
		ConnectionID:   protocol.ParseConnectionID([]byte{5, 6, 7, 8}),
	}))

	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), m)
	require.True(t, framer.HasData())

	// Insufficient room keeps the frame queued.
	frameLen := (&wire.RetireConnectionIDFrame{SequenceNumber: 0}).Length(protocol.Version1)
	frames, length := framer.AppendControlFrames(nil, frameLen-1, monotime.Now(), protocol.Version1)
	require.Empty(t, frames)
	require.Zero(t, length)
	require.True(t, framer.HasData())

	// Only one small frame fits (exact length check).
	frames, length = framer.AppendControlFrames(nil, frameLen, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, &wire.RetireConnectionIDFrame{SequenceNumber: 0}, frames[0].Frame)
	require.Equal(t, frameLen, length)
	firstFrame := frames[0]

	// Three small frames (seq 1, 2, 3) fit in 6 bytes; larger 5-byte varint seq 1<<14 is deferred.
	frames, length = framer.AppendControlFrames(nil, 3*frameLen, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 3)
	require.Equal(t, &wire.RetireConnectionIDFrame{SequenceNumber: 1}, frames[0].Frame)
	require.Equal(t, &wire.RetireConnectionIDFrame{SequenceNumber: 2}, frames[1].Frame)
	require.Equal(t, &wire.RetireConnectionIDFrame{SequenceNumber: 3}, frames[2].Frame)
	require.Equal(t, 3*frameLen, length)
	require.True(t, framer.HasData())

	// Larger varint sequence number (length 5) does not fit in 4 bytes, fits in 5 bytes.
	largeFrame := &wire.RetireConnectionIDFrame{SequenceNumber: 1 << 14}
	largeLen := largeFrame.Length(protocol.Version1)
	require.Equal(t, protocol.ByteCount(5), largeLen)
	frames, length = framer.AppendControlFrames(nil, largeLen-1, monotime.Now(), protocol.Version1)
	require.Empty(t, frames)
	require.Zero(t, length)
	require.True(t, framer.HasData())
	frames, length = framer.AppendControlFrames(nil, largeLen, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, largeFrame, frames[0].Frame)
	require.Equal(t, largeLen, length)
	require.False(t, framer.HasData())

	// Loss re-arms HasData and re-emits the lost frame.
	firstFrame.Handler.OnLost(firstFrame.Frame)
	require.True(t, framer.HasData())
	frames, length = framer.AppendControlFrames(nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, firstFrame.Frame, frames[0].Frame)
	require.Equal(t, frameLen, length)
	require.False(t, framer.HasData())
}

func TestFramerControlFrameSizing(t *testing.T) {
	const maxSize = protocol.ByteCount(1000)
	bf := &wire.DataBlockedFrame{MaximumData: 0x1337}
	bfLen := bf.Length(protocol.Version1)

	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	numFrames := int(maxSize / bfLen) // max number of frames that fit into maxSize
	for i := 0; i < numFrames+1; i++ {
		framer.QueueControlFrame(bf)
	}
	frames, _, length := appendFramerFrames(framer, nil, nil, maxSize, monotime.Now(), protocol.Version1)
	require.Len(t, frames, numFrames)
	require.Greater(t, length, maxSize-bfLen)
	// now make sure that the last frame is also added
	frames, _, length = appendFramerFrames(framer, nil, nil, maxSize, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, length, bfLen)
}

func TestFramerStreamControlFrames(t *testing.T) {
	const streamID = protocol.StreamID(10)
	ping := &wire.PingFrame{}
	mdf1 := &wire.MaxStreamDataFrame{StreamID: streamID, MaximumStreamData: 1337}
	mdf2 := &wire.MaxStreamDataFrame{StreamID: streamID, MaximumStreamData: 1338}

	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	framer.QueueControlFrame(ping)
	str := NewMockStreamControlFrameGetter(gomock.NewController(t))
	framer.AddStreamWithControlFrames(str)
	now := monotime.Now()
	str.EXPECT().popControlFrame(now, gomock.Any(), protocol.Version1).Return(ackhandler.Frame{Frame: mdf1}, true, true)
	str.EXPECT().popControlFrame(now, gomock.Any(), protocol.Version1).Return(ackhandler.Frame{Frame: mdf2}, true, false)
	frames, streamFrames, l := appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, now, protocol.Version1)
	require.Len(t, frames, 3)
	require.Empty(t, streamFrames)
	require.Equal(t, mdf1, frames[0].Frame)
	require.Equal(t, mdf2, frames[1].Frame)
	require.Equal(t, ping, frames[2].Frame)
	require.Equal(t, ping.Length(protocol.Version1)+mdf1.Length(protocol.Version1)+mdf2.Length(protocol.Version1), l)
}

func TestFramerStreamControlFramesSizing(t *testing.T) {
	f := newTestFramerWithSendCredit()
	fc := newStreamFlowController(4, f.connFlowController, 0, 0, 100, nil, nil)
	str := newStream(t.Context(), 4, noopAckStreamSender{}, fc, false)
	str.CancelWrite(7)
	str.CancelRead(64)
	f.AddStreamWithControlFrames(str)

	// Ordinary controls still wait at 25 bytes, even when the frame itself fits.
	now := monotime.Now()
	frames, n := f.AppendControlFrames(nil, 25, now, protocol.Version1)
	require.Empty(t, frames)
	require.Zero(t, n)

	// Either four-byte control leaves 25 bytes, so the other has to wait.
	first, n := f.AppendControlFrames(nil, 29, now, protocol.Version1)
	require.Len(t, first, 1)
	require.EqualValues(t, 4, n)
	next, n := f.AppendControlFrames(nil, 26, now, protocol.Version1)
	require.Len(t, next, 1)
	require.EqualValues(t, 4, n)
	require.ElementsMatch(t, []wire.Frame{
		&wire.ResetStreamFrame{StreamID: 4, ErrorCode: 7},
		&wire.StopSendingFrame{StreamID: 4, ErrorCode: 64},
	}, []wire.Frame{first[0].Frame, next[0].Frame})
	require.False(t, f.HasData())
}

func TestFramerStreamDataBlocked(t *testing.T) {
	t.Run("small STREAM frame", func(t *testing.T) {
		testFramerStreamDataBlocked(t, true)
	})

	t.Run("large STREAM frame", func(t *testing.T) {
		testFramerStreamDataBlocked(t, false)
	})
}

// If the stream becomes blocked on stream flow control, we attempt to pack the STREAM_DATA_BLOCKED
// into the same packet.
// However, there's the pathological case, where the STREAM frame and the STREAM_DATA_BLOCKED frame
// don't fit into the same packet. In that case, the STREAM_DATA_BLOCKED frame is queued and sent
// in the next packet with enough room.
func testFramerStreamDataBlocked(t *testing.T, fits bool) {
	const streamID protocol.StreamID = 5
	const maxSize protocol.ByteCount = 1000
	limit := protocol.ByteCount(6)
	if !fits {
		limit = 998
	}
	framer := newTestFramerWithSendCredit()
	queueBlockedStream(t, framer, streamID, limit, !fits)
	frames, streamFrames, l := appendFramerFrames(framer, nil, nil, maxSize, monotime.Now(), protocol.Version1)
	require.Len(t, streamFrames, 1)
	dataLen := streamFrames[0].Frame.DataLen()
	if fits {
		require.Len(t, frames, 1)
		require.Equal(t, &wire.StreamDataBlockedFrame{StreamID: streamID, MaximumStreamData: dataLen}, frames[0].Frame)
	} else {
		require.Equal(t, streamFrames[0].Frame.Length(protocol.Version1), l)
		require.Empty(t, frames)
		// No other control keeps this stream scheduled if the four-byte report can't fit.
		short, used := framer.AppendControlFrames(nil, 3, monotime.Now(), protocol.Version1)
		require.Empty(t, short)
		require.Zero(t, used)
		frames, streamFrames, l2 := appendFramerFrames(framer, nil, nil, maxSize, monotime.Now(), protocol.Version1)
		require.Greater(t, l+l2, maxSize)
		require.Empty(t, streamFrames)
		require.Len(t, frames, 1)
		require.Equal(t, &wire.StreamDataBlockedFrame{StreamID: streamID, MaximumStreamData: dataLen}, frames[0].Frame)
	}
}

func TestFramerFINAtZeroSendCredit(t *testing.T) {
	const streamID protocol.StreamID = 4
	conn := newConnectionFlowController(0, 0, nil, nil, nil)
	fr := newFramer(conn, nil)
	fc := newStreamFlowController(streamID, conn, 0, 0, 0, nil, nil)
	sender := NewMockStreamSender(gomock.NewController(t))
	str := newSendStream(context.Background(), streamID, sender, fc, false)
	sender.EXPECT().onHasStreamData(streamID, str).Do(func(id protocol.StreamID, str *SendStream) {
		fr.AddActiveStream(id, str)
	})
	require.NoError(t, str.Close())

	checkFIN := func() ackhandler.StreamFrame {
		t.Helper()
		frames, streams, _ := appendFramerFrames(fr, nil, nil, 1200, monotime.Now(), protocol.Version1)
		require.Empty(t, frames)
		require.Len(t, streams, 1)
		require.True(t, streams[0].Frame.Fin)
		require.Empty(t, streams[0].Frame.Data)
		return streams[0]
	}
	fin := checkFIN()
	sender.EXPECT().onHasStreamRetransmission(streamID, str).Do(func(id protocol.StreamID, str *SendStream) {
		fr.AddStreamWithRetransmission(id, str)
	})
	fin.Handler.OnLost(fin.Frame)
	checkFIN()
}

func TestFramerReportsZeroSendCredit(t *testing.T) {
	const streamID protocol.StreamID = 4
	connectionBlockedAtZero := ackhandler.Frame{Frame: &wire.DataBlockedFrame{MaximumData: 0}}
	streamBlockedAtZero := ackhandler.Frame{Frame: &wire.StreamDataBlockedFrame{StreamID: streamID, MaximumStreamData: 0}}
	for _, tc := range []struct {
		name                           string
		connectionCredit, streamCredit protocol.ByteCount
		want                           []ackhandler.Frame
	}{
		{"connection", 0, 32, []ackhandler.Frame{connectionBlockedAtZero}},
		{"stream", 32, 0, []ackhandler.Frame{streamBlockedAtZero}},
		{"both", 0, 0, []ackhandler.Frame{streamBlockedAtZero, connectionBlockedAtZero}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := newConnectionFlowController(0, 0, nil, nil, nil)
			conn.UpdateSendWindow(tc.connectionCredit)
			fr := newFramer(conn, nil)
			appendFrames := func() ([]ackhandler.Frame, []ackhandler.StreamFrame) {
				frames, streams, _ := appendFramerFrames(fr, nil, nil, 1200, monotime.Now(), protocol.Version1)
				return frames, streams
			}
			sender := NewMockStreamSender(gomock.NewController(t))
			registerActiveStream := func(id protocol.StreamID, str *SendStream) {
				fr.AddActiveStream(id, str)
			}
			writeNewStream := func() *SendStream {
				t.Helper()
				fc := newStreamFlowController(streamID, conn, 0, 0, tc.streamCredit, nil, nil)
				str := newSendStream(context.Background(), streamID, sender, fc, false)
				sender.EXPECT().onHasStreamData(streamID, str).Do(registerActiveStream)
				n, err := str.Write([]byte("abc"))
				require.NoError(t, err)
				require.Equal(t, 3, n)
				return str
			}

			frames, payload := appendFrames()
			require.Empty(t, frames)
			require.Empty(t, payload)

			str := writeNewStream()
			frames, payload = appendFrames()
			require.Empty(t, payload)
			requireBlockedFrames(t, tc.want, frames)
			frames, payload = appendFrames()
			require.Empty(t, frames)
			require.Empty(t, payload)

			var nextBlocked []ackhandler.Frame
			if tc.streamCredit == 0 {
				// MAX_STREAM_DATA makes the pending stream eligible for scheduling again.
				sender.EXPECT().onHasStreamData(streamID, str).Do(registerActiveStream)
				str.updateSendWindow(2)
				nextBlocked = append(nextBlocked, ackhandler.Frame{Frame: &wire.StreamDataBlockedFrame{StreamID: streamID, MaximumStreamData: 2}})
			}
			if tc.connectionCredit == 0 {
				require.True(t, conn.UpdateSendWindow(2))
				nextBlocked = append(nextBlocked, ackhandler.Frame{Frame: &wire.DataBlockedFrame{MaximumData: 2}})
			}
			frames, payload = appendFrames()
			require.Len(t, payload, 1)
			require.Equal(t, []byte("ab"), payload[0].Frame.Data)
			requireBlockedFrames(t, nextBlocked, frames)
			frames, payload = appendFrames()
			require.Empty(t, frames)
			require.Empty(t, payload)

			fr.Handle0RTTRejection()
			conn.Reset()
			conn.UpdateSendWindow(tc.connectionCredit)
			writeNewStream()
			frames, payload = appendFrames()
			require.Empty(t, payload)
			requireBlockedFrames(t, tc.want, frames)
		})
	}
}

func TestFramerDataBlocked(t *testing.T) {
	t.Run("small STREAM frame", func(t *testing.T) {
		testFramerDataBlocked(t, true)
	})

	t.Run("large STREAM frame", func(t *testing.T) {
		testFramerDataBlocked(t, false)
	})
}

// If the stream becomes blocked on connection flow control, we attempt to pack the
// DATA_BLOCKED frame into the same packet.
// However, there's the pathological case, where the STREAM frame and the DATA_BLOCKED frame
// don't fit into the same packet. In that case, the DATA_BLOCKED frame is queued and sent
// in the next packet.
func testFramerDataBlocked(t *testing.T, fits bool) {
	const streamID = 5
	const offset = 100

	fc := newConnectionFlowController(0, 0, nil, nil, nil)
	fc.UpdateSendWindow(offset)
	require.True(t, fc.TryAddBytesSent(offset))

	str := newLiveMockStreamFrameGetter(gomock.NewController(t))
	str.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	framer := newFramer(fc, nil)
	framer.AddActiveStream(streamID, str)

	str.EXPECT().popStreamFrame(gomock.Any(), gomock.Any()).DoAndReturn(
		func(size protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame, bool) {
			data := []byte("foobar")
			if !fits {
				// Leave 2 bytes in the packet.
				// This is not enough to fit in the DATA_BLOCKED frame.
				data = make([]byte, size-2)
			}
			f := &wire.StreamFrame{StreamID: streamID, DataLenPresent: true, Data: data}
			return ackhandler.StreamFrame{Frame: f}, nil, false
		},
	)

	const maxSize protocol.ByteCount = 1000
	frames, streamFrames, l := appendFramerFrames(framer, nil, nil, maxSize, monotime.Now(), protocol.Version1)
	require.Len(t, streamFrames, 1)
	if fits {
		require.Len(t, frames, 1)
		require.Equal(t, &wire.DataBlockedFrame{MaximumData: offset}, frames[0].Frame)
	} else {
		require.Equal(t, streamFrames[0].Frame.Length(protocol.Version1), l)
		require.Empty(t, frames)
		frames, streamFrames, l2 := appendFramerFrames(framer, nil, nil, maxSize, monotime.Now(), protocol.Version1)
		require.Greater(t, l+l2, maxSize)
		require.Empty(t, streamFrames)
		require.Len(t, frames, 1)
		require.Equal(t, &wire.DataBlockedFrame{MaximumData: offset}, frames[0].Frame)
	}
}

func TestFramerDetectsFrameDoS(t *testing.T) {
	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	for i := range maxControlFrames - 1 {
		framer.QueueControlFrame(&wire.PingFrame{})
		framer.QueueControlFrame(&wire.PingFrame{})
		require.False(t, framer.QueuedTooManyControlFrames())
		frames, _, _ := appendFramerFrames(framer, []ackhandler.Frame{}, nil, 1, monotime.Now(), protocol.Version1)
		require.Len(t, frames, 1)
		require.Len(t, framer.controlFrames, i+1)
	}
	framer.QueueControlFrame(&wire.PingFrame{})
	require.False(t, framer.QueuedTooManyControlFrames())
	require.Len(t, framer.controlFrames, maxControlFrames)
	framer.QueueControlFrame(&wire.PingFrame{})
	require.True(t, framer.QueuedTooManyControlFrames())
	require.Len(t, framer.controlFrames, maxControlFrames)
}

func TestFramerDetectsFramePathResponseDoS(t *testing.T) {
	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	var pathResponses []*wire.PathResponseFrame
	for range 2 * maxPathResponses {
		var f wire.PathResponseFrame
		binary.BigEndian.PutUint64(f.Data[:], rand.Uint64())
		pathResponses = append(pathResponses, &f)
		framer.QueueControlFrame(&f)
	}
	for i := range maxPathResponses {
		require.True(t, framer.HasData())
		frames, _, length := appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
		require.Len(t, frames, 1)
		require.Equal(t, pathResponses[i], frames[0].Frame)
		require.Equal(t, pathResponses[i].Length(protocol.Version1), length)
	}
	require.False(t, framer.HasData())
	frames, _, length := appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Empty(t, frames)
	require.Zero(t, length)
}

func TestFramerPacksSinglePathResponsePerPacket(t *testing.T) {
	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	f1 := &wire.PathResponseFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}
	f2 := &wire.PathResponseFrame{Data: [8]byte{2, 3, 4, 5, 6, 7, 8, 9}}
	cf1 := &wire.DataBlockedFrame{MaximumData: 1337}
	cf2 := &wire.HandshakeDoneFrame{}
	framer.QueueControlFrame(f1)
	framer.QueueControlFrame(f2)
	framer.QueueControlFrame(cf1)
	framer.QueueControlFrame(cf2)
	// the first packet should contain a single PATH_RESPONSE frame, but all the other control frames
	frames, _, _ := appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 3)
	require.Equal(t, f1, frames[0].Frame)
	require.Contains(t, []wire.Frame{frames[1].Frame, frames[2].Frame}, cf1)
	require.Contains(t, []wire.Frame{frames[1].Frame, frames[2].Frame}, cf2)
	// the second packet should contain the other PATH_RESPONSE frame
	require.True(t, framer.HasData())
	frames, _, _ = appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, f2, frames[0].Frame)
	require.False(t, framer.HasData())
}

func TestFramerAppendStreamFrames(t *testing.T) {
	const (
		str1ID = protocol.StreamID(42)
		str2ID = protocol.StreamID(43)
	)
	f1 := &wire.StreamFrame{StreamID: str1ID, Data: []byte("foo"), DataLenPresent: true}
	f2 := &wire.StreamFrame{StreamID: str2ID, Data: []byte("bar"), DataLenPresent: true}
	totalLen := f1.Length(protocol.Version1) + f2.Length(protocol.Version1)

	framer := newTestFramerWithSendCredit()
	require.False(t, framer.HasData())
	// no frames added yet
	controlFrames, fs, length := appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Empty(t, controlFrames)
	require.Empty(t, fs)
	require.Zero(t, length)

	// add two streams
	mockCtrl := gomock.NewController(t)
	str1 := newLiveMockStreamFrameGetter(mockCtrl)
	str1.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	str1.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{Frame: f1}, nil, true)
	str2 := newLiveMockStreamFrameGetter(mockCtrl)
	str2.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	str2.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{Frame: f2}, nil, false)
	framer.AddActiveStream(str1ID, str1)
	framer.AddActiveStream(str1ID, str1) // duplicate calls are ok (they're no-ops)
	framer.AddActiveStream(str2ID, str2)
	require.True(t, framer.HasData())

	// Even though the first stream claimed to have more data,
	// we only dequeue a single STREAM frame per call of AppendStreamFrames.
	f0 := ackhandler.StreamFrame{Frame: &wire.StreamFrame{StreamID: 9999}}
	controlFrames, fs, length = appendFramerFrames(framer, []ackhandler.Frame{}, []ackhandler.StreamFrame{f0}, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Empty(t, controlFrames)
	require.Len(t, fs, 3)
	require.Equal(t, f0, fs[0])
	require.Equal(t, str1ID, fs[1].Frame.StreamID)
	require.Equal(t, []byte("foo"), fs[1].Frame.Data)
	// since two STREAM frames are sent, the DataLenPresent flag is set on the first frame
	require.True(t, fs[1].Frame.DataLenPresent)
	require.Equal(t, str2ID, fs[2].Frame.StreamID)
	require.Equal(t, []byte("bar"), fs[2].Frame.Data)
	// the last frame doesn't have the DataLenPresent flag set
	require.False(t, fs[2].Frame.DataLenPresent)
	require.Equal(t, fs[1].Frame.Length(protocol.Version1)+fs[2].Frame.Length(protocol.Version1), length)
	require.Less(t, length, totalLen) // unsetting DataLenPresent on the last frame reduces the length
	require.True(t, framer.HasData()) // the stream claimed to have more data...

	// ... but it actually doesn't
	str1.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{}, nil, false)
	_, fs, length = appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Empty(t, fs)
	require.Zero(t, length)
	require.False(t, framer.HasData())
}

func TestFramerPrioritizesStreamRetransmissions(t *testing.T) {
	const (
		newDataStreamID       = protocol.StreamID(1)
		firstRetransStreamID  = protocol.StreamID(4)
		secondRetransStreamID = protocol.StreamID(8)
	)
	newDataStr := newLiveMockStreamFrameGetter(gomock.NewController(t))
	newDataStr.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	str1 := newLiveMockStreamFrameGetter(gomock.NewController(t))
	str1.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	str2 := newLiveMockStreamFrameGetter(gomock.NewController(t))
	str2.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	firstRetransmission := &wire.StreamFrame{StreamID: firstRetransStreamID, Data: []byte("first"), DataLenPresent: true}
	secondRetransmission := &wire.StreamFrame{StreamID: secondRetransStreamID, Data: []byte("second"), DataLenPresent: true}
	thirdRetransmission := &wire.StreamFrame{StreamID: secondRetransStreamID, Offset: 6, Data: []byte("third"), DataLenPresent: true}
	newData := &wire.StreamFrame{StreamID: newDataStreamID, Data: []byte("new"), DataLenPresent: true}

	str1.EXPECT().popRetransmissionFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{Frame: firstRetransmission}, false)
	str2.EXPECT().popRetransmissionFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{Frame: secondRetransmission}, true)
	str2.EXPECT().popRetransmissionFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{Frame: thirdRetransmission}, false)
	newDataStr.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{Frame: newData}, nil, false)

	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	require.False(t, framer.HasData())
	framer.AddStreamWithRetransmission(secondRetransStreamID, str2)
	require.True(t, framer.HasData())
	framer.AddStreamWithRetransmission(secondRetransStreamID, str2) // duplicate calls are no-ops
	framer.AddActiveStream(newDataStreamID, newDataStr)
	framer.AddStreamWithRetransmission(firstRetransStreamID, str1)

	_, fs, _ := appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Len(t, fs, 4)
	require.Equal(t,
		[]protocol.StreamID{secondRetransStreamID, secondRetransStreamID, firstRetransStreamID, newDataStreamID},
		[]protocol.StreamID{fs[0].Frame.StreamID, fs[1].Frame.StreamID, fs[2].Frame.StreamID, fs[3].Frame.StreamID},
	)
	require.False(t, framer.HasData())
}

func TestFramerSplitsStreamRetransmissions(t *testing.T) {
	const (
		firstStreamID  = protocol.StreamID(4)
		secondStreamID = protocol.StreamID(8)
		maxLen         = protocol.ByteCount(1000)
	)
	str1 := newLiveMockStreamFrameGetter(gomock.NewController(t))
	str1.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	str2 := newLiveMockStreamFrameGetter(gomock.NewController(t))
	str2.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	data1 := bytes.Repeat([]byte{1}, 500)
	data2 := bytes.Repeat([]byte{2}, 1000)
	retransmit1 := &wire.StreamFrame{StreamID: firstStreamID, Data: data1, DataLenPresent: true}
	retransmit2 := &wire.StreamFrame{StreamID: secondStreamID, Data: data2, DataLenPresent: true}

	str1.EXPECT().popRetransmissionFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{Frame: retransmit1}, false)
	str2.EXPECT().popRetransmissionFrame(gomock.Any(), protocol.Version1).DoAndReturn(func(maxSize protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, bool) {
		f, split := retransmit2.MaybeSplitOffFrame(maxSize, v)
		require.True(t, split)
		return ackhandler.StreamFrame{Frame: f}, true
	})
	str2.EXPECT().popRetransmissionFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{Frame: retransmit2}, false)

	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	framer.AddStreamWithRetransmission(firstStreamID, str1)
	framer.AddStreamWithRetransmission(secondStreamID, str2)

	_, fs, length := appendFramerFrames(framer, nil, nil, maxLen, monotime.Now(), protocol.Version1)
	require.Equal(t, maxLen, length)
	require.Len(t, fs, 2)
	require.Equal(t, firstStreamID, fs[0].Frame.StreamID)
	require.Len(t, fs[0].Frame.Data, len(data1))
	require.Equal(t, secondStreamID, fs[1].Frame.StreamID)
	require.Equal(t, protocol.ByteCount(0), fs[1].Frame.Offset)
	firstPartLen := len(fs[1].Frame.Data)
	require.Less(t, firstPartLen, len(data2))
	require.True(t, framer.HasData())

	_, fs, _ = appendFramerFrames(framer, nil, nil, maxLen, monotime.Now(), protocol.Version1)
	require.Len(t, fs, 1)
	require.Equal(t, secondStreamID, fs[0].Frame.StreamID)
	require.Equal(t, protocol.ByteCount(firstPartLen), fs[0].Frame.Offset)
	require.Len(t, fs[0].Frame.Data, len(data2)-firstPartLen)
	require.False(t, framer.HasData())
}

// newMockPriorityStream creates a mock stream that produces packet-sized frames at the given priority
func newMockPriorityStream(t *testing.T, id protocol.StreamID, urgency int8, incremental bool, numFrames int) *MockStreamFrameGetter {
	t.Helper()

	str := newLiveMockStreamFrameGetter(gomock.NewController(t))
	str.EXPECT().priority().Return(urgency, incremental, uint32(0)).AnyTimes()
	remaining := numFrames
	str.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).DoAndReturn(
		func(_ protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame, bool) {
			frame := &wire.StreamFrame{StreamID: id, DataLenPresent: true}
			frame.Data = make([]byte, frame.MaxDataLen(protocol.MinStreamFrameSize, v))
			remaining--
			return ackhandler.StreamFrame{Frame: frame}, nil, remaining > 0
		},
	).Times(numFrames)
	return str
}

// appendPriorityPackets appends one STREAM frame per packet and returns their stream IDs.
func appendPriorityPackets(t *testing.T, framer *framer, numPackets int) []protocol.StreamID {
	t.Helper()

	ids := make([]protocol.StreamID, 0, numPackets)
	for range numPackets {
		_, frames, _ := appendFramerFrames(framer, nil, nil, protocol.MinStreamFrameSize, monotime.Now(), protocol.Version1)
		require.Len(t, frames, 1)
		ids = append(ids, frames[0].Frame.StreamID)
	}
	return ids
}

func TestFramerSchedulesIncrementalStreams(t *testing.T) {
	framer := newTestFramerWithSendCredit()
	framer.AddActiveStream(8, newMockPriorityStream(t, 8, 0, true, 3))
	framer.AddActiveStream(0, newMockPriorityStream(t, 0, 1, true, 1))
	framer.AddActiveStream(4, newMockPriorityStream(t, 4, 0, true, 2))

	require.Equal(t,
		[]protocol.StreamID{8, 4, 8, 4, 8, 0},
		appendPriorityPackets(t, framer, 6),
	)
	require.False(t, framer.HasData())
}

func TestFramerSchedulesNonIncrementalStreams(t *testing.T) {
	framer := newTestFramerWithSendCredit()
	framer.AddActiveStream(8, newMockPriorityStream(t, 8, 0, false, 2))
	framer.AddActiveStream(0, newMockPriorityStream(t, 0, 1, false, 1))
	framer.AddActiveStream(4, newMockPriorityStream(t, 4, 0, false, 3))

	require.Equal(t,
		[]protocol.StreamID{4, 4, 4, 8, 8, 0},
		appendPriorityPackets(t, framer, 6),
	)
	require.False(t, framer.HasData())
}

func TestFramerSchedulesReprioritizedStream(t *testing.T) {
	const updatedStreamID = protocol.StreamID(8)
	framer := newTestFramerWithSendCredit()
	framer.AddActiveStream(4, newMockPriorityStream(t, 4, 1, true, 1))
	framer.AddActiveStream(12, newMockPriorityStream(t, 12, 2, true, 1))

	// stream 8 starts at urgency 0 with enough data for two packets
	updatedStr := newLiveMockStreamFrameGetter(gomock.NewController(t))
	gomock.InOrder(
		updatedStr.EXPECT().priority().Return(0, true, 0).Times(2),
		updatedStr.EXPECT().priority().Return(2, false, 1).Times(3),
	)
	remaining := 2
	updatedStr.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).DoAndReturn(
		func(_ protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame, bool) {
			frame := &wire.StreamFrame{StreamID: updatedStreamID, DataLenPresent: true}
			frame.Data = make([]byte, frame.MaxDataLen(protocol.MinStreamFrameSize, v))
			remaining--
			return ackhandler.StreamFrame{Frame: frame}, nil, remaining > 0
		},
	).Times(2)
	framer.AddActiveStream(updatedStreamID, updatedStr)

	// the first packet contains stream 8 and leaves it queued at urgency 0
	ids := appendPriorityPackets(t, framer, 1)
	// lower stream 8 to urgency 2 and make it non-incremental, leaving its old queue entry stale
	framer.UpdateStreamPriority(updatedStreamID)
	ids = append(ids, appendPriorityPackets(t, framer, 3)...)

	// the stale entry is skipped, so stream 4 runs next; without the update, stream 8 would run next
	// at urgency 2, incremental stream 12 is scheduled before non-incremental stream 8
	require.Equal(t, []protocol.StreamID{8, 4, 12, 8}, ids)
	require.False(t, framer.HasData())
}

func TestFramerAlternatesIncrementalAndNonIncrementalStreams(t *testing.T) {
	framer := newTestFramerWithSendCredit()
	framer.AddActiveStream(8, newMockPriorityStream(t, 8, 0, true, 2))
	framer.AddActiveStream(4, newMockPriorityStream(t, 4, 0, false, 3))
	framer.AddActiveStream(12, newMockPriorityStream(t, 12, 0, true, 1))

	// incremental streams 8 and 12 round-robin while stream 4 gets every non-incremental turn
	require.Equal(t,
		[]protocol.StreamID{8, 4, 12, 4, 8, 4},
		appendPriorityPackets(t, framer, 6),
	)
	require.False(t, framer.HasData())
}

func TestFramerRequeuesRetransmissionAfterPriorityChange(t *testing.T) {
	const streamID = protocol.StreamID(4)
	urgency := int8(3)
	str := newLiveMockStreamFrameGetter(gomock.NewController(t))
	str.EXPECT().priority().DoAndReturn(func() (int8, bool, uint32) {
		return urgency, true, 0
	}).AnyTimes()
	str.EXPECT().popRetransmissionFrame(gomock.Any(), protocol.Version1).Return(
		ackhandler.StreamFrame{Frame: &wire.StreamFrame{StreamID: streamID}}, false,
	)

	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	framer.AddStreamWithRetransmission(streamID, str)
	urgency = 2
	_, frames, _ := appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Empty(t, frames)
	require.True(t, framer.HasData())

	_, frames, _ = appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, streamID, frames[0].Frame.StreamID)
	require.False(t, framer.HasData())
}

func TestFramerUpdatesStreamRetransmissionPriority(t *testing.T) {
	const (
		updatedStreamID = protocol.StreamID(4)
		otherStreamID   = protocol.StreamID(8)
	)
	urgency := int8(0)
	updatedStr := newLiveMockStreamFrameGetter(gomock.NewController(t))
	updatedStr.EXPECT().priority().DoAndReturn(func() (int8, bool, uint32) {
		return urgency, true, 0
	}).AnyTimes()
	otherStr := newLiveMockStreamFrameGetter(gomock.NewController(t))
	otherStr.EXPECT().priority().Return(int8(1), true, uint32(0)).AnyTimes()
	updatedStr.EXPECT().popRetransmissionFrame(gomock.Any(), protocol.Version1).Return(
		ackhandler.StreamFrame{Frame: &wire.StreamFrame{StreamID: updatedStreamID}}, false,
	)
	otherStr.EXPECT().popRetransmissionFrame(gomock.Any(), protocol.Version1).Return(
		ackhandler.StreamFrame{Frame: &wire.StreamFrame{StreamID: otherStreamID}}, false,
	)

	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	framer.AddStreamWithRetransmission(updatedStreamID, updatedStr)
	framer.AddStreamWithRetransmission(otherStreamID, otherStr)
	urgency = 2
	_, frames, _ := appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 2)
	require.Equal(t, otherStreamID, frames[0].Frame.StreamID)
	require.Equal(t, updatedStreamID, frames[1].Frame.StreamID)
}

func TestFramerCompactsStaleQueueEntries(t *testing.T) {
	t.Run("priority updates, re-adds, and removals", func(t *testing.T) {
		const id = protocol.StreamID(4)
		framer := newTestFramerWithSendCredit()
		str := newLiveMockStreamFrameGetter(gomock.NewController(t))
		var generation uint32
		str.EXPECT().priority().DoAndReturn(func() (int8, bool, uint32) {
			return defaultUrgency, generation%2 == 0, generation
		}).AnyTimes()
		str.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(
			ackhandler.StreamFrame{Frame: &wire.StreamFrame{StreamID: id}}, nil, false,
		).AnyTimes()
		assertBoundedAndDrain := func() {
			t.Helper()
			maxPerQueue := 2*len(framer.activeStreams) + 1
			incLen := framer.incrementalStreams[defaultUrgency].Len()
			nonIncLen := framer.nonIncrementalStreams[defaultUrgency].Len()
			require.LessOrEqual(t, incLen, maxPerQueue)
			require.LessOrEqual(t, nonIncLen, maxPerQueue)
			require.Equal(t, incLen+nonIncLen, framer.streamQueued)

			_, frames, _ := framer.AppendStreamFrames(nil, nil, protocol.MaxByteCount, protocol.Version1)
			require.Len(t, frames, 1)
			require.Equal(t, id, frames[0].Frame.StreamID)
			require.Zero(t, framer.streamQueued)
			require.False(t, framer.HasData(), "draining all active streams must clear HasData")
		}
		framer.AddActiveStream(id, str)

		// leave stale entries in both queues, ending with a non-incremental entry
		for range 1001 {
			generation++
			framer.UpdateStreamPriority(id)
		}
		assertBoundedAndDrain()

		// re-adding a stream with a new priority leaves its old entry behind
		for range 1000 {
			generation++
			framer.AddActiveStream(id, str)
		}
		assertBoundedAndDrain()

		// completed streams leave their entries behind
		for i := protocol.StreamID(8); i < 800; i += 4 {
			framer.AddActiveStream(i, str)
			framer.RemoveActiveStream(i)
		}
		framer.AddActiveStream(id, str)
		assertBoundedAndDrain()
	})

	t.Run("preserves live entries and exact streamQueued in compacted queue", func(t *testing.T) {
		for _, incremental := range []bool{true, false} {
			name := "non-incremental"
			if incremental {
				name = "incremental"
			}
			t.Run(name, func(t *testing.T) {
				const liveID = protocol.StreamID(4)
				const triggerID = protocol.StreamID(8)
				framer := newTestFramerWithSendCredit()
				ctrl := gomock.NewController(t)

				liveStr := newLiveMockStreamFrameGetter(ctrl)
				liveStr.EXPECT().priority().Return(defaultUrgency, incremental, uint32(0)).AnyTimes()
				liveStr.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).DoAndReturn(
					func(_ protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame, bool) {
						f := &wire.StreamFrame{StreamID: liveID, DataLenPresent: true}
						f.Data = make([]byte, f.MaxDataLen(protocol.MinStreamFrameSize, v))
						return ackhandler.StreamFrame{Frame: f}, nil, false
					},
				)
				framer.AddActiveStream(liveID, liveStr)

				// Churn stale entries in the exact same urgency queue while liveID remains queued.
				// Use an even number of iterations so the queue holds 3 entries (> 2*len(activeStreams))
				// right before triggerID is added, guaranteeing compaction runs with liveID in the queue.
				churnStr := newLiveMockStreamFrameGetter(ctrl)
				churnStr.EXPECT().priority().Return(defaultUrgency, incremental, uint32(0)).AnyTimes()
				for i := protocol.StreamID(12); i < 84; i += 4 {
					framer.AddActiveStream(i, churnStr)
					framer.RemoveActiveStream(i)
				}

				triggerStr := newLiveMockStreamFrameGetter(ctrl)
				triggerStr.EXPECT().priority().Return(defaultUrgency, incremental, uint32(0)).AnyTimes()
				triggerStr.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(
					ackhandler.StreamFrame{Frame: &wire.StreamFrame{StreamID: triggerID}}, nil, false,
				)
				framer.AddActiveStream(triggerID, triggerStr)

				var qLen int
				if incremental {
					qLen = framer.incrementalStreams[defaultUrgency].Len()
				} else {
					qLen = framer.nonIncrementalStreams[defaultUrgency].Len()
				}
				// Compaction must retain liveID and add triggerID (2 live entries), never clearing liveID.
				require.Equal(t, 2, qLen)
				require.Equal(t, 2, framer.streamQueued)
				require.True(t, framer.HasData())

				// Drain one stream at a time to verify HasData stays true while the second live stream remains.
				_, frames, _ := framer.AppendStreamFrames(nil, nil, protocol.MinStreamFrameSize, protocol.Version1)
				require.Len(t, frames, 1)
				require.Equal(t, liveID, frames[0].Frame.StreamID)
				require.Equal(t, 1, framer.streamQueued)
				require.True(t, framer.HasData())

				_, frames, _ = framer.AppendStreamFrames(nil, nil, protocol.MinStreamFrameSize, protocol.Version1)
				require.Len(t, frames, 1)
				require.Equal(t, triggerID, frames[0].Frame.StreamID)
				require.Zero(t, framer.streamQueued)
				require.False(t, framer.HasData())
			})
		}
	})

	t.Run("higher-urgency stream saturates packets while lower-urgency queue churns", func(t *testing.T) {
		const highID = protocol.StreamID(0)
		framer := newTestFramerWithSendCredit()
		ctrl := gomock.NewController(t)

		highStr := newLiveMockStreamFrameGetter(ctrl)
		highStr.EXPECT().priority().Return(int8(0), false, uint32(0)).AnyTimes()
		highStr.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).DoAndReturn(
			func(maxLen protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame, bool) {
				f := &wire.StreamFrame{StreamID: highID, DataLenPresent: true}
				f.Data = make([]byte, f.MaxDataLen(protocol.MinStreamFrameSize, v))
				return ackhandler.StreamFrame{Frame: f}, nil, true
			},
		).AnyTimes()
		framer.AddActiveStream(highID, highStr)

		for _, incremental := range []bool{true, false} {
			lowStr := newLiveMockStreamFrameGetter(ctrl)
			var gen uint32
			lowStr.EXPECT().priority().DoAndReturn(func() (int8, bool, uint32) {
				return 7, incremental, gen
			}).AnyTimes()

			for i := protocol.StreamID(4); i < 400; i += 4 {
				gen++
				framer.AddActiveStream(i, lowStr)
				// Fill a packet from the high-urgency stream so urgency 7 is never popped.
				_, frames, _ := framer.AppendStreamFrames(nil, nil, protocol.MinStreamFrameSize, protocol.Version1)
				require.Len(t, frames, 1)
				require.Equal(t, highID, frames[0].Frame.StreamID)
				framer.RemoveActiveStream(i)
			}

			if incremental {
				require.LessOrEqual(t, framer.incrementalStreams[7].Len(), 2*len(framer.activeStreams)+1)
			} else {
				require.LessOrEqual(t, framer.nonIncrementalStreams[7].Len(), 2*len(framer.activeStreams)+1)
			}
		}

		// Removing the saturating stream and draining must leave HasData false.
		framer.RemoveActiveStream(highID)
		_, frames, _ := framer.AppendStreamFrames(nil, nil, protocol.MaxByteCount, protocol.Version1)
		require.Empty(t, frames)
		require.Zero(t, framer.streamQueued)
		require.False(t, framer.HasData())
	})
}

func TestFramerRemoveActiveStream(t *testing.T) {
	t.Run("incremental", func(t *testing.T) {
		testFramerRemoveActiveStream(t, true)
	})
	t.Run("non-incremental", func(t *testing.T) {
		testFramerRemoveActiveStream(t, false)
	})
}

// testFramerRemoveActiveStream verifies that queued data is discarded when a stream is removed.
func testFramerRemoveActiveStream(t *testing.T, incremental bool) {
	const id = protocol.StreamID(42)
	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	require.False(t, framer.HasData())
	str := newLiveMockStreamFrameGetter(gomock.NewController(t))
	str.EXPECT().priority().Return(defaultUrgency, incremental, uint32(0)).AnyTimes()
	framer.AddActiveStream(id, str)
	framer.AddStreamWithRetransmission(id, str)
	require.True(t, framer.HasData())
	framer.RemoveActiveStream(id) // no calls will be issued to the mock stream
	// we can't assert on framer.HasData here, since it's not removed from the scheduling queue
	_, frames, _ := appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Empty(t, frames)
	require.False(t, framer.HasData())
}

func TestFramerMinStreamFrameSize(t *testing.T) {
	const id = protocol.StreamID(42)
	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	str := newLiveMockStreamFrameGetter(gomock.NewController(t))
	str.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	framer.AddActiveStream(id, str)

	require.True(t, framer.HasData())
	// don't pop frames smaller than the minimum STREAM frame size
	_, frames, _ := appendFramerFrames(framer, nil, nil, protocol.MinStreamFrameSize-1, monotime.Now(), protocol.Version1)
	require.Empty(t, frames)

	// pop frames of the minimum size
	str.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).DoAndReturn(
		func(size protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame, bool) {
			f := &wire.StreamFrame{StreamID: id, DataLenPresent: true}
			f.Data = make([]byte, f.MaxDataLen(protocol.MinStreamFrameSize, v))
			return ackhandler.StreamFrame{Frame: f}, nil, false
		},
	)
	_, frames, _ = appendFramerFrames(framer, nil, nil, protocol.MinStreamFrameSize, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 1)
	// unsetting DataLenPresent on the last frame reduced the size slightly beyond the minimum size
	require.Equal(t, protocol.MinStreamFrameSize-2, frames[0].Frame.Length(protocol.Version1))
}

func TestFramerMinStreamFrameSizeMultipleStreamFrames(t *testing.T) {
	const id = protocol.StreamID(42)
	framer := newTestFramerWithSendCredit()
	str := newLiveMockStreamFrameGetter(gomock.NewController(t))
	str.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	framer.AddActiveStream(id, str)

	// pop a frame such that the remaining size is one byte less than the minimum STREAM frame size
	f := &wire.StreamFrame{
		StreamID:       id,
		Data:           bytes.Repeat([]byte("f"), int(500-protocol.MinStreamFrameSize)),
		DataLenPresent: true,
	}
	str.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{Frame: f}, nil, false)
	framer.AddActiveStream(id, str)
	_, fs, length := appendFramerFrames(framer, nil, nil, 500, monotime.Now(), protocol.Version1)
	require.Len(t, fs, 1)
	require.Equal(t, f, fs[0].Frame)
	require.Equal(t, f.Length(protocol.Version1), length)
}

func TestFramerFillPacketOneStream(t *testing.T) {
	const id = protocol.StreamID(42)
	str := newLiveMockStreamFrameGetter(gomock.NewController(t))
	str.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	framer := newTestFramerWithSendCredit()

	for i := protocol.MinStreamFrameSize; i < 2000; i++ {
		str.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).DoAndReturn(
			func(size protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame, bool) {
				f := &wire.StreamFrame{
					StreamID:       id,
					DataLenPresent: true,
				}
				f.Data = make([]byte, f.MaxDataLen(size, v))
				require.Equal(t, size, f.Length(protocol.Version1))
				return ackhandler.StreamFrame{Frame: f}, nil, false
			},
		)
		framer.AddActiveStream(id, str)
		_, frames, _ := appendFramerFrames(framer, nil, nil, i, monotime.Now(), protocol.Version1)
		require.Len(t, frames, 1)
		require.False(t, frames[0].Frame.DataLenPresent)
		// make sure the entire space was filled up
		require.Equal(t, i, frames[0].Frame.Length(protocol.Version1))
	}
}

func TestFramerFillPacketMultipleStreams(t *testing.T) {
	const (
		id1 = protocol.StreamID(1000)
		id2 = protocol.StreamID(11)
	)
	mockCtrl := gomock.NewController(t)
	str1 := newLiveMockStreamFrameGetter(mockCtrl)
	str1.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	str2 := newLiveMockStreamFrameGetter(mockCtrl)
	str2.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	framer := newTestFramerWithSendCredit()

	for i := 2 * protocol.MinStreamFrameSize; i < 2000; i++ {
		str1.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).DoAndReturn(
			func(size protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame, bool) {
				f := &wire.StreamFrame{StreamID: id1, DataLenPresent: true}
				f.Data = make([]byte, f.MaxDataLen(protocol.MinStreamFrameSize, v))
				return ackhandler.StreamFrame{Frame: f}, nil, false
			},
		)
		str2.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).DoAndReturn(
			func(size protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame, bool) {
				f := &wire.StreamFrame{StreamID: id2, DataLenPresent: true}
				f.Data = make([]byte, f.MaxDataLen(size, v))
				require.Equal(t, size, f.Length(protocol.Version1))
				return ackhandler.StreamFrame{Frame: f}, nil, false
			},
		)
		framer.AddActiveStream(id1, str1)
		framer.AddActiveStream(id2, str2)
		_, frames, _ := appendFramerFrames(framer, nil, nil, i, monotime.Now(), protocol.Version1)
		require.Len(t, frames, 2)
		require.True(t, frames[0].Frame.DataLenPresent)
		require.False(t, frames[1].Frame.DataLenPresent)
		require.Equal(t, i, frames[0].Frame.Length(protocol.Version1)+frames[1].Frame.Length(protocol.Version1))
	}
}

func TestFramer0RTTRejection(t *testing.T) {
	ncid := &wire.NewConnectionIDFrame{
		SequenceNumber: 10,
		ConnectionID:   protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef}),
	}
	ping := &wire.PingFrame{}
	pc := &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 6, 7, 8}}

	framer := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	framer.QueueControlFrame(ncid)
	framer.QueueControlFrame(&wire.DataBlockedFrame{MaximumData: 1337})
	framer.QueueControlFrame(&wire.StreamDataBlockedFrame{StreamID: 42, MaximumStreamData: 1337})
	framer.QueueControlFrame(ping)
	framer.QueueControlFrame(&wire.StreamsBlockedFrame{StreamLimit: 13})
	framer.QueueMaxStreams(protocol.StreamTypeBidi, 14)
	framer.QueueMaxStreams(protocol.StreamTypeUni, 15)
	framer.QueueMaxData()
	framer.QueueControlFrame(pc)

	str := newLiveMockStreamFrameGetter(gomock.NewController(t))
	str.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	framer.AddActiveStream(10, str)
	framer.AddStreamWithRetransmission(10, str)
	framer.AddStreamWithControlFrames(NewMockStreamControlFrameGetter(gomock.NewController(t)))

	framer.Handle0RTTRejection()
	controlFrames, streamFrames, _ := appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Empty(t, streamFrames)
	require.Len(t, controlFrames, 3)
	require.Contains(t, controlFrames, ackhandler.Frame{Frame: pc})
	require.Contains(t, controlFrames, ackhandler.Frame{Frame: ping})
	require.Contains(t, controlFrames, ackhandler.Frame{Frame: ncid})
	require.False(t, framer.HasData())

	// A stale pre-rejection loss callback must not resurrect cleared limits.
	(*framerMaxStreamsHandler)(framer).OnLost(&wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: 14})
	(*framerMaxStreamsHandler)(framer).OnLost(&wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: 15})
	require.False(t, framer.HasData())

	// Fresh credit updates (even numerically lower than pre-rejection limits) work after the reset.
	framer.QueueMaxStreams(protocol.StreamTypeBidi, 5)
	framer.QueueMaxStreams(protocol.StreamTypeUni, 6)
	require.True(t, framer.HasData())
	controlFrames, streamFrames, _ = appendFramerFrames(framer, nil, nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Empty(t, streamFrames)
	require.Len(t, controlFrames, 2)
	require.Equal(t, &wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: 6}, controlFrames[0].Frame)
	require.Equal(t, &wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: 5}, controlFrames[1].Frame)
	require.False(t, framer.HasData())
}

func TestFramerReplacementDataAfter0RTTRejection(t *testing.T) {
	const streamID protocol.StreamID = 2
	conn := newConnectionFlowController(0, 0, nil, nil, nil)
	conn.UpdateSendWindow(100)
	fr := newFramer(conn, nil)
	sender := NewMockStreamSender(gomock.NewController(t))
	newStream := func() *SendStream {
		fc := newStreamFlowController(streamID, conn, 0, 0, 100, nil, nil)
		str := newSendStream(context.Background(), streamID, sender, fc, false)
		sender.EXPECT().onHasStreamData(streamID, str).Do(func(id protocol.StreamID, s *SendStream) {
			fr.AddActiveStream(id, s)
		}).Times(2)
		return str
	}

	retired := newStream()
	_, err := retired.Write([]byte("early"))
	require.NoError(t, err)
	require.NoError(t, retired.Close())
	require.False(t, retired.isClosedForShutdown())
	retired.closeForShutdown(Err0RTTRejected)
	require.True(t, retired.isClosedForShutdown())
	fr.Handle0RTTRejection()
	conn.Reset()
	require.False(t, fr.HasData())

	conn.UpdateSendWindow(100)
	earlyFrame, blocked, more := retired.popStreamFrame(1200, protocol.Version1)
	require.Nil(t, earlyFrame.Frame)
	require.Nil(t, blocked)
	require.False(t, more)

	replacement := newStream()
	require.NoError(t, replacement.TryWriteAll([]byte("replacement")))
	require.NoError(t, replacement.Close())
	_, frames, _ := fr.AppendStreamFrames(nil, nil, 1200, protocol.Version1)
	require.Len(t, frames, 1)
	frame := frames[0].Frame
	require.Equal(t, streamID, frame.StreamID)
	require.Zero(t, frame.Offset)
	require.Equal(t, []byte("replacement"), frame.Data)
	require.True(t, frame.Fin)
	require.False(t, fr.HasData())
	sender.EXPECT().onStreamCompleted(streamID)
	frames[0].Handler.OnAcked(frame)
}

func TestFramerActiveRegistrationRequiresLiveStream(t *testing.T) {
	const id protocol.StreamID = 4
	fr := newTestFramerWithSendCredit()
	fr.enableDeliveryObservations()
	ctrl := gomock.NewController(t)
	retired := NewMockStreamFrameGetter(ctrl)
	retired.EXPECT().isClosedForShutdown().Return(true).Times(2)
	fr.AddActiveStream(id, retired)
	require.False(t, fr.HasData())
	require.Empty(t, fr.activeStreams)
	require.Empty(t, fr.deliveryStreams)

	live := newLiveMockStreamFrameGetter(ctrl)
	live.EXPECT().priority().Return(defaultUrgency, true, 0)
	fr.AddActiveStream(id, live)
	fr.AddActiveStream(id, retired)
	require.Same(t, live, fr.activeStreams[id].streamFrameGetter)
	require.Same(t, live, fr.deliveryStreams[id])
}

func TestFramerCloseClearsStreamsAndRejectsLateAdds(t *testing.T) {
	f := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
	f.deliveryStreams = make(map[protocol.StreamID]streamFrameGetter)

	str := newLiveMockStreamFrameGetter(gomock.NewController(t))
	str.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()
	ctrlStr := NewMockStreamControlFrameGetter(gomock.NewController(t))

	f.AddActiveStream(4, str)
	f.AddStreamWithRetransmission(4, str)
	f.AddStreamWithControlFrames(ctrlStr)
	require.Len(t, f.activeStreams, 1)
	require.Len(t, f.retransmissionStreams, 1)
	require.Len(t, f.deliveryStreams, 1)
	require.Len(t, f.streamsWithControlFrames, 1)

	f.Close()
	require.Empty(t, f.activeStreams)
	require.Empty(t, f.retransmissionStreams)
	require.Nil(t, f.deliveryStreams)
	require.Empty(t, f.streamsWithControlFrames)

	// Late concurrent callbacks after Close must not re-pin streams.
	f.AddActiveStream(8, str)
	f.AddStreamWithRetransmission(8, str)
	f.AddStreamWithControlFrames(ctrlStr)
	require.Empty(t, f.activeStreams)
	require.Empty(t, f.retransmissionStreams)
	require.Empty(t, f.streamsWithControlFrames)
}

func TestFramerAppendStreamFramesControlMutexOnlyOnOverflow(t *testing.T) {
	const streamID = protocol.StreamID(4)
	ctrl := gomock.NewController(t)
	str := newLiveMockStreamFrameGetter(ctrl)
	str.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()

	f := newTestFramerWithSendCredit()
	f.AddActiveStream(streamID, str)

	// Below MinStreamFrameSize, AppendStreamFrames returns early without locking either mutex.
	f.controlFrameMutex.Lock()
	f.mutex.Lock()
	frames, streamFrames, length := f.AppendStreamFrames(nil, nil, protocol.MinStreamFrameSize-1, protocol.Version1)
	f.mutex.Unlock()
	f.controlFrameMutex.Unlock()
	require.Empty(t, frames)
	require.Empty(t, streamFrames)
	require.Zero(t, length)

	// Without blocked-frame overflow, AppendStreamFrames does not acquire controlFrameMutex.
	sf := &wire.StreamFrame{StreamID: streamID, Data: []byte("hello"), DataLenPresent: true}
	str.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{Frame: sf}, nil, false)
	f.controlFrameMutex.Lock()
	frames, streamFrames, length = f.AppendStreamFrames(nil, nil, 1000, protocol.Version1)
	f.controlFrameMutex.Unlock()
	require.Empty(t, frames)
	require.Len(t, streamFrames, 1)
	require.Equal(t, sf.Length(protocol.Version1), length)

	// When a blocked frame overflows, AppendStreamFrames queues it for the next AppendControlFrames call.
	queueBlockedStream(t, f, streamID, 998, true)
	frames, streamFrames, _ = f.AppendStreamFrames(nil, nil, 1000, protocol.Version1)
	require.Empty(t, frames)
	require.Len(t, streamFrames, 1)

	frames, controlLen := f.AppendControlFrames(nil, 1000, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 1)
	require.IsType(t, &wire.StreamDataBlockedFrame{}, frames[0].Frame)
	require.Equal(t, frames[0].Frame.Length(protocol.Version1), controlLen)
}

func TestFramerStreamControlFramesDistinctInstancesAndDedup(t *testing.T) {
	t.Run("deduplicates same getter instance", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		f := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
		str := NewMockStreamControlFrameGetter(ctrl)
		rsf := &wire.ResetStreamFrame{StreamID: 4, FinalSize: 0, ErrorCode: 11}

		f.AddStreamWithControlFrames(str)
		f.AddStreamWithControlFrames(str)
		require.Len(t, f.streamsWithControlFrames, 1)

		now := monotime.Now()
		str.EXPECT().popControlFrame(now, gomock.Any(), protocol.Version1).Return(ackhandler.Frame{Frame: rsf}, true, false)
		frames, _ := f.AppendControlFrames(nil, protocol.MaxByteCount, now, protocol.Version1)
		require.Equal(t, []ackhandler.Frame{{Frame: rsf}}, frames)
		require.Empty(t, f.streamsWithControlFrames)
	})

	t.Run("tight maxLen still emits live getter alongside retired getter", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		f := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
		retired := NewMockStreamControlFrameGetter(ctrl)
		live := NewMockStreamControlFrameGetter(ctrl)
		rsf := &wire.ResetStreamFrame{StreamID: 4, FinalSize: 0, ErrorCode: 77}
		frameLen := rsf.Length(protocol.Version1)
		// Leave exactly the ordinary control threshold after packing the live frame.
		tightMaxLen := maxOrdinaryStreamControlFrameSize + frameLen

		f.AddStreamWithControlFrames(retired)
		f.AddStreamWithControlFrames(live)
		require.Len(t, f.streamsWithControlFrames, 2)

		now := monotime.Now()
		retired.EXPECT().popControlFrame(now, gomock.Any(), protocol.Version1).Return(ackhandler.Frame{}, false, false)
		live.EXPECT().popControlFrame(now, gomock.Any(), protocol.Version1).Return(ackhandler.Frame{Frame: rsf}, true, false)

		frames, l := f.AppendControlFrames(nil, tightMaxLen, now, protocol.Version1)
		require.Equal(t, []ackhandler.Frame{{Frame: rsf}}, frames)
		require.Equal(t, frameLen, l)

		// A deferred retired getter must evict cleanly without emitting anything.
		if f.HasData() {
			frames, l = f.AppendControlFrames(nil, tightMaxLen, now, protocol.Version1)
			require.Empty(t, frames)
			require.Zero(t, l)
		}
		require.False(t, f.HasData())
		require.True(t, ctrl.Satisfied())
	})
}

func TestFramerFastPathTransitions(t *testing.T) {
	t.Run("control frame empty transitions including max streams loss requeue", func(t *testing.T) {
		f := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
		now := monotime.Now()
		require.False(t, f.HasData())
		frames, l := f.AppendControlFrames(nil, 1200, now, protocol.Version1)
		require.Empty(t, frames)
		require.Zero(t, l)

		f.QueueControlFrame(&wire.PingFrame{})
		require.True(t, f.HasData())
		frames, l = f.AppendControlFrames(nil, 1200, now, protocol.Version1)
		require.Len(t, frames, 1)
		require.Positive(t, l)
		require.False(t, f.HasData())

		f.QueueMaxStreams(protocol.StreamTypeBidi, 4)
		require.True(t, f.HasData())
		frames, l = f.AppendControlFrames(nil, 1200, now, protocol.Version1)
		require.Len(t, frames, 1)
		require.Positive(t, l)
		require.False(t, f.HasData())

		// Re-queueing the same MAX_STREAMS limit on loss must restore HasData and emit again.
		frames[0].Handler.OnLost(frames[0].Frame)
		require.True(t, f.HasData())
		frames, l = f.AppendControlFrames(nil, 1200, now, protocol.Version1)
		require.Len(t, frames, 1)
		require.Positive(t, l)
		require.False(t, f.HasData())
	})

	t.Run("removed retransmission stream drains stale queue entry", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		f := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
		str := NewMockStreamFrameGetter(ctrl)
		str.EXPECT().priority().Return(defaultUrgency, true, uint32(0))
		f.AddStreamWithRetransmission(4, str)
		require.True(t, f.HasData())

		f.RemoveActiveStream(4)
		// Stale entry remains in retransmissionQueue until drained; AppendStreamFrames must drain it without calling str.
		frames, streamFrames, l := f.AppendStreamFrames(nil, nil, 1200, protocol.Version1)
		require.Empty(t, frames)
		require.Empty(t, streamFrames)
		require.Zero(t, l)
		require.False(t, f.HasData())
	})

	t.Run("0-RTT rejection resets live stream and filtered control frame state", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		f := newFramer(newConnectionFlowController(0, 0, nil, nil, nil), nil)
		str := NewMockStreamFrameGetter(ctrl)
		str.EXPECT().isClosedForShutdown().Return(false)
		str.EXPECT().priority().Return(defaultUrgency, true, uint32(0))
		f.AddActiveStream(4, str)
		f.QueueControlFrame(&wire.MaxDataFrame{MaximumData: 100})
		require.True(t, f.HasData())

		f.Handle0RTTRejection()
		require.False(t, f.HasData())

		f.QueueControlFrame(&wire.PingFrame{})
		f.Handle0RTTRejection()
		require.True(t, f.HasData())
		frames, l := f.AppendControlFrames(nil, 1200, monotime.Now(), protocol.Version1)
		require.Len(t, frames, 1)
		require.Positive(t, l)
		require.False(t, f.HasData())
	})
}

func TestFramerReprioritizationReadinessAndDelayedAck(t *testing.T) {
	for _, incremental := range []bool{true, false} {
		name := "non-incremental"
		if incremental {
			name = "incremental"
		}
		t.Run(name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			f := newFramer(newConnectionFlowController(1<<20, 1<<20, nil, nil, nil), nil)
			str := NewMockStreamFrameGetter(ctrl)
			gen := uint32(0)
			str.EXPECT().isClosedForShutdown().Return(false).AnyTimes()
			str.EXPECT().priority().DoAndReturn(func() (int8, bool, uint32) {
				return defaultUrgency, incremental, gen
			}).AnyTimes()

			f.AddActiveStream(4, str)
			require.True(t, f.HasData())

			// Publish a new generation before calling UpdateStreamPriority, matching SendStream.SetPriority.
			gen = 1
			frames, streamFrames, l := f.AppendStreamFrames(nil, nil, 1200, protocol.Version1)
			require.Empty(t, frames)
			require.Empty(t, streamFrames)
			require.Zero(t, l)
			require.False(t, f.HasData(), "draining sole stale entry must leave HasData false before UpdateStreamPriority")

			// An in-order ACK-eliciting receive below the delayed-ACK threshold must not flush early.
			acks := ackhandler.NewReceivedPacketHandler(utils.DefaultLogger)
			now := monotime.Now()
			require.NoError(t, acks.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
			packer := newPacketPacker(
				protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
				staticDestConnID(protocol.ParseConnectionID([]byte{5, 6, 7, 8})),
				newCryptoStreamManager(protocol.PerspectiveClient),
				mockackhandler.NewMockSentPacketHandler(ctrl),
				newRetransmissionQueue(),
				NewMockSealingManager(ctrl),
				f,
				acks,
				nil,
				protocol.PerspectiveClient,
			)
			var pl payload
			packer.composeNextPacketInto(nil, ackhandler.AckCarriage{}, 1200, false, true, false, false, now, protocol.Version1, nil, &pl)
			require.Nil(t, pl.ack, "delayed ACK must not be selected while scheduling queues are empty")

			// Once UpdateStreamPriority queues the new generation, readiness returns and the ACK piggybacks.
			f.UpdateStreamPriority(4)
			require.True(t, f.HasData())
			sf := ackhandler.StreamFrame{Frame: &wire.StreamFrame{StreamID: 4, Data: []byte("hello"), DataLenPresent: true}}
			str.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(sf, nil, false)
			pl = payload{}
			packer.composeNextPacketInto(nil, ackhandler.AckCarriage{}, 1200, false, true, false, false, now, protocol.Version1, nil, &pl)
			require.NotNil(t, pl.ack, "delayed ACK must piggyback once the reprioritized stream is ready")
			require.Len(t, pl.streamFrames, 1)
			require.False(t, f.HasData())
		})
	}
}

func queueBlockedStream(t *testing.T, framer *framer, streamID protocol.StreamID, limit protocol.ByteCount, overflow bool) {
	t.Helper()
	sender := NewMockStreamSender(gomock.NewController(t))
	str := newSendStream(context.Background(), streamID, sender, newStreamFlowController(streamID, framer.connFlowController, 0, 0, limit, nil, nil), false)
	sender.EXPECT().onHasStreamData(streamID, str).Do(func(id protocol.StreamID, s *SendStream) { framer.AddActiveStream(id, s) })
	if overflow {
		sender.EXPECT().onHasStreamControlFrame(streamID, str).Do(func(_ protocol.StreamID, g streamControlFrameGetter) { framer.AddStreamWithControlFrames(g) })
	}
	_, err := str.Write(make([]byte, limit+1))
	require.NoError(t, err)
}

func TestFramerBlockedWithReliableReset(t *testing.T) {
	f := newTestFramerWithSendCredit()
	reset := &wire.ResetStreamFrame{StreamID: 64, ErrorCode: 1 << 30, FinalSize: 1 << 30, ReliableSize: 1 << 30}
	// Model all but one byte of the reliable prefix already sent. Packing
	// the reset needs to reserve the last byte only once the frame fits.
	fc := newStreamFlowController(reset.StreamID, f.connFlowController, 0, 0, reset.FinalSize, nil, nil)
	require.True(t, fc.TryAddBytesSent(reset.FinalSize-1))
	str := newStream(t.Context(), reset.StreamID, noopAckStreamSender{}, fc, true)
	str.sendStr.writeOffset = reset.FinalSize - 1
	_, err := str.Write([]byte("x"))
	require.NoError(t, err)
	str.SetReliableBoundary()
	str.CancelWrite(1 << 30)
	f.AddStreamWithControlFrames(str)
	// A two-byte MAX_STREAMS leaves only 26 of the original 28 bytes.
	f.QueueMaxStreams(protocol.StreamTypeBidi, 1)
	prefix, used := f.AppendControlFrames(nil, 28, monotime.Now(), protocol.Version1)
	require.EqualValues(t, 2, used)
	require.Len(t, prefix, 1)
	require.Equal(t, &wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: 1}, prefix[0].Frame)
	require.EqualValues(t, 1, fc.SendWindowSize())

	r := &blockedReport{frame: &wire.StreamsBlockedFrame{Type: protocol.StreamTypeUni}, framer: f}
	f.queueBlocked(r)
	// The 27-byte reset alone exceeds the 26-byte budget, regardless of order.
	frames, n := f.AppendControlFrames(nil, 26, monotime.Now(), protocol.Version1)
	require.EqualValues(t, 1, fc.SendWindowSize())
	more, m := f.AppendControlFrames(nil, 27, monotime.Now(), protocol.Version1)
	require.Zero(t, fc.SendWindowSize())
	require.LessOrEqual(t, n, protocol.ByteCount(26))
	require.EqualValues(t, 29, n+m)
	var got []wire.Frame
	for _, fr := range append(frames, more...) {
		got = append(got, fr.Frame)
	}
	require.ElementsMatch(t, []wire.Frame{reset, r.frame}, got)
}

// Stream lifecycle tests poll without packet-size pressure. Framer tests
// exercise the actual remaining payload budget.
func (s *SendStream) getControlFrame(now monotime.Time) (ackhandler.Frame, bool, bool) {
	return s.popControlFrame(now, protocol.MaxByteCount, protocol.Version1)
}

func (s *ReceiveStream) getControlFrame(now monotime.Time) (ackhandler.Frame, bool, bool) {
	return s.popControlFrame(now, protocol.MaxByteCount, protocol.Version1)
}

func (s *Stream) getControlFrame(now monotime.Time) (ackhandler.Frame, bool, bool) {
	return s.popControlFrame(now, protocol.MaxByteCount, protocol.Version1)
}
