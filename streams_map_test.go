package quic

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestStreamsMapCreatingStreams(t *testing.T) {
	t.Run("client", func(t *testing.T) {
		testStreamsMapCreatingStreams(t, protocol.PerspectiveClient,
			protocol.FirstIncomingBidiStreamClient,
			protocol.FirstOutgoingBidiStreamClient,
			protocol.FirstIncomingUniStreamClient,
			protocol.FirstOutgoingUniStreamClient,
		)
	})
	t.Run("server", func(t *testing.T) {
		testStreamsMapCreatingStreams(t, protocol.PerspectiveServer,
			protocol.FirstIncomingBidiStreamServer,
			protocol.FirstOutgoingBidiStreamServer,
			protocol.FirstIncomingUniStreamServer,
			protocol.FirstOutgoingUniStreamServer,
		)
	})
}

func testStreamsMapCreatingStreams(t *testing.T,
	perspective protocol.Perspective,
	firstIncomingBidiStream protocol.StreamID,
	firstOutgoingBidiStream protocol.StreamID,
	firstIncomingUniStream protocol.StreamID,
	firstOutgoingUniStream protocol.StreamID,
) {
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	m := newStreamsMap(
		context.Background(),
		mockSender,
		func(*blockedReport) {},
		func(protocol.StreamType, protocol.StreamNum) {},
		newTestStreamFlowController,
		1,
		1,
		perspective,
	)

	m.HandleTransportParameters(&wire.TransportParameters{
		MaxBidiStreamNum: protocol.MaxStreamCount,
		MaxUniStreamNum:  protocol.MaxStreamCount,
	})

	// opening streams
	str1, err := m.OpenStream()
	require.NoError(t, err)
	str2, err := m.OpenStream()
	require.NoError(t, err)
	ustr1, err := m.OpenUniStream()
	require.NoError(t, err)
	ustr2, err := m.OpenUniStream()
	require.NoError(t, err)

	assert.Equal(t, str1.StreamID(), firstOutgoingBidiStream)
	assert.Equal(t, str2.StreamID(), firstOutgoingBidiStream+4)
	assert.Equal(t, ustr1.StreamID(), firstOutgoingUniStream)
	assert.Equal(t, ustr2.StreamID(), firstOutgoingUniStream+4)

	// accepting streams is triggered by receiving a frame referencing this stream
	require.NoError(t, m.HandleStreamFrame(&wire.StreamFrame{StreamID: firstIncomingBidiStream}, monotime.Now()))
	require.NoError(t, m.HandleStreamFrame(&wire.StreamFrame{StreamID: firstIncomingUniStream}, monotime.Now()))

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := m.AcceptStream(ctx)
	require.NoError(t, err)
	ustr, err := m.AcceptUniStream(ctx)
	require.NoError(t, err)

	assert.Equal(t, str.StreamID(), firstIncomingBidiStream)
	assert.Equal(t, ustr.StreamID(), firstIncomingUniStream)
}

func TestStreamsMapDeletingStreams(t *testing.T) {
	t.Run("client", func(t *testing.T) {
		testStreamsMapDeletingStreams(t, protocol.PerspectiveClient,
			protocol.FirstIncomingBidiStreamClient,
			protocol.FirstOutgoingBidiStreamClient,
			protocol.FirstIncomingUniStreamClient,
			protocol.FirstOutgoingUniStreamClient,
		)
	})
	t.Run("server", func(t *testing.T) {
		testStreamsMapDeletingStreams(t, protocol.PerspectiveServer,
			protocol.FirstIncomingBidiStreamServer,
			protocol.FirstOutgoingBidiStreamServer,
			protocol.FirstIncomingUniStreamServer,
			protocol.FirstOutgoingUniStreamServer,
		)
	})
}

func testStreamsMapDeletingStreams(t *testing.T,
	perspective protocol.Perspective,
	firstIncomingBidiStream protocol.StreamID,
	firstOutgoingBidiStream protocol.StreamID,
	firstIncomingUniStream protocol.StreamID,
	firstOutgoingUniStream protocol.StreamID,
) {
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	var frameQueue []wire.Frame
	m := newStreamsMap(
		context.Background(),
		mockSender,
		func(frame *blockedReport) { frameQueue = append(frameQueue, frame.frame) },
		func(typ protocol.StreamType, num protocol.StreamNum) {
			frameQueue = append(frameQueue, &wire.MaxStreamsFrame{Type: typ, MaxStreamNum: num})
		},
		newTestStreamFlowController,
		100,
		100,
		perspective,
	)

	m.HandleTransportParameters(&wire.TransportParameters{
		MaxBidiStreamNum: 10,
		MaxUniStreamNum:  10,
	})

	_, err := m.OpenStream()
	require.NoError(t, err)
	require.NoError(t, m.DeleteStream(firstOutgoingBidiStream))
	err = m.DeleteStream(firstOutgoingBidiStream + 400)
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.StreamStateError})
	require.ErrorContains(t, err, fmt.Sprintf("tried to delete unknown outgoing stream %d", firstOutgoingBidiStream+400))

	_, err = m.OpenUniStream()
	require.NoError(t, err)
	require.NoError(t, m.DeleteStream(firstOutgoingUniStream))
	err = m.DeleteStream(firstOutgoingUniStream + 400)
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.StreamStateError})
	require.ErrorContains(t, err, fmt.Sprintf("tried to delete unknown outgoing stream %d", firstOutgoingUniStream+400))

	require.Empty(t, frameQueue)
	// deleting incoming bidirectional streams
	require.NoError(t, m.HandleStreamFrame(&wire.StreamFrame{StreamID: firstIncomingBidiStream}, monotime.Now()))
	require.NoError(t, m.DeleteStream(firstIncomingBidiStream))
	err = m.DeleteStream(firstIncomingBidiStream + 400)
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.StreamStateError})
	require.ErrorContains(t, err, fmt.Sprintf("tried to delete unknown incoming stream %d", firstIncomingBidiStream+400))

	// the MAX_STREAMS frame is only queued once the stream is accepted
	require.Empty(t, frameQueue)
	_, err = m.AcceptStream(context.Background())
	require.NoError(t, err)

	require.Equal(t, frameQueue, []wire.Frame{
		&wire.MaxStreamsFrame{
			Type:         protocol.StreamTypeBidi,
			MaxStreamNum: 101,
		},
	})
	frameQueue = frameQueue[:0]

	// deleting incoming unidirectional streams
	require.NoError(t, m.HandleStreamFrame(&wire.StreamFrame{StreamID: firstIncomingUniStream}, monotime.Now()))
	require.NoError(t, m.DeleteStream(firstIncomingUniStream))
	err = m.DeleteStream(firstIncomingUniStream + 400)
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.StreamStateError})
	require.ErrorContains(t, err, fmt.Sprintf("tried to delete unknown incoming stream %d", firstIncomingUniStream+400))

	// the MAX_STREAMS frame is only queued once the stream is accepted
	require.Empty(t, frameQueue)
	_, err = m.AcceptUniStream(context.Background())
	require.NoError(t, err)

	require.Equal(t, frameQueue, []wire.Frame{
		&wire.MaxStreamsFrame{
			Type:         protocol.StreamTypeUni,
			MaxStreamNum: 101,
		},
	})
	frameQueue = frameQueue[:0]
}

func TestStreamsMapStreamLimits(t *testing.T) {
	t.Run("client", func(t *testing.T) {
		testStreamsMapStreamLimits(t, protocol.PerspectiveClient)
	})
	t.Run("server", func(t *testing.T) {
		testStreamsMapStreamLimits(t, protocol.PerspectiveServer)
	})
}

func testStreamsMapStreamLimits(t *testing.T, perspective protocol.Perspective) {
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	var frameQueue []wire.Frame
	m := newStreamsMap(
		context.Background(),
		mockSender,
		func(frame *blockedReport) { frameQueue = append(frameQueue, frame.frame) },
		func(typ protocol.StreamType, num protocol.StreamNum) {
			frameQueue = append(frameQueue, &wire.MaxStreamsFrame{Type: typ, MaxStreamNum: num})
		},
		newTestStreamFlowController,
		100,
		100,
		perspective,
	)

	// increase via transport parameters
	_, err := m.OpenStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})
	require.ErrorContains(t, err, "too many open streams")
	m.HandleTransportParameters(&wire.TransportParameters{MaxBidiStreamNum: 1})
	_, err = m.OpenStream()
	require.NoError(t, err)
	_, err = m.OpenStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})

	_, err = m.OpenUniStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})
	m.HandleTransportParameters(&wire.TransportParameters{MaxUniStreamNum: 1})
	_, err = m.OpenUniStream()
	require.NoError(t, err)
	_, err = m.OpenUniStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})

	// increase via MAX_STREAMS frames
	m.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{
		Type:         protocol.StreamTypeBidi,
		MaxStreamNum: 2,
	})
	_, err = m.OpenStream()
	require.NoError(t, err)
	_, err = m.OpenStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})

	m.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{
		Type:         protocol.StreamTypeUni,
		MaxStreamNum: 2,
	})
	_, err = m.OpenUniStream()
	require.NoError(t, err)
	_, err = m.OpenUniStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})

	// decrease via transport parameters
	m.HandleTransportParameters(&wire.TransportParameters{MaxBidiStreamNum: 0})
	_, err = m.OpenStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})
}

func TestStreamsMapHandleReceiveStreamFrames(t *testing.T) {
	for _, pers := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
		t.Run(pers.String(), func(t *testing.T) {
			t.Run("STREAM frame", func(t *testing.T) {
				testStreamsMapHandleReceiveStreamFrames(t,
					pers,
					func(m *streamsMap, id protocol.StreamID) error {
						return m.HandleStreamFrame(&wire.StreamFrame{StreamID: id}, monotime.Now())
					},
				)
			})

			t.Run("STREAM_DATA_BLOCKED frame", func(t *testing.T) {
				testStreamsMapHandleReceiveStreamFrames(t,
					pers,
					func(m *streamsMap, id protocol.StreamID) error {
						return m.HandleStreamDataBlockedFrame(&wire.StreamDataBlockedFrame{StreamID: id})
					},
				)
			})

			t.Run("RESET_STREAM frame", func(t *testing.T) {
				testStreamsMapHandleReceiveStreamFrames(t,
					pers,
					func(m *streamsMap, id protocol.StreamID) error {
						return m.HandleResetStreamFrame(&wire.ResetStreamFrame{StreamID: id}, monotime.Now())
					},
				)
			})
		})
	}
}

func TestStreamsMapSparseIncomingStreamFrames(t *testing.T) {
	for _, perspective := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
		for _, streamType := range []protocol.StreamType{protocol.StreamTypeBidi, protocol.StreamTypeUni} {
			for _, tc := range []struct {
				name        string
				bidiOnly    bool
				handleFrame func(*streamsMap, protocol.StreamID) error
			}{
				{name: "STREAM", handleFrame: func(m *streamsMap, id protocol.StreamID) error {
					return m.HandleStreamFrame(&wire.StreamFrame{StreamID: id}, monotime.Now())
				}},
				{name: "RESET_STREAM", handleFrame: func(m *streamsMap, id protocol.StreamID) error {
					return m.HandleResetStreamFrame(&wire.ResetStreamFrame{StreamID: id}, monotime.Now())
				}},
				{name: "STREAM_DATA_BLOCKED", handleFrame: func(m *streamsMap, id protocol.StreamID) error {
					return m.HandleStreamDataBlockedFrame(&wire.StreamDataBlockedFrame{StreamID: id})
				}},
				{name: "STOP_SENDING", bidiOnly: true, handleFrame: func(m *streamsMap, id protocol.StreamID) error {
					return m.HandleStopSendingFrame(&wire.StopSendingFrame{StreamID: id})
				}},
				{name: "MAX_STREAM_DATA", bidiOnly: true, handleFrame: func(m *streamsMap, id protocol.StreamID) error {
					return m.HandleMaxStreamDataFrame(&wire.MaxStreamDataFrame{StreamID: id})
				}},
			} {
				if tc.bidiOnly && streamType == protocol.StreamTypeUni {
					continue
				}
				t.Run(fmt.Sprintf("%s/%d/%s", perspective, streamType, tc.name), func(t *testing.T) {
					config, err := prepareConfig(&Config{
						MaxIncomingStreams:    int64(protocol.MaxStreamCount),
						MaxIncomingUniStreams: int64(protocol.MaxStreamCount),
					})
					require.NoError(t, err)
					mockSender := NewMockStreamSender(gomock.NewController(t))
					mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()
					var created []protocol.StreamID
					m := newStreamsMap(
						context.Background(),
						mockSender,
						func(*blockedReport) {},
						func(protocol.StreamType, protocol.StreamNum) {},
						func(id protocol.StreamID) *streamFlowController {
							created = append(created, id)
							// Fail promptly if sparse IDs ever allocate their gaps again.
							require.Len(t, created, 1)
							return newTestStreamFlowController(id)
						},
						uint64(config.MaxIncomingStreams),
						uint64(config.MaxIncomingUniStreams),
						perspective,
					)
					id := protocol.MaxStreamCount.StreamID(streamType, perspective.Opposite())
					require.NoError(t, tc.handleFrame(m, id))
					require.Equal(t, []protocol.StreamID{id}, created)
					require.NoError(t, tc.handleFrame(m, id))
					require.Equal(t, []protocol.StreamID{id}, created)
					require.ErrorIs(t, tc.handleFrame(m, id+4), &qerr.TransportError{ErrorCode: qerr.StreamLimitError})
					require.Equal(t, []protocol.StreamID{id}, created)
					m.CloseWithError(assert.AnError)
				})
			}
		}
	}
}

func testStreamsMapHandleReceiveStreamFrames(t *testing.T, pers protocol.Perspective, handleFrame func(*streamsMap, protocol.StreamID) error) {
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	var streamsCreated []protocol.StreamID
	m := newStreamsMap(
		context.Background(),
		mockSender,
		func(frame *blockedReport) {},
		func(protocol.StreamType, protocol.StreamNum) {},
		func(id protocol.StreamID) *streamFlowController {
			streamsCreated = append(streamsCreated, id)
			return newTestStreamFlowController(id)
		},
		100,
		100,
		pers,
	)

	m.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: protocol.MaxStreamCount})
	m.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: protocol.MaxStreamCount})

	var firstOutgoingUniStream, firstOutgoingBidiStream, firstIncomingUniStream, firstIncomingBidiStream protocol.StreamID
	if pers == protocol.PerspectiveClient {
		firstOutgoingBidiStream = protocol.FirstOutgoingBidiStreamClient
		firstOutgoingUniStream = protocol.FirstOutgoingUniStreamClient
		firstIncomingUniStream = protocol.FirstIncomingUniStreamClient
		firstIncomingBidiStream = protocol.FirstIncomingBidiStreamClient
	} else {
		firstOutgoingBidiStream = protocol.FirstOutgoingBidiStreamServer
		firstOutgoingUniStream = protocol.FirstOutgoingUniStreamServer
		firstIncomingUniStream = protocol.FirstIncomingUniStreamServer
		firstIncomingBidiStream = protocol.FirstIncomingBidiStreamServer
	}

	// 1. The peer can't open a unidirectional send stream...
	err := handleFrame(m, firstOutgoingUniStream)
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.StreamStateError})
	require.ErrorContains(t, err, fmt.Sprintf("invalid frame for receive stream %d", firstOutgoingUniStream))
	require.Empty(t, streamsCreated)
	// ... and a STREAM frame for a unidirectional send stream is invalid even if the stream is open.
	_, err = m.OpenUniStream()
	require.NoError(t, err)
	err = handleFrame(m, firstOutgoingUniStream)
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.StreamStateError})
	require.ErrorContains(t, err, fmt.Sprintf("invalid frame for receive stream %d", firstOutgoingUniStream))
	streamsCreated = streamsCreated[:0]

	// 2. The peer can't open a bidirectional stream initiated by us...
	err = handleFrame(m, firstOutgoingBidiStream)
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.StreamStateError})
	require.ErrorContains(t, err, fmt.Sprintf("peer attempted to open stream %d", firstOutgoingBidiStream))
	require.Empty(t, streamsCreated)
	// ... but it's valid once we have opened the stream.
	_, err = m.OpenStream()
	require.NoError(t, err)
	require.NoError(t, handleFrame(m, firstOutgoingBidiStream))
	streamsCreated = streamsCreated[:0]
	// Delayed frames for deleted streams are absorbed.
	require.NoError(t, m.DeleteStream(firstOutgoingBidiStream))
	require.NoError(t, handleFrame(m, firstOutgoingBidiStream))
	require.Empty(t, streamsCreated)

	// 3. The peer can send STREAM frames for unidirectional receive streams,
	// as long as they're below the stream limit.
	require.ErrorIs(t,
		handleFrame(m, firstIncomingUniStream+400),
		&qerr.TransportError{ErrorCode: qerr.StreamLimitError},
	)
	require.Empty(t, streamsCreated)
	require.NoError(t, handleFrame(m, firstIncomingUniStream))
	require.Equal(t, streamsCreated, []protocol.StreamID{firstIncomingUniStream})
	streamsCreated = streamsCreated[:0]
	// Delayed frames for deleted streams are absorbed.
	require.NoError(t, m.DeleteStream(firstIncomingUniStream))
	require.NoError(t, handleFrame(m, firstIncomingUniStream))
	require.Empty(t, streamsCreated)

	// 4. The peer can send STREAM frames for bidirectional receive streams,
	// as long as they're below the stream limit.
	require.ErrorIs(t,
		handleFrame(m, firstIncomingBidiStream+400),
		&qerr.TransportError{ErrorCode: qerr.StreamLimitError},
	)
	require.Empty(t, streamsCreated)
	require.NoError(t, handleFrame(m, firstIncomingBidiStream))
	require.Equal(t, streamsCreated, []protocol.StreamID{firstIncomingBidiStream})
}

func TestStreamsMapHandleSendStreamFrames(t *testing.T) {
	for _, pers := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
		t.Run(pers.String(), func(t *testing.T) {
			t.Run("STOP_SENDING frame", func(t *testing.T) {
				testStreamsMapHandleSendStreamFrames(t,
					pers,
					func(m *streamsMap, id protocol.StreamID) error {
						return m.HandleStopSendingFrame(&wire.StopSendingFrame{StreamID: id})
					},
				)
			})

			t.Run("MAX_STREAM_DATA frame", func(t *testing.T) {
				testStreamsMapHandleSendStreamFrames(t,
					pers,
					func(m *streamsMap, id protocol.StreamID) error {
						return m.HandleMaxStreamDataFrame(&wire.MaxStreamDataFrame{StreamID: id, MaximumStreamData: 1000})
					},
				)
			})
		})
	}
}

func testStreamsMapHandleSendStreamFrames(t *testing.T, pers protocol.Perspective, handleFrame func(m *streamsMap, id protocol.StreamID) error) {
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()
	var streamsCreated []protocol.StreamID
	m := newStreamsMap(
		context.Background(),
		mockSender,
		func(frame *blockedReport) {},
		func(protocol.StreamType, protocol.StreamNum) {},
		func(id protocol.StreamID) *streamFlowController {
			streamsCreated = append(streamsCreated, id)
			return newTestStreamFlowController(id)
		},
		100,
		100,
		pers,
	)

	m.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: protocol.MaxStreamCount})
	m.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: protocol.MaxStreamCount})

	var firstOutgoingUniStream, firstOutgoingBidiStream, firstIncomingUniStream, firstIncomingBidiStream protocol.StreamID
	if pers == protocol.PerspectiveClient {
		firstOutgoingBidiStream = protocol.FirstOutgoingBidiStreamClient
		firstOutgoingUniStream = protocol.FirstOutgoingUniStreamClient
		firstIncomingUniStream = protocol.FirstIncomingUniStreamClient
		firstIncomingBidiStream = protocol.FirstIncomingBidiStreamClient
	} else {
		firstOutgoingBidiStream = protocol.FirstOutgoingBidiStreamServer
		firstOutgoingUniStream = protocol.FirstOutgoingUniStreamServer
		firstIncomingUniStream = protocol.FirstIncomingUniStreamServer
		firstIncomingBidiStream = protocol.FirstIncomingBidiStreamServer
	}

	// 1. The peer can't open a unidirectional send stream...
	err := handleFrame(m, firstOutgoingUniStream)
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.StreamStateError})
	require.ErrorContains(t, err, fmt.Sprintf("peer attempted to open stream %d", firstOutgoingUniStream))
	require.Empty(t, streamsCreated)
	// ... but once we have opened the stream, it's valid.
	_, err = m.OpenUniStream()
	require.NoError(t, err)
	require.NoError(t, handleFrame(m, firstOutgoingUniStream))
	streamsCreated = streamsCreated[:0]
	// Delayed frames for deleted streams are absorbed.
	require.NoError(t, m.DeleteStream(firstOutgoingUniStream))
	require.NoError(t, handleFrame(m, firstOutgoingUniStream))
	require.Empty(t, streamsCreated)

	// 2. The peer can't open a bidirectional stream initiated by us...
	err = handleFrame(m, firstOutgoingBidiStream)
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.StreamStateError})
	require.ErrorContains(t, err, fmt.Sprintf("peer attempted to open stream %d", firstOutgoingBidiStream))
	require.Empty(t, streamsCreated)
	// ... but once we have opened the stream, it's valid.
	_, err = m.OpenStream()
	require.NoError(t, err)
	require.NoError(t, handleFrame(m, firstOutgoingBidiStream))
	streamsCreated = streamsCreated[:0]
	// Delayed frames for deleted streams are absorbed.
	require.NoError(t, m.DeleteStream(firstOutgoingBidiStream))
	require.NoError(t, handleFrame(m, firstOutgoingBidiStream))
	require.Empty(t, streamsCreated)

	// 3. The peer can't send STOP_SENDING frames for unidirectional send streams
	err = handleFrame(m, firstIncomingUniStream)
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.StreamStateError})
	require.ErrorContains(t, err, fmt.Sprintf("invalid frame for send stream %d", firstIncomingUniStream))
	require.Empty(t, streamsCreated)

	// 4. The peer can send STOP_SENDING frames for bidirectional receive streams iniated by itself,
	// as long as they're below the stream limit.
	require.ErrorIs(t,
		handleFrame(m, firstIncomingBidiStream+400),
		&qerr.TransportError{ErrorCode: qerr.StreamLimitError},
	)
	require.Empty(t, streamsCreated)
	require.NoError(t, handleFrame(m, firstIncomingBidiStream))
	require.Equal(t, streamsCreated, []protocol.StreamID{firstIncomingBidiStream})
	streamsCreated = streamsCreated[:0]
	// Delayed frames for deleted streams are absorbed.
	require.NoError(t, m.DeleteStream(firstIncomingBidiStream))
	require.NoError(t, handleFrame(m, firstIncomingBidiStream))
	require.Empty(t, streamsCreated)
}

func TestStreamsMapClosing(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	m := newStreamsMap(
		context.Background(),
		mockSender,
		func(*blockedReport) {},
		func(protocol.StreamType, protocol.StreamNum) {},
		newTestStreamFlowController,
		1,
		1,
		protocol.PerspectiveClient,
	)

	m.CloseWithError(assert.AnError)
	_, err := m.OpenStream()
	require.ErrorIs(t, err, assert.AnError)
	_, err = m.OpenUniStream()
	require.ErrorIs(t, err, assert.AnError)
	_, err = m.AcceptStream(context.Background())
	require.ErrorIs(t, err, assert.AnError)
	_, err = m.AcceptUniStream(context.Background())
	require.ErrorIs(t, err, assert.AnError)
}

func TestStreamsMap0RTT(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	var fcs []*streamFlowController
	m := newStreamsMap(
		context.Background(),
		mockSender,
		func(*blockedReport) {},
		func(protocol.StreamType, protocol.StreamNum) {},
		func(id protocol.StreamID) *streamFlowController {
			fc := newTestStreamFlowController(id)
			fcs = append(fcs, fc)
			return fc
		},
		1,
		1,
		protocol.PerspectiveClient,
	)

	// restored transport parameters
	m.HandleTransportParameters(&wire.TransportParameters{
		MaxBidiStreamNum: 1,
		MaxUniStreamNum:  1,
	})
	_, err := m.OpenStream()
	require.NoError(t, err)
	_, err = m.OpenUniStream()
	require.NoError(t, err)

	// new transport parameters
	m.HandleTransportParameters(&wire.TransportParameters{
		MaxBidiStreamNum:               1000,
		InitialMaxStreamDataBidiRemote: 1234,
		MaxUniStreamNum:                1000,
		InitialMaxStreamDataUni:        4321,
	})
	require.Len(t, fcs, 2)
	require.Equal(t, protocol.ByteCount(1234), fcs[0].SendWindowSize())
	require.Equal(t, protocol.ByteCount(4321), fcs[1].SendWindowSize())
}

func TestStreamsMap0RTTResetStreamAt(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled: %t", enabled), func(t *testing.T) {
			mockSender := NewMockStreamSender(gomock.NewController(t))
			mockSender.EXPECT().onHasStreamData(gomock.Any(), gomock.Any()).AnyTimes()
			mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()
			m := newStreamsMap(
				context.Background(),
				mockSender,
				func(*blockedReport) {},
				func(protocol.StreamType, protocol.StreamNum) {},
				func(id protocol.StreamID) *streamFlowController {
					return newTestStreamFlowControllerWithSendWindow(id, 1)
				},
				1,
				1,
				protocol.PerspectiveClient,
			)

			m.HandleTransportParameters(&wire.TransportParameters{MaxBidiStreamNum: 1, MaxUniStreamNum: 1})
			str, err := m.OpenStream()
			require.NoError(t, err)
			uniStr, err := m.OpenUniStream()
			require.NoError(t, err)

			m.HandleTransportParameters(&wire.TransportParameters{EnableResetStreamAt: enabled})
			require.Equal(t, enabled, supportsResetStreamAt(t, str))
			require.Equal(t, enabled, sendStreamSupportsResetStreamAt(t, uniStr))
		})
	}
}

func TestStreamsMap0RTTRejection(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	m := newStreamsMap(
		context.Background(),
		mockSender,
		func(*blockedReport) {},
		func(protocol.StreamType, protocol.StreamNum) {},
		newTestStreamFlowController,
		1,
		1,
		protocol.PerspectiveClient,
	)

	m.ResetFor0RTT()
	_, err := m.OpenStream()
	require.ErrorIs(t, err, Err0RTTRejected)
	_, err = m.OpenUniStream()
	require.ErrorIs(t, err, Err0RTTRejected)
	_, err = m.AcceptStream(context.Background())
	require.ErrorIs(t, err, Err0RTTRejected)
	_, err = m.AcceptUniStream(context.Background())
	require.ErrorIs(t, err, Err0RTTRejected)

	// make sure that we can still get new streams, as the server might be sending us data
	require.NoError(t, m.HandleStreamFrame(&wire.StreamFrame{StreamID: 3}, monotime.Now()))

	// now switch to using the new streams map
	m.UseResetMaps()
	_, err = m.OpenStream()
	require.Error(t, err)
	require.ErrorIs(t, err, &StreamLimitReachedError{})
}

func TestStreamsMap0RTTRejectionResetStreamAt(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled: %t", enabled), func(t *testing.T) {
			testStreamsMap0RTTRejectionResetStreamAt(t, enabled)
		})
	}
}

func testStreamsMap0RTTRejectionResetStreamAt(t *testing.T, enabled bool) {
	mockSender := NewMockStreamSender(gomock.NewController(t))
	mockSender.EXPECT().onHasStreamData(gomock.Any(), gomock.Any()).AnyTimes()
	mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()
	m := newStreamsMap(
		context.Background(),
		mockSender,
		func(*blockedReport) {},
		func(protocol.StreamType, protocol.StreamNum) {},
		func(id protocol.StreamID) *streamFlowController {
			return newTestStreamFlowControllerWithSendWindow(id, 1)
		},
		2,
		1,
		protocol.PerspectiveClient,
	)

	m.HandleTransportParameters(&wire.TransportParameters{EnableResetStreamAt: true})
	m.ResetFor0RTT()

	// The server can send 0.5-RTT data before the handshake completes.
	require.NoError(t, m.HandleStreamFrame(&wire.StreamFrame{StreamID: 1}, monotime.Now()))
	m.UseResetMaps()

	str, err := m.AcceptStream(context.Background())
	require.NoError(t, err)
	require.False(t, supportsResetStreamAt(t, str))

	m.HandleTransportParameters(&wire.TransportParameters{EnableResetStreamAt: enabled})
	require.NoError(t, m.HandleStreamFrame(&wire.StreamFrame{StreamID: 5}, monotime.Now()))
	str, err = m.AcceptStream(context.Background())
	require.NoError(t, err)
	require.Equal(t, enabled, supportsResetStreamAt(t, str))
}

func TestStreamsMapResetStreamAtConcurrentHandleTransportParameters(t *testing.T) {
	t.Run("outgoing_open_and_no_lost_update", func(t *testing.T) {
		for range 20 {
			mockSender := NewMockStreamSender(gomock.NewController(t))
			mockSender.EXPECT().onHasStreamData(gomock.Any(), gomock.Any()).AnyTimes()
			mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()
			m := newStreamsMap(
				context.Background(),
				mockSender,
				func(*blockedReport) {},
				func(protocol.StreamType, protocol.StreamNum) {},
				func(id protocol.StreamID) *streamFlowController {
					return newTestStreamFlowControllerWithSendWindow(id, 1)
				},
				1,
				1,
				protocol.PerspectiveClient,
			)
			m.HandleTransportParameters(&wire.TransportParameters{
				MaxBidiStreamNum:               10000,
				MaxUniStreamNum:                10000,
				InitialMaxStreamDataBidiRemote: 1,
				InitialMaxStreamDataUni:        1,
			})

			preBidi, err := m.OpenStream()
			require.NoError(t, err)
			preUni := make([]*SendStream, 32)
			for i := range preUni {
				preUni[i], err = m.OpenUniStream()
				require.NoError(t, err)
			}

			var (
				bidiStreams []*Stream
				bidiErr     error
				uniStreams  []*SendStream
				uniErr      error
			)

			start := make(chan struct{})
			stop := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				for len(bidiStreams) < 256 {
					str, err := m.OpenStream()
					if err != nil {
						bidiErr = err
						return
					}
					bidiStreams = append(bidiStreams, str)
					select {
					case <-stop:
						return
					default:
					}
				}
			}()
			go func() {
				defer wg.Done()
				<-start
				for len(uniStreams) < 256 {
					str, err := m.OpenUniStream()
					if err != nil {
						uniErr = err
						return
					}
					uniStreams = append(uniStreams, str)
					select {
					case <-stop:
						return
					default:
					}
				}
			}()

			close(start)
			m.HandleTransportParameters(&wire.TransportParameters{
				MaxBidiStreamNum:               10000,
				MaxUniStreamNum:                10000,
				InitialMaxStreamDataBidiRemote: 1,
				InitialMaxStreamDataUni:        1,
				EnableResetStreamAt:            true,
			})
			close(stop)
			wg.Wait()

			require.NoError(t, bidiErr)
			require.NoError(t, uniErr)
			require.True(t, supportsResetStreamAt(t, preBidi), "pre-existing bidi stream must have RESET_STREAM_AT enabled")
			for i, str := range preUni {
				require.True(t, sendStreamSupportsResetStreamAt(t, str), "pre-existing uni stream %d must have RESET_STREAM_AT enabled", i)
			}
			for i, str := range bidiStreams {
				require.True(t, supportsResetStreamAt(t, str), "concurrently opened bidi stream %d lost RESET_STREAM_AT enable", i)
			}
			for i, str := range uniStreams {
				require.True(t, sendStreamSupportsResetStreamAt(t, str), "concurrently opened uni stream %d lost RESET_STREAM_AT enable", i)
			}
		}
	})

	t.Run("implicit_incoming_accept", func(t *testing.T) {
		const numImplicit = 16
		for range 20 {
			mockSender := NewMockStreamSender(gomock.NewController(t))
			mockSender.EXPECT().onHasStreamData(gomock.Any(), gomock.Any()).AnyTimes()
			mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()
			m := newStreamsMap(
				context.Background(),
				mockSender,
				func(*blockedReport) {},
				func(protocol.StreamType, protocol.StreamNum) {},
				func(id protocol.StreamID) *streamFlowController {
					return newTestStreamFlowControllerWithSendWindow(id, 1)
				},
				numImplicit+1,
				1,
				protocol.PerspectiveClient,
			)
			// Opening stream 1 + 4*numImplicit implicitly opens the lower incoming bidi streams without materializing them.
			highestID := protocol.FirstIncomingBidiStreamClient + 4*numImplicit
			require.NoError(t, m.HandleStreamFrame(&wire.StreamFrame{StreamID: highestID}, monotime.Now()))

			start := make(chan struct{})
			done := make(chan struct{})
			acceptErrs := make([]error, numImplicit)
			go func() {
				defer close(done)
				<-start
				for i := range numImplicit {
					_, acceptErrs[i] = m.AcceptStream(context.Background())
				}
			}()

			close(start)
			m.HandleTransportParameters(&wire.TransportParameters{EnableResetStreamAt: true})
			<-done

			for i, err := range acceptErrs {
				require.NoError(t, err, "accept implicit stream %d", i)
			}
		}
	})

	t.Run("deterministic_open_in_flight_no_lost_update", func(t *testing.T) {
		for _, streamKind := range []string{"bidi", "uni"} {
			t.Run(streamKind, func(t *testing.T) {
				mockSender := NewMockStreamSender(gomock.NewController(t))
				mockSender.EXPECT().onHasStreamData(gomock.Any(), gomock.Any()).AnyTimes()
				mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()

				entered := make(chan struct{})
				release := make(chan struct{})
				var once sync.Once
				m := newStreamsMap(
					context.Background(),
					mockSender,
					func(*blockedReport) {},
					func(protocol.StreamType, protocol.StreamNum) {},
					func(id protocol.StreamID) *streamFlowController {
						once.Do(func() {
							close(entered)
							<-release
						})
						return newTestStreamFlowControllerWithSendWindow(id, 1)
					},
					1,
					1,
					protocol.PerspectiveClient,
				)
				m.HandleTransportParameters(&wire.TransportParameters{
					MaxBidiStreamNum:               10,
					MaxUniStreamNum:                10,
					InitialMaxStreamDataBidiRemote: 1,
					InitialMaxStreamDataUni:        1,
				})

				var (
					bidiStr *Stream
					uniStr  *SendStream
					openErr error
				)
				openDone := make(chan struct{})
				go func() {
					defer close(openDone)
					if streamKind == "bidi" {
						bidiStr, openErr = m.OpenStream()
					} else {
						uniStr, openErr = m.OpenUniStream()
					}
				}()

				<-entered
				handleDone := make(chan struct{})
				go func() {
					defer close(handleDone)
					m.HandleTransportParameters(&wire.TransportParameters{
						MaxBidiStreamNum:               10,
						MaxUniStreamNum:                10,
						InitialMaxStreamDataBidiRemote: 1,
						InitialMaxStreamDataUni:        1,
						EnableResetStreamAt:            true,
					})
				}()
				for !m.supportsResetStreamAt.Load() {
					runtime.Gosched()
				}

				close(release)
				<-openDone
				<-handleDone

				require.NoError(t, openErr)
				if streamKind == "bidi" {
					require.True(t, supportsResetStreamAt(t, bidiStr))
					afterStr, err := m.OpenStream()
					require.NoError(t, err)
					require.True(t, supportsResetStreamAt(t, afterStr))
				} else {
					require.True(t, sendStreamSupportsResetStreamAt(t, uniStr))
					afterStr, err := m.OpenUniStream()
					require.NoError(t, err)
					require.True(t, sendStreamSupportsResetStreamAt(t, afterStr))
				}
			})
		}
	})
}

func TestStreamsMapResetStreamAtConcurrentResetFor0RTT(t *testing.T) {
	t.Run("concurrent_open_and_reset_clears_capability", func(t *testing.T) {
		for range 20 {
			mockSender := NewMockStreamSender(gomock.NewController(t))
			mockSender.EXPECT().onHasStreamData(gomock.Any(), gomock.Any()).AnyTimes()
			mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()
			m := newStreamsMap(
				context.Background(),
				mockSender,
				func(*blockedReport) {},
				func(protocol.StreamType, protocol.StreamNum) {},
				func(id protocol.StreamID) *streamFlowController {
					return newTestStreamFlowControllerWithSendWindow(id, 1)
				},
				2,
				2,
				protocol.PerspectiveClient,
			)
			m.HandleTransportParameters(&wire.TransportParameters{
				MaxBidiStreamNum:               100,
				MaxUniStreamNum:                100,
				InitialMaxStreamDataBidiRemote: 1,
				InitialMaxStreamDataUni:        1,
				EnableResetStreamAt:            true,
			})

			const count = 16
			bidiErrs := make([]error, count)
			uniErrs := make([]error, count)

			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				for i := range count {
					_, bidiErrs[i] = m.OpenStream()
				}
			}()
			go func() {
				defer wg.Done()
				<-start
				for i := range count {
					_, uniErrs[i] = m.OpenUniStream()
				}
			}()

			close(start)
			m.ResetFor0RTT()
			wg.Wait()

			for i, err := range bidiErrs {
				if err != nil {
					require.ErrorIs(t, err, Err0RTTRejected, "bidi open %d", i)
				}
			}
			for i, err := range uniErrs {
				if err != nil {
					require.ErrorIs(t, err, Err0RTTRejected, "uni open %d", i)
				}
			}

			// Streams opened on the post-reset map before the next HandleTransportParameters
			// must not inherit the rejected 0-RTT connection's EnableResetStreamAt setting.
			require.NoError(t, m.HandleStreamFrame(&wire.StreamFrame{StreamID: protocol.FirstIncomingBidiStreamClient}, monotime.Now()))
			m.UseResetMaps()
			str, err := m.AcceptStream(context.Background())
			require.NoError(t, err)
			require.False(t, supportsResetStreamAt(t, str))
		}
	})

	t.Run("in_flight_factory_no_lock_order_inversion", func(t *testing.T) {
		mockSender := NewMockStreamSender(gomock.NewController(t))
		mockSender.EXPECT().onHasStreamData(gomock.Any(), gomock.Any()).AnyTimes()
		mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()

		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		m := newStreamsMap(
			context.Background(),
			mockSender,
			func(*blockedReport) {},
			func(protocol.StreamType, protocol.StreamNum) {},
			func(id protocol.StreamID) *streamFlowController {
				once.Do(func() {
					close(entered)
					<-release
				})
				return newTestStreamFlowControllerWithSendWindow(id, 1)
			},
			1,
			1,
			protocol.PerspectiveClient,
		)
		m.HandleTransportParameters(&wire.TransportParameters{
			MaxBidiStreamNum:    10,
			EnableResetStreamAt: true,
		})

		openDone := make(chan struct{})
		var openErr error
		go func() {
			defer close(openDone)
			_, openErr = m.OpenStream()
		}()

		<-entered
		resetDone := make(chan struct{})
		go func() {
			defer close(resetDone)
			m.ResetFor0RTT()
		}()
		// Wait until ResetFor0RTT holds m.mutex and blocks on the held sub-map lock.
		for m.mutex.TryLock() {
			m.mutex.Unlock()
			runtime.Gosched()
		}

		close(release)
		<-openDone
		<-resetDone
		require.NoError(t, openErr)
	})
}

func supportsResetStreamAt(t *testing.T, str *Stream) bool {
	t.Helper()
	_, err := str.Write([]byte{0})
	require.NoError(t, err)
	str.SetReliableBoundary()
	str.CancelWrite(0)
	frame, ok, _ := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	reset, ok := frame.Frame.(*wire.ResetStreamFrame)
	require.True(t, ok)
	return reset.ReliableSize > 0
}

func sendStreamSupportsResetStreamAt(t *testing.T, str *SendStream) bool {
	t.Helper()
	_, err := str.Write([]byte{0})
	require.NoError(t, err)
	str.SetReliableBoundary()
	str.CancelWrite(0)
	frame, ok, _ := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	reset, ok := frame.Frame.(*wire.ResetStreamFrame)
	require.True(t, ok)
	return reset.ReliableSize > 0
}

func TestStreamsMapRejectedStreamFrame(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		t.Run(fmt.Sprintf("deleted=%t", deleted), func(t *testing.T) {
			m := newStreamsMap(context.Background(), nil, func(*blockedReport) {}, func(protocol.StreamType, protocol.StreamNum) {}, newTestStreamFlowController, 1, 1, protocol.PerspectiveClient)
			id := protocol.FirstOutgoingUniStreamClient
			if deleted {
				id = protocol.FirstIncomingUniStreamClient
				require.NoError(t, m.HandleStreamFrame(&wire.StreamFrame{StreamID: id}, monotime.Now()))
				require.NoError(t, m.DeleteStream(id))
			}
			f := wire.GetStreamFrame()
			f.StreamID, f.Offset, f.Fin = id, 0, false
			f.Data = f.Data[:protocol.MinStreamFrameBufferSize]
			err := m.HandleStreamFrame(f, monotime.Now())
			if deleted {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.StreamStateError})
			}
		})
	}
}
