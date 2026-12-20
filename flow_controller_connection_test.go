package quic

import (
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestConnectionFlowControlWindowUpdate(t *testing.T) {
	fc := newConnectionFlowController(
		100, // initial receive window
		100, // max receive window
		nil,
		utils.NewRTTStats(),
		utils.DefaultLogger,
	)
	require.False(t, fc.AddBytesRead(1))
	require.Zero(t, fc.GetWindowUpdate(monotime.Now()))
	require.True(t, fc.AddBytesRead(99))
	require.Equal(t, protocol.ByteCount(200), fc.GetWindowUpdate(monotime.Now()))
}

func TestConnectionWindowAutoTuningNotAllowed(t *testing.T) {
	// the RTT is 1 second
	rttStats := utils.NewRTTStats()
	rttStats.UpdateRTT(time.Second, 0)
	require.Equal(t, time.Second, rttStats.SmoothedRTT())

	callbackCalledWith := protocol.InvalidByteCount
	fc := newConnectionFlowController(
		100, // initial receive window
		150, // max receive window
		func(size protocol.ByteCount) bool {
			callbackCalledWith = size
			return false
		},
		rttStats,
		utils.DefaultLogger,
	)
	now := monotime.Now()
	require.NoError(t, fc.IncrementHighestReceived(100, now))
	fc.AddBytesRead(90)
	require.Equal(t, protocol.InvalidByteCount, callbackCalledWith)
	require.Equal(t, protocol.ByteCount(90+100), fc.GetWindowUpdate(now.Add(time.Millisecond)))
	require.Equal(t, protocol.ByteCount(150-100), callbackCalledWith)
}

func TestConnectionFlowControlViolation(t *testing.T) {
	fc := newConnectionFlowController(100, 100, nil, utils.NewRTTStats(), utils.DefaultLogger)
	require.NoError(t, fc.IncrementHighestReceived(40, monotime.Now()))
	require.NoError(t, fc.IncrementHighestReceived(60, monotime.Now()))
	err := fc.IncrementHighestReceived(1, monotime.Now())
	var terr *qerr.TransportError
	require.ErrorAs(t, err, &terr)
	require.Equal(t, qerr.FlowControlError, terr.ErrorCode)
}

func TestConnectionFlowControllerReset(t *testing.T) {
	fc := newConnectionFlowController(0, 0, nil, utils.NewRTTStats(), utils.DefaultLogger)
	fc.UpdateSendWindow(100)
	require.True(t, fc.TryAddBytesSent(10))
	require.Equal(t, protocol.ByteCount(90), fc.SendWindowSize())
	fc.Reset()
	require.Zero(t, fc.SendWindowSize())
}

func TestConnectionFlowControllerBlockedOffsets(t *testing.T) {
	fc := newConnectionFlowController(0, 0, nil, utils.NewRTTStats(), utils.DefaultLogger)
	check := func(wantBlocked bool, wantOffset protocol.ByteCount) {
		t.Helper()
		r := fc.newBlockedReport()
		if !wantBlocked {
			require.Nil(t, r)
			return
		}
		require.NotNil(t, r)
		require.Equal(t, &wire.DataBlockedFrame{MaximumData: wantOffset}, r.frame)
	}

	check(true, 0)
	check(false, 0)
	fc.Reset()
	check(true, 0)
	check(false, 0)
	require.True(t, fc.UpdateSendWindow(8))
	check(false, 0)
	require.True(t, fc.TryAddBytesSent(8))
	check(true, 8)
	check(false, 0)
	fc.Reset()
	check(true, 0)
	check(false, 0)
}
