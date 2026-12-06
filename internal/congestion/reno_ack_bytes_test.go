package congestion

import (
	"testing"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

func TestRenoSlowStartUsesAcknowledgedBytes(t *testing.T) {
	sender := newRenoUndoSender()
	start := sender.GetCongestionWindow()
	ack := renoTestAcker(sender, 0)
	ack(100)
	ack(1200)
	require.EqualValues(t, 1300, sender.GetCongestionWindow()-start)
}

func TestRenoAvoidanceCarriesSurplusByteCredit(t *testing.T) {
	sender := newRenoUndoSender()
	undoSend(sender, 0)
	sender.OnCongestionEvent(undoKey(0), 1200, 1200)
	ack := renoTestAcker(sender, 1)
	for range 11 {
		ack(100)
		ack(1200)
	}
	require.EqualValues(t, 26880, sender.GetCongestionWindow(), "only 14,300 bytes acknowledged")
	for range 10 {
		ack(1200)
	}
	require.EqualValues(t, 26880, sender.GetCongestionWindow(), "580 bytes below threshold")
	ack(600)
	require.EqualValues(t, 28080, sender.GetCongestionWindow(), "20 bytes of surplus")
	for range 23 {
		ack(1200)
	}
	require.EqualValues(t, 28080, sender.GetCongestionWindow())
	ack(460)
	require.EqualValues(t, 29280, sender.GetCongestionWindow(), "surplus contributes to the next increase")
}

func TestRenoAvoidanceKeepsByteCreditAcrossMTUIncrease(t *testing.T) {
	sender := newRenoUndoSender()
	undoSend(sender, 0)
	sender.OnCongestionEvent(undoKey(0), 1200, 1200)
	ack := renoTestAcker(sender, 1)
	ack(1200)
	sender.SetMaxDatagramSize(1400)
	for range 18 {
		ack(1400)
	}
	require.EqualValues(t, 26880, sender.GetCongestionWindow(), "only 26,400 bytes acknowledged")
	ack(480)
	require.EqualValues(t, 28280, sender.GetCongestionWindow(), "increase uses the new maximum datagram size")
}

func renoTestAcker(sender *cubicSender, pn protocol.PacketNumber) func(protocol.ByteCount) {
	return func(size protocol.ByteCount) {
		key := undoKey(pn)
		flight := sender.GetCongestionWindow()
		sender.OnPacketSent(0, flight, key, size, true, false)
		sender.OnPacketAcked(key, size, flight, 0)
		pn++
	}
}

func TestRenoCutbackClearsActiveByteCredit(t *testing.T) {
	sender := newRenoUndoSender()
	undoSend(sender, 0)
	sender.OnCongestionEvent(undoKey(0), 1200, 1200)
	ackBeforeCut := renoTestAcker(sender, 1)
	for range 10 {
		ackBeforeCut(1200)
	}
	undoSend(sender, 11)
	sender.OnCongestionEvent(undoKey(11), 1200, 1200)
	ackAfterCut := renoTestAcker(sender, 12)
	for range 6 {
		ackAfterCut(1200)
	}
	require.EqualValues(t, 18816, sender.GetCongestionWindow(), "only the new flight earns credit")
}
