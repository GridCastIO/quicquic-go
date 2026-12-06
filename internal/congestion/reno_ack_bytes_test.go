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

func TestRenoJumboProbeRaisesMinimumWindow(t *testing.T) {
	sender := newRenoUndoSender()
	for i := range 8 {
		pn := protocol.PacketNumber(i)
		undoSend(sender, pn)
		sender.OnCongestionEvent(undoKey(pn), 1200, sender.GetCongestionWindow())
	}
	require.EqualValues(t, 2400, sender.GetCongestionWindow())

	// ACK processing credits the probe before applying the discovered MTU.
	ack := renoTestAcker(sender, 8)
	ack(5000)
	sender.SetMaxDatagramSize(5000)
	require.EqualValues(t, 10000, sender.GetCongestionWindow())

	// The probe left 2,600 bytes after spending the old 2,400-byte window.
	ack(5000)
	ack(2399)
	require.EqualValues(t, 10000, sender.GetCongestionWindow())
	ack(1)
	require.EqualValues(t, 15000, sender.GetCongestionWindow(), "retain credit across the minimum-window increase")
}

func TestRenoJumboPMTUIncreaseDistinguishesACKGrowthForUndo(t *testing.T) {
	for _, tc := range []struct {
		name                string
		acksBeforeProbe     []protocol.ByteCount
		bytesToNextIncrease protocol.ByteCount
	}{
		{name: "restore saved credit after floor increase", bytesToNextIncrease: 8800},
		{name: "keep active credit after real growth", acksBeforeProbe: []protocol.ByteCount{1200, 1200, 1200}, bytesToNextIncrease: 8922},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := newRenoUndoSender()
			for i := range 6 {
				pn := protocol.PacketNumber(i)
				undoSend(sender, pn)
				sender.OnCongestionEvent(undoKey(pn), 1200, sender.GetCongestionWindow())
			}
			renoTestAcker(sender, 6)(1200)
			require.EqualValues(t, 4517, sender.GetCongestionWindow())
			undoSend(sender, 7)
			sender.OnCongestionEvent(undoKey(7), 1200, sender.GetCongestionWindow())

			ack := renoTestAcker(sender, 8)
			for _, size := range tc.acksBeforeProbe {
				ack(size)
			}
			ack(5000)
			sender.SetMaxDatagramSize(5000)
			sender.OnSpuriousLoss(undoKey(7))
			require.EqualValues(t, 10000, sender.GetCongestionWindow())

			ack(5000)
			ack(tc.bytesToNextIncrease - 5001)
			require.EqualValues(t, 10000, sender.GetCongestionWindow())
			ack(1)
			require.EqualValues(t, 15000, sender.GetCongestionWindow())
		})
	}
}
