package congestion

import (
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

// Keep the reducer seam: registrations freeze delivery state, then a logical
// ACK supplies independently chosen capacity and raw RTT observations.
func probeRTTAck(x *bbrProbeTrace, elapsed, rtt time.Duration, rate uint64, flight protocol.ByteCount) {
	x.b.Feedback(probeRTTEvent(x, elapsed, rtt, rate, flight))
}

func probeRTTEvent(x *bbrProbeTrace, elapsed, rtt time.Duration, rate uint64, flight protocol.ByteCount) FeedbackEvent {
	x.now = x.now.Add(elapsed)
	x.ordinal++
	p := PacketInfo{Ordinal: x.ordinal, PathGeneration: x.b.pathGeneration, SampleGeneration: x.b.sampleGeneration, Length: 1200, AckEliciting: true, RegistrationValid: true, SendTime: x.now.Add(-rtt), Delivery: DeliverySnapshot{Delivered: x.delivered, Valid: true, PostInFlight: flight + 1200}}
	x.b.Sent(SendEvent{Packet: p, PriorInFlight: flight, PostInFlight: flight + 1200})
	x.delivered += 1200
	return FeedbackEvent{PathGeneration: p.PathGeneration, SampleGeneration: p.SampleGeneration, Time: x.now, HasAck: true, RawRTT: rtt, PriorInFlight: flight + 1200, PostInFlight: flight, Acked: []PacketInfo{p}, Delivery: DeliverySample{Delivered: x.delivered, Ordinal: p.Ordinal, BytesPerSecond: rate, Interval: rtt, Valid: true}}
}

func TestBBRProbeRTTExpiredQueuedSample(t *testing.T) {
	x := newBBRProbeTrace()
	x.cruise()
	// The old model has 100kB/s and 100ms: half BDP is 5000 bytes.
	// The single ten-second minimum-RTT filter expires on an ACK carrying
	// inflated RTT and bandwidth samples.
	probeRTTAck(x, 11*time.Second, time.Second, 200000, 9000)
	require.EqualValues(t, 5000, x.b.GetCongestionWindow(), "entry uses the pre-update model, not the queued sample")
	require.EqualValues(t, 200000, x.b.PacingRate(), "ProbeRTT pacing gain is one")
	probeRTTAck(x, 2*time.Second, 2*time.Second, 300000, 9000)
	require.EqualValues(t, 5000, x.b.GetCongestionWindow(), "later inflated estimates cannot raise the saved cap")
}

func TestBBRProbeRTTLongRoundGate(t *testing.T) {
	for _, originless := range []bool{false, true} {
		t.Run(map[bool]string{false: "rejected rate", true: "originless rate"}[originless], func(t *testing.T) {
			x := newBBRProbeTrace()
			x.cruise()
			probeRTTAck(x, 11*time.Second, 200*time.Millisecond, 100000, 0)
			e := probeRTTEvent(x, 201*time.Millisecond, 100*time.Millisecond, 1, 0)
			e.Delivery.Valid = false
			if originless {
				e.Acked[0].Delivery.Valid = false
			}
			x.b.Feedback(e)
			require.False(t, x.b.InProbeRTT(), "a fresh ordinary receipt completes the probe round independently of rate validity")
			require.EqualValues(t, 100000, x.b.PacingRate(), "rejected rate cannot lower the bandwidth estimate")
		})
	}

	for _, startup := range []bool{false, true} {
		t.Run(map[bool]string{false: "return to Cruise", true: "return to Startup"}[startup], func(t *testing.T) {
			x := newBBRProbeTrace()
			rate := uint64(100000)
			if startup {
				rate = 10000
				probeRTTAck(x, time.Second, time.Second, rate, 100000)
			} else {
				x.cruise()
			}
			cap := protocol.ByteCount(5000)
			probeRTTAck(x, 11*time.Second, 2*time.Second, rate, cap)
			require.Equal(t, cap, x.b.GetCongestionWindow())
			boundary := x.delivered
			// Receipt of a packet registered before the hold is not its new round.
			x.now = x.now.Add(201 * time.Millisecond)
			x.delivered += 1200
			p := PacketInfo{Ordinal: x.ordinal, AckEliciting: true, Delivery: DeliverySnapshot{Delivered: boundary - 1200, Valid: true}}
			e := FeedbackEvent{Time: x.now, HasAck: true, PostInFlight: 0, Acked: []PacketInfo{p}, Delivery: DeliverySample{Delivered: x.delivered, Ordinal: p.Ordinal, BytesPerSecond: rate, Interval: time.Second, Valid: true}}
			x.b.Feedback(e)
			require.Equal(t, cap, x.b.GetCongestionWindow(), "elapsed hold alone cannot complete a long round")
			probeRTTAck(x, 2*time.Second, 2*time.Second, rate, 0)
			require.Greater(t, x.b.GetCongestionWindow(), cap, "both conditions restore the saved window")
			require.Equal(t, startup, x.b.InSlowStart())
		})
	}
}

func TestBBRProbeRTTSizeAndReset(t *testing.T) {
	t.Run("temporary size floor preserves cap with inflated target", func(t *testing.T) {
		x := newBBRProbeTrace()
		x.cruise()
		probeRTTAck(x, 11*time.Second, time.Second, 200000, 9000)
		require.EqualValues(t, 5000, x.b.GetCongestionWindow())
		x.b.SetMaxDatagramSize(1400)
		require.EqualValues(t, 5600, x.b.GetCongestionWindow(), "current four-packet floor")
		x.b.SetMaxDatagramSize(1200)
		require.EqualValues(t, 5000, x.b.GetCongestionWindow(), "temporary floor cannot enlarge the saved byte cap")
	})

	t.Run("non-probe size refresh preserves ACK-owned caps", func(t *testing.T) {
		x := newBBRProbeTrace()
		x.up(t)
		before := x.b.GetCongestionWindow()
		x.lose(20000, SendUnknown)
		x.b.SetMaxDatagramSize(1200)
		require.Equal(t, before, x.b.GetCongestionWindow(), "same-size sends do not apply pending non-probe loss caps")
		x.ack(100000, 20000, SendUnknown)
		require.Less(t, x.b.GetCongestionWindow(), before, "the ACK still applies the learned loss cap")
	})

	for _, action := range []string{"size", "reset", "close", "sampling fence"} {
		t.Run(action, func(t *testing.T) {
			x := newBBRProbeTrace()
			x.cruise()
			probeRTTAck(x, 11*time.Second, 200*time.Millisecond, 100000, 0)
			require.EqualValues(t, 5000, x.b.GetCongestionWindow())
			switch action {
			case "size":
				x.b.SetMaxDatagramSize(1400)
				require.EqualValues(t, 5600, x.b.GetCongestionWindow(), "current four-packet floor")
				x.b.SetMaxDatagramSize(1200)
				require.EqualValues(t, 5000, x.b.GetCongestionWindow(), "size updates still apply the saved probe cap")
			case "reset":
				x.b.Reset(1, 1, x.delivered)
				x.b.Feedback(FeedbackEvent{Time: x.now.Add(time.Second), HasAck: true, Delivery: DeliverySample{Delivered: x.delivered + 1200, Valid: true}})
				require.EqualValues(t, 12000, x.b.GetCongestionWindow(), "old feedback cannot restore disposed state")
				require.True(t, x.b.InSlowStart())
				probeRTTAck(x, 20*time.Second, 300*time.Millisecond, 100000, 0)
				require.Greater(t, x.b.GetCongestionWindow(), protocol.ByteCount(5000), "a fresh model has no inherited probe deadline")
			case "close":
				x.b.Close()
				probeRTTAck(x, time.Second, 100*time.Millisecond, 100000, 0)
				require.Zero(t, x.b.GetCongestionWindow())
			case "sampling fence":
				x.b.Sent(SendEvent{Packet: PacketInfo{SampleGeneration: 1, RegistrationValid: true, Delivery: DeliverySnapshot{Delivered: x.delivered}}})
				probeRTTAck(x, time.Second, 100*time.Millisecond, 100000, 0)
				require.Greater(t, x.b.GetCongestionWindow(), protocol.ByteCount(5000), "a fresh qualifying round can finish the same path's probe")
			}
		})
	}
}

func TestBBRProbeRTTSendSideExitGate(t *testing.T) {
	for _, roundDone := range []bool{false, true} {
		t.Run(map[bool]string{false: "no qualifying round", true: "completed round"}[roundDone], func(t *testing.T) {
			x := newBBRProbeTrace()
			x.cruise()
			probeRTTAck(x, 11*time.Second, 200*time.Millisecond, 100000, 0)
			holdStart := x.now
			if roundDone {
				probeRTTAck(x, 100*time.Millisecond, 100*time.Millisecond, 100000, 0)
			}
			for _, offset := range []time.Duration{199 * time.Millisecond, 200 * time.Millisecond, 201 * time.Millisecond} {
				x.b.BeforeSend(holdStart.Add(offset), true)
				if roundDone && offset > 200*time.Millisecond {
					require.False(t, x.b.InProbeRTT())
					require.Greater(t, x.b.GetCongestionWindow(), protocol.ByteCount(5000))
				} else {
					require.True(t, x.b.InProbeRTT(), "send resume uses the same strict time-plus-round gate")
				}
			}
		})
	}
}

func TestBBRProbeRTTRisingBase(t *testing.T) {
	x := newBBRProbeTrace()
	x.cruise()
	// A real increase in propagation delay replaces the expired minimum on the
	// expiry ACK, but the saved pre-expiration cap bounds that first probe.
	// The next probe, ten seconds after the exit stamp, uses the new minimum.
	for _, want := range []protocol.ByteCount{5000, 10000, 10000} {
		probeRTTAck(x, 10*time.Second+time.Nanosecond, 200*time.Millisecond, 100000, 0)
		require.True(t, x.b.InProbeRTT())
		require.Equal(t, want, x.b.GetCongestionWindow())
		probeRTTAck(x, 201*time.Millisecond, 200*time.Millisecond, 100000, 0)
		require.False(t, x.b.InProbeRTT())
	}
	t.Run("qualification and cadence", func(t *testing.T) {
		x := newBBRProbeTrace()
		probeRTTAck(x, 100*time.Millisecond, 100*time.Millisecond, 100000, 0)
		stamp := x.now
		// A timer is not an RTT observation, even if it has a RawRTT value.
		x.b.Feedback(FeedbackEvent{Time: stamp.Add(time.Second), RawRTT: time.Nanosecond})
		x.now = stamp
		probeRTTAck(x, 10*time.Second, 200*time.Millisecond, 100000, 0)
		require.False(t, x.b.InProbeRTT(), "the single ten-second filter boundary is strict")
		e := probeRTTEvent(x, time.Nanosecond, 200*time.Millisecond, 100000, 0)
		e.RawRTT = 0 // no new eligible measurement; do not re-read recovery's estimate
		x.b.Feedback(e)
		require.True(t, x.b.InProbeRTT(), "expiry without a sample still enters")
		require.Equal(t, 100*time.Millisecond, x.b.minimumRTT, "no sample keeps the old minimum")
		require.EqualValues(t, 5000, x.b.GetCongestionWindow())
		// Draft-07's UpdateMinRTT() re-saves BBR.probe_rtt_cwnd on every ACK
		// while the filter stays expired, each time from the pre-update model.
		noSample := func(rate uint64) {
			e := probeRTTEvent(x, time.Millisecond, 100*time.Millisecond, rate, 0)
			e.RawRTT = 0
			x.b.Feedback(e)
		}
		noSample(200000)
		require.EqualValues(t, 5000, x.b.probeRTTCap, "the save precedes this ACK's bandwidth update")
		require.EqualValues(t, 5000, x.b.GetCongestionWindow())
		noSample(200000)
		require.True(t, x.b.InProbeRTT())
		require.EqualValues(t, 10000, x.b.probeRTTCap, "the still-expired filter re-saves the cap")
		require.EqualValues(t, 6200, x.b.GetCongestionWindow(), "the window regrows one packet per ACK toward it")
		probeRTTAck(x, time.Millisecond, 100*time.Millisecond, 100000, 0)
		require.Equal(t, x.now, x.b.minimumStamp, "a sample ends the expiry")
		for range 8 {
			probeRTTAck(x, time.Millisecond, 100*time.Millisecond, 400000, 0)
		}
		require.True(t, x.b.InProbeRTT())
		require.EqualValues(t, 10000, x.b.probeRTTCap, "once the filter is fresh the saved cap holds")
		require.EqualValues(t, 10000, x.b.GetCongestionWindow(), "a higher current target cannot exceed it")
	})
	t.Run("steady path probes ten seconds after exit", func(t *testing.T) {
		x := newBBRProbeTrace()
		x.cruise()
		probeRTTAck(x, 10*time.Second+time.Nanosecond, 100*time.Millisecond, 100000, 0)
		probeRTTAck(x, 201*time.Millisecond, 100*time.Millisecond, 100000, 0)
		require.False(t, x.b.InProbeRTT())
		exit := x.now
		// Equal samples never refresh the minimum's stamp; only exit does.
		for x.now < exit.Add(10*time.Second) {
			probeRTTAck(x, 500*time.Millisecond, 100*time.Millisecond, 100000, 0)
			require.False(t, x.b.InProbeRTT(), "probed %v after exit", x.now.Sub(exit))
		}
		require.Equal(t, exit.Add(10*time.Second), x.now)
		probeRTTAck(x, time.Nanosecond, 100*time.Millisecond, 100000, 0)
		require.True(t, x.b.InProbeRTT())
	})
}

func TestBBRProbeRTTAlreadyInflatedCap(t *testing.T) {
	x := newBBRProbeTrace()
	for range 4 {
		probeRTTAck(x, time.Second, time.Second, 100000, 100000)
	}
	probeRTTAck(x, time.Second, time.Second, 100000, 0)
	// An already inflated measured minimum is not known propagation truth.
	// The safeguard preserves its 50kB half-BDP estimate, not a four-M drain.
	probeRTTAck(x, 11*time.Second, 2*time.Second, 100000, 60000)
	require.True(t, x.b.InProbeRTT())
	require.EqualValues(t, 50000, x.b.probeRTTCap)
	require.False(t, x.b.probeRTTRoundDone)
	probeRTTAck(x, 100*time.Millisecond, 50*time.Millisecond, 100000, 60000)
	require.EqualValues(t, 4800, x.b.GetCongestionWindow(), "a smaller fresh estimate lowers the target")
	// Draft-07 recomputes min(current, saved) on every bound, with no ratchet:
	// a later burst sample raises the current target, and ACK growth follows.
	probeRTTAck(x, 100*time.Millisecond, 2*time.Second, 300000, 60000)
	require.EqualValues(t, 6000, x.b.GetCongestionWindow())
	for range 60 {
		probeRTTAck(x, 100*time.Millisecond, 2*time.Second, 4000000, 60000)
		require.LessOrEqual(t, x.b.GetCongestionWindow(), protocol.ByteCount(50000), "never above the saved cap")
	}
	require.EqualValues(t, 50000, x.b.GetCongestionWindow(), "the saved cap, not the 50ms minimum, bounds the probe")
	require.True(t, x.b.InProbeRTT())
}

func TestBBRProbeRTTRestoreBounds(t *testing.T) {
	for _, startup := range []bool{false, true} {
		t.Run(map[bool]string{false: "in-probe loss to Cruise", true: "in-probe loss to Startup"}[startup], func(t *testing.T) {
			x := newBBRProbeTrace()
			if startup {
				probeRTTAck(x, 100*time.Millisecond, 100*time.Millisecond, 100000, 0)
			} else {
				x.cruise()
			}
			saved := x.b.GetCongestionWindow()
			probeRTTAck(x, 11*time.Second, 200*time.Millisecond, 100000, 0)
			x.lose(3000, SendUnknown)
			probeRTTAck(x, 201*time.Millisecond, 200*time.Millisecond, 100000, 0)
			require.False(t, x.b.InProbeRTT())
			require.Equal(t, startup, x.b.InSlowStart())
			require.GreaterOrEqual(t, x.b.GetCongestionWindow(), saved, "a discarded probe-era short-term bound cannot suppress restoration")
		})
	}

	for _, pending := range []protocol.ByteCount{-1, 9000} {
		t.Run(map[protocol.ByteCount]string{-1: "unknown local debt", 9000: "pending local debt"}[pending], func(t *testing.T) {
			x := newBBRProbeTrace()
			x.cruise()
			e := probeRTTEvent(x, 11*time.Second, 200*time.Millisecond, 100000, 0)
			e.PendingLocal = pending
			x.b.Feedback(e)
			e = probeRTTEvent(x, time.Second, 200*time.Millisecond, 100000, 0)
			e.PendingLocal = pending
			x.b.Feedback(e)
			require.True(t, x.b.InProbeRTT(), "low recovery flight alone cannot start the hold")
			probeRTTAck(x, time.Second, 200*time.Millisecond, 100000, 0)
			require.True(t, x.b.InProbeRTT(), "the hold starts only after pending work fits")
			probeRTTAck(x, 201*time.Millisecond, 200*time.Millisecond, 100000, 0)
			require.False(t, x.b.InProbeRTT())
		})
	}
	t.Run("loss cap and restoration", func(t *testing.T) {
		x := newBBRProbeTrace()
		x.up(t)
		x.lose(20000, SendUnknown)
		x.ackFlight(100000, 20000, 18000, SendUnknown)
		cap := x.b.GetCongestionWindow()
		probeRTTAck(x, 11*time.Second, 200*time.Millisecond, 100000, 0)
		probeRTTAck(x, 201*time.Millisecond, 200*time.Millisecond, 100000, 0)
		require.False(t, x.b.InProbeRTT())
		require.Less(t, x.b.GetCongestionWindow(), cap, "Cruise restoration still respects long-term headroom")
		require.Greater(t, x.b.GetCongestionWindow(), protocol.ByteCount(5000))
	})
}
