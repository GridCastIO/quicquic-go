package quic

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/stretchr/testify/require"
)

func TestBBRPacingQuantumAndDeadline(t *testing.T) {
	now := monotime.Now()
	at := func(ns int64) monotime.Time { return now.Add(time.Duration(ns)) }
	for _, tc := range []struct {
		name          string
		rate          uint64
		size, quantum protocol.ByteCount
		fill          int64 // ns for credit to rise from zero to Q
	}{
		{"floor", 1_000_000, 1200, 2400, 2424243},
		{"floor larger MTU", 1_000_000, 1300, 2600, 2626263},
		{"rate derived", 10_000_000, 1200, 9900, 1000000},
		{"capped", 100_000_000, 1200, 65536, 661980},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newBBRSendPolicy(tc.rate, tc.size, now)
			require.Equal(t, tc.quantum, p.quantum)
			require.Equal(t, tc.quantum, p.budget(now))
			require.Zero(t, p.deadline(tc.size, now), "covered admissions are not paced")
			p.sent(tc.quantum, now)
			require.Equal(t, at(tc.fill), p.deadline(tc.size, now), "a short admission waits for a full quantum")
			require.Equal(t, tc.quantum-1, p.budget(at(tc.fill-1)))
			require.Equal(t, tc.quantum, p.budget(at(tc.fill)))
			require.Equal(t, tc.quantum, p.budget(now.Add(time.Second)), "delayed wakeups accumulate at most Q")
		})
	}

	t.Run("fractional credit", func(t *testing.T) {
		p := newBBRSendPolicy(1_000_000, 1200, now)
		p.sent(2400, now)
		// 1199.99979 bytes of credit: still short of M, and the target stays Q.
		require.EqualValues(t, 1199, p.budget(at(1212121)))
		require.Equal(t, at(2424243), p.deadline(1200, at(1212121)))
		// Admission is unchanged: once credit covers M, an opportunity may send it.
		require.EqualValues(t, 1200, p.budget(at(1212122)))
		require.Zero(t, p.deadline(1200, at(1212122)))
		p.sent(1200, at(1212122))
		// The retained 0.00078 bytes shorten the wait for Q by one nanosecond.
		require.Equal(t, at(1212122+2424242), p.deadline(1200, at(1212122)))
	})

	t.Run("rate and quantum decreases", func(t *testing.T) {
		p := newBBRSendPolicy(100_000_000, 1200, now)
		p.update(1_000_000, 1200, now)
		require.EqualValues(t, 2400, p.budget(now), "unused credit is clamped immediately")
		p = newBBRSendPolicy(100_000_000, 1200, now)
		p.sent(65536, now)
		p.update(1_000_000, 1200, now)
		require.Equal(t, at(2424243), p.deadline(1200, now), "the wait targets the decreased Q")
		p = newBBRSendPolicy(1_000_000, 1300, now)
		p.sent(2600, now)
		p.update(1_000_000, 1200, now)
		require.EqualValues(t, 2400, p.quantum)
		require.Equal(t, at(2424243), p.deadline(1200, now))
		require.EqualValues(t, 2400, p.budget(at(2424243)))
	})

	t.Run("probes", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			probe         protocol.ByteCount
			after, refill int64 // credit (bytes) after a probe sent at full Q; ns until Q again
		}{
			{"below Q", 1300, 1100, 1313132},
			{"equal to Q", 2400, 0, 2424243},
			{"above Q", 7000, -4600, 7070708},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p := newBBRSendPolicy(1_000_000, 1200, now)
				admission := min(tc.probe, p.quantum)
				require.Zero(t, p.deadline(admission, now))
				p.sentProbe(tc.probe, now)
				require.Equal(t, tc.after*1e9, p.tokens, "post-send credit or debt")
				if tc.after >= 1200 {
					require.Zero(t, p.deadline(1200, now), "ordinary sends may use remaining credit")
				} else {
					require.Equal(t, at(tc.refill), p.deadline(1200, now), "debt drains, then Q accrues")
				}
				require.Equal(t, at(tc.refill), p.deadline(admission, now), "a short probe waits for Q")
				require.Equal(t, p.quantum, p.budget(at(tc.refill)))
			})
		}
	})
}

func TestBBRPendingCreditWorkerOwned(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		conn := NewMockSendConn(ctrl)
		q := newSendQueue(conn, nil)
		credit := newLocalSendCredit()
		blocked := make(chan struct{})
		conn.EXPECT().Write(gomock.Any(), uint16(0), protocol.ECNNon).DoAndReturn(func([]byte, uint16, protocol.ECN) error { <-blocked; return nil })
		reservation := credit.reserve(1200, 2400, true, false)
		require.NotNil(t, reservation)
		buf := getPacketWithContents(make([]byte, 1200))
		q.Send(buf, 0, protocol.ECNNon, sendMetadata{credit: reservation})
		go func() { require.NoError(t, q.Run()) }()
		synctest.Wait()
		require.NotNil(t, credit.reserve(1200, 2400, true, false))
		require.Nil(t, credit.reserve(1, 2400, true, false), "dequeue must not return credit")
		close(blocked)
		synctest.Wait()
		require.NotNil(t, credit.reserve(1200, 2400, true, false), "completion must return credit")
		q.Close()
		require.Zero(t, buf.refCount)
	})

	t.Run("coalesced physical payload", func(t *testing.T) {
		c := newHandshakeEmissionConnection(t, true).conn
		now := monotime.Now()
		c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
		c.retransmissionQueue.addInitial(&wire.PingFrame{})
		c.cryptoStreamManager.handshakeStream.Write([]byte("coalesced data"))
		require.True(t, c.triggerSending(now).progress)
		entry := <-c.emission.queue.(*sendQueue).queue
		defer entry.release()
		hdrs, _ := parsePacket(t, entry.buf.Data)
		require.Len(t, hdrs, 2)
		require.Equal(t, entry.buf.Len(), c.emission.bbr.credit.pending)
		require.Equal(t, protocol.ByteCount(2400)-entry.buf.Len(), c.emission.bbr.budget(now))
	})
	t.Run("ACK does not spend ordinary credit", func(t *testing.T) {
		c := newEmissionTestConnection(t, false).conn
		now := monotime.Now()
		c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
		require.NoError(t, c.receivedPacketHandler.ReceivedPacket(4, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		require.NoError(t, c.receivedPacketHandler.ReceivedPacket(5, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		require.True(t, c.triggerSending(now).progress)
		entry := <-c.emission.queue.(*sendQueue).queue
		defer entry.release()
		require.EqualValues(t, 2400, c.emission.bbr.budget(now))
		require.Equal(t, entry.buf.Len(), c.emission.bbr.credit.pending)
	})
	t.Run("ACK and PTO exemptions", func(t *testing.T) {
		c := newEmissionTestConnection(t, false).conn
		now := monotime.Now()
		c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
		p := c.emission.bbr
		q := c.emission.queue.(*sendQueue)
		defer func() {
			for len(q.queue) > 0 {
				(<-q.queue).release()
			}
		}()
		require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("outstanding data")}))
		require.True(t, c.triggerSending(now).progress)
		alarm := c.sentPacketHandler.GetLossDetectionTimeout()
		_, err := c.sentPacketHandler.OnLossDetectionTimeout(alarm)
		require.NoError(t, err)
		p.sent(p.budget(alarm), alarm)
		before := p.credit.pending
		require.True(t, c.triggerSending(alarm).progress, "PTO bypasses exhausted ordinary pacing")
		require.Greater(t, p.credit.pending, before)
		require.Zero(t, p.budget(alarm))
		// Consume the remaining authorized PTO; after that only ACK traffic is exempt.
		require.True(t, c.triggerSending(alarm).progress)
		require.NoError(t, c.receivedPacketHandler.ReceivedPacket(4, protocol.ECNNon, protocol.Encryption1RTT, alarm, true))
		require.NoError(t, c.receivedPacketHandler.ReceivedPacket(5, protocol.ECNNon, protocol.Encryption1RTT, alarm, true))
		result := c.triggerSending(alarm)
		require.NoError(t, result.err)
		require.True(t, result.progress)
		require.Equal(t, emissionPaced, result.stop)
		require.Zero(t, p.budget(alarm))
	})
}

func TestBBRPendingCreditConcurrentDrainRefill(t *testing.T) {
	for _, gso := range []bool{false, true} {
		t.Run(fmt.Sprint(gso), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tc := newEmissionTestConnection(t, gso)
				c := tc.conn
				now := monotime.Now()
				c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
				// Full datagrams make the physical-byte bound visible at the real packer.
				for range 6 {
					require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, 1187)}))
				}
				release := make(chan struct{})
				tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func([]byte, uint16, protocol.ECN) error { <-release; return nil }).AnyTimes()
				q := c.emission.queue.(*sendQueue)
				go func() { require.NoError(t, q.Run()) }()
				t.Cleanup(func() {
					select {
					case <-release:
					default:
						close(release)
					}
					q.Close()
				})
				for range 6 {
					require.NoError(t, c.emission.send(now, true).err)
				}
				synctest.Wait()
				now = now.Add(3 * time.Millisecond)
				for range 6 {
					require.NoError(t, c.emission.send(now, true).err)
				}
				synctest.Wait()
				result := c.emission.send(now.Add(3*time.Millisecond), true)
				require.Equal(t, emissionQueueFull, result.stop)
				require.NotNil(t, result.available, "byte credit must return a wakeup even with queue slots free")
				require.NotNil(t, c.datagramQueue.Peek(), "credit refusal must precede destructive packing")
				require.EqualValues(t, 4800, c.emission.bbr.credit.pending)
				close(release)
				synctest.Wait()
				require.Zero(t, c.emission.bbr.credit.pending)
				require.NoError(t, c.emission.send(now.Add(6*time.Millisecond), true).err)
				synctest.Wait()
			})
		})
	}

	t.Run("whole datagram window allowance", func(t *testing.T) {
		c := newEmissionTestConnection(t, false).conn
		now := monotime.Now()
		c.emission.bbr = newBBRSendPolicy(100_000_000, 1200, now)
		q := c.emission.queue.(*sendQueue)
		defer func() {
			for len(q.queue) > 0 {
				(<-q.queue).release()
			}
		}()
		require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("window remainder")}))
		require.True(t, c.triggerSending(now).progress)
		(<-q.queue).release()
		for range 100 {
			require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, 1187)}))
			now = now.Add(time.Millisecond)
			result := c.triggerSending(now)
			if result.stop == emissionCongestionLimited {
				_, allowance := c.sentPacketHandler.(boundedRecovery).SendAllowance(now)
				require.Greater(t, allowance, protocol.ByteCount(0))
				require.Less(t, allowance, protocol.ByteCount(1200))
				require.Empty(t, q.queue)
				require.NotNil(t, c.datagramQueue.Peek())
				return
			}
			require.True(t, result.progress)
			(<-q.queue).release()
		}
		t.Fatal("did not reach the real recovery window")
	})
}

func TestBBRPendingCreditPartialAndUnknownProgress(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		t.Run(fmt.Sprint(unknown), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				credit := newLocalSendCredit()
				conn := &fakeBatchSendConn{accept: func(_ int, bufs [][]byte) (int, error) {
					require.Nil(t, credit.reserve(1, 3600, true, false), "worker group retains its reservation")
					if unknown {
						return 1, assert.AnError
					}
					return 1, nil
				}}
				q := newSendQueue(conn, nil)
				var bufs []*packetBuffer
				for i := range 3 {
					b := getPacketWithContents(bytes.Repeat([]byte{byte(i)}, 1200))
					bufs = append(bufs, b)
					q.Send(b, 0, protocol.ECNNon, sendMetadata{credit: credit.reserve(1200, 3600, true, false)})
				}
				var want error
				if unknown {
					want = assert.AnError
				}
				startAndFinishQueue(t, q, want)
				if unknown {
					require.Empty(t, conn.writes)
				} else {
					require.Len(t, conn.writes, 2)
					require.EqualValues(t, 1, conn.writes[0].data[0])
					require.EqualValues(t, 2, conn.writes[1].data[0])
				}
				require.Zero(t, credit.pending)
				for _, b := range bufs {
					require.Zero(t, b.refCount)
				}
			})
		})
	}
}

func TestBBRPendingCreditStoppedAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		credit := newLocalSendCredit()
		conn := NewMockSendConn(gomock.NewController(t))
		q := newSendQueue(conn, nil)
		finish := make(chan struct{})
		conn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func([]byte, uint16, protocol.ECN) error { <-finish; return assert.AnError })
		active := getPacketWithContents([]byte("active"))
		q.Send(active, 0, protocol.ECNNon, sendMetadata{credit: credit.reserve(active.Len(), 1000, true, false)})
		done := make(chan error, 1)
		go func() { done <- q.Run() }()
		synctest.Wait()
		var bufs []*packetBuffer
		for range sendQueueCapacity {
			b := getPacketWithContents([]byte("pending"))
			bufs = append(bufs, b)
			q.Send(b, 0, protocol.ECNNon, sendMetadata{credit: credit.reserve(b.Len(), 1000, true, false)})
		}
		close(finish)
		require.ErrorIs(t, <-done, assert.AnError)
		rejected := getPacketWithContents([]byte("rejected"))
		before := credit.pending
		q.Send(rejected, 0, protocol.ECNNon, sendMetadata{credit: credit.reserve(rejected.Len(), 1000, true, false)})
		require.Equal(t, before, credit.pending)
		require.Zero(t, rejected.refCount)
		q.Close()
		require.Zero(t, credit.pending)
		require.Zero(t, active.refCount)
		for _, b := range bufs {
			require.Zero(t, b.refCount)
		}
	})
}

func TestBBRPendingCreditGSOFallback(t *testing.T) {
	if !platformSupportsGSO {
		t.Skip("sequential GSO fallback requires Linux; hosted Linux gate owns this cell")
	}
	synctest.Test(t, func(t *testing.T) {
		credit := newLocalSendCredit()
		raw := NewMockRawConn(gomock.NewController(t))
		raw.EXPECT().LocalAddr()
		remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
		conn := newSendConn(raw, remote, packetInfo{}, utils.DefaultLogger)
		q := newSendQueue(conn, nil)
		b := getPacketWithContents([]byte("abcdef"))
		raw.EXPECT().WritePacket(b.Data, remote, gomock.Any(), uint16(3), protocol.ECNNon).Return(0, errGSO)
		gomock.InOrder(
			raw.EXPECT().WritePacket([]byte("abc"), remote, gomock.Any(), uint16(0), protocol.ECNNon).DoAndReturn(func([]byte, net.Addr, []byte, uint16, protocol.ECN) (int, error) {
				require.Nil(t, credit.reserve(1, 6, true, false))
				return 3, nil
			}),
			raw.EXPECT().WritePacket([]byte("def"), remote, gomock.Any(), uint16(0), protocol.ECNNon).DoAndReturn(func([]byte, net.Addr, []byte, uint16, protocol.ECN) (int, error) {
				require.Nil(t, credit.reserve(1, 6, true, false))
				return 0, assert.AnError
			}),
		)
		q.Send(b, 3, protocol.ECNNon, sendMetadata{credit: credit.reserve(6, 6, true, false)})
		startAndFinishQueue(t, q, assert.AnError)
		require.Zero(t, credit.pending)
		require.Zero(t, b.refCount)
	})
}

// A bounded GSO opportunity that packs one packet sends it without a segment
// size; a batch keeps it. Local credit and pacing account for the physical
// bytes either way, and the buffer stays in the large tier.
func TestBBRBoundedGSOSegmentSize(t *testing.T) {
	for _, tc := range []struct {
		name     string
		payloads []int
		segment  uint16
		length   protocol.ByteCount // 0: shorter than one full packet
	}{
		{name: "one short packet", payloads: []int{1000}},
		{name: "full-size batch", payloads: []int{1187, 1187, 1187}, segment: 1200, length: 3600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newEmissionTestConnection(t, true).conn
			now := monotime.Now()
			c.emission.bbr = newBBRSendPolicy(100_000_000, 1200, now)
			for _, n := range tc.payloads {
				require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, n)}))
			}
			budget := c.emission.bbr.budget(now)
			require.True(t, c.emission.send(now, true).progress)
			q := c.emission.queue.(*sendQueue)
			require.Len(t, q.queue, 1)
			entry := <-q.queue
			defer entry.release()
			require.Nil(t, c.datagramQueue.Peek(), "one opportunity sends every queued datagram")
			require.Equal(t, tc.segment, entry.gsoSize)
			if tc.length == 0 {
				require.Less(t, entry.buf.Len(), protocol.ByteCount(1200))
			} else {
				require.Equal(t, tc.length, entry.buf.Len())
			}
			require.Equal(t, protocol.MaxLargePacketBufferSize, cap(entry.buf.Data))
			require.Equal(t, entry.buf.Len(), c.emission.bbr.credit.pending, "the reservation is resized to the physical bytes")
			require.Equal(t, budget-entry.buf.Len(), c.emission.bbr.budget(now), "pacing spends the physical bytes")
		})
	}
}

// Exempt traffic never waits for the quantum deadline: with ordinary pacing
// credit spent, it proceeds whenever local credit admits it.
func TestBBRQuantumDeadlineExemptions(t *testing.T) {
	quantumWait := 2424243 * time.Nanosecond // Q = 2400 at 990,000 B/s
	for _, constrained := range []bool{false, true} {
		name := map[bool]string{false: "local credit free", true: "local credit for one packet"}[constrained]
		// constrain leaves exactly M of the 2Q local bound, so an ordinary
		// quantum could not be reserved but one control packet can.
		constrain := func(t *testing.T, p *bbrSendPolicy) {
			if !constrained {
				return
			}
			held := p.credit.reserve(2*p.quantum-p.credit.pending-1200, 2*p.quantum, false, false)
			require.NotNil(t, held)
			t.Cleanup(held.complete)
		}
		t.Run(name, func(t *testing.T) {
			t.Run("ACK", func(t *testing.T) {
				c := newEmissionTestConnection(t, false).conn
				now := monotime.Now()
				c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
				p := c.emission.bbr
				q := c.emission.queue.(*sendQueue)
				p.sent(p.budget(now), now)
				constrain(t, p)
				require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("paced payload")}))
				require.NoError(t, c.receivedPacketHandler.ReceivedPacket(4, protocol.ECNNon, protocol.Encryption1RTT, now, true))
				require.NoError(t, c.receivedPacketHandler.ReceivedPacket(5, protocol.ECNNon, protocol.Encryption1RTT, now, true))
				result := c.triggerSending(now)
				require.NoError(t, result.err)
				require.True(t, result.progress, "ACK proceeds without ordinary credit")
				require.Equal(t, emissionPaced, result.stop)
				require.Equal(t, now.Add(quantumWait), result.deadline, "payload waits for Q")
				require.Len(t, q.queue, 1)
				(<-q.queue).release()
				require.NotNil(t, c.datagramQueue.Peek())
				require.Zero(t, p.budget(now), "ACK is pacing exempt")
			})
			t.Run("PTO", func(t *testing.T) {
				c := newEmissionTestConnection(t, false).conn
				now := monotime.Now()
				c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
				p := c.emission.bbr
				q := c.emission.queue.(*sendQueue)
				defer func() {
					for len(q.queue) > 0 {
						(<-q.queue).release()
					}
				}()
				require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("outstanding data")}))
				require.True(t, c.triggerSending(now).progress)
				alarm := c.sentPacketHandler.GetLossDetectionTimeout()
				_, err := c.sentPacketHandler.OnLossDetectionTimeout(alarm)
				require.NoError(t, err)
				p.sent(p.budget(alarm), alarm)
				constrain(t, p)
				before := len(q.queue)
				result := c.triggerSending(alarm)
				require.NoError(t, result.err)
				require.True(t, result.progress, "authorized PTO proceeds without ordinary credit")
				require.Zero(t, result.deadline)
				require.Len(t, q.queue, before+1)
				require.Zero(t, p.budget(alarm), "PTO is pacing exempt")
			})
			t.Run("path validation", func(t *testing.T) {
				c := newEmissionTestConnection(t, false).conn
				c.perspective = protocol.PerspectiveClient // only clients probe new paths here
				now := monotime.Now()
				c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
				p := c.emission.bbr
				p.sent(p.budget(now), now)
				constrain(t, p)
				pending := p.credit.pending
				raw := NewMockRawConn(gomock.NewController(t))
				tr := &Transport{conn: raw}
				tr.initOnce.Do(func() {})
				raw.EXPECT().WritePacket(gomock.Any(), gomock.Any(), gomock.Any(), uint16(0), gomock.Any()).DoAndReturn(
					func(b []byte, _ net.Addr, _ []byte, _ uint16, _ protocol.ECN) (int, error) { return len(b), nil })
				connID := protocol.ParseConnectionID([]byte{8, 7, 6, 5})
				pm := newPathManagerOutgoing(func(pathID) bool { return true }, func(pathID) (protocol.ConnectionID, bool) { return connID, true }, nil, func() {}, nil)
				pm.paths[1] = &pathOutgoing{tr: tr, probeSent: make(chan struct{}, 1), validated: make(chan struct{}), enablePath: func() error { return nil }}
				pm.pathsToProbe = []pathID{1}
				c.pathManagerOutgoing.Store(pm)
				result := c.triggerSending(now)
				require.NoError(t, result.err)
				require.True(t, result.retry, "path validation proceeds without ordinary credit")
				require.Zero(t, result.deadline)
				require.Empty(t, c.emission.queue.(*sendQueue).queue, "direct probes never enter the ordinary queue")
				require.Equal(t, pending, p.credit.pending)
				require.Zero(t, p.budget(now), "path validation is pacing exempt")
			})
		})
	}
}

func TestBBRPendingCreditRateDecrease(t *testing.T) {
	now := monotime.Now()
	p := newBBRSendPolicy(100_000_000, 1200, now)
	r := p.credit.reserve(9000, 2*p.quantum, true, false)
	require.NotNil(t, r)
	p.update(1_000_000, 1200, now)
	require.EqualValues(t, 2400, p.budget(now))
	require.Nil(t, p.credit.reserve(1200, 2*p.quantum, true, false))
	require.EqualValues(t, 9000, p.credit.pending, "rate reduction cannot erase committed debt")
	r.complete()
	next := p.credit.reserve(1200, 2*p.quantum, true, false)
	require.NotNil(t, next)
	next.complete()
	p.sent(2400, now)
	require.EqualValues(t, 2400, p.budget(now.Add(time.Hour)), "worker delay cannot accumulate catch-up credit")
}

func TestBBRPendingCreditMTUException(t *testing.T) {
	t.Run("pending worker preserves control", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := newEmissionTestConnection(t, false)
			c := tc.conn
			now := monotime.Now()
			c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
			require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("worker owned")}))
			require.True(t, c.triggerSending(now).progress)
			q := c.emission.queue.(*sendQueue)
			release := make(chan struct{})
			var writes []int
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b []byte, _ uint16, _ protocol.ECN) error {
				if len(writes) == 0 {
					<-release
				}
				writes = append(writes, len(b))
				return nil
			}).AnyTimes()
			done := make(chan error, 1)
			go func() { done <- q.Run() }()
			released := false
			defer func() {
				if !released {
					close(release)
				}
				q.Close()
				require.NoError(t, <-done)
			}()
			synctest.Wait()
			c.mtuDiscoverer = newMTUDiscoverer(c.rttStats, 1200, 1400, nil)
			c.mtuDiscoverer.Start(now.Add(-time.Hour))
			require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("ordinary must drain")}))
			require.NoError(t, c.receivedPacketHandler.ReceivedPacket(4, protocol.ECNNon, protocol.Encryption1RTT, now, true))
			require.NoError(t, c.receivedPacketHandler.ReceivedPacket(5, protocol.ECNNon, protocol.Encryption1RTT, now, true))
			before := c.emission.bbr.budget(now)
			result := c.triggerSending(now)
			require.NoError(t, result.err)
			require.True(t, result.progress, "waiting probe isolation must preserve the due ACK")
			require.Len(t, q.queue, 1)
			require.Equal(t, before, c.emission.bbr.budget(now), "ACK remains pacing exempt")
			require.True(t, c.mtuDiscoverer.ShouldSendProbe(now))
			require.NotNil(t, c.datagramQueue.Peek())
			result = c.triggerSending(now)
			require.Equal(t, blockModeCongestionLimited, result.blocked, "ACK/PTO deadlines remain eligible")
			require.NotNil(t, result.available)
			select {
			case <-result.available:
				t.Fatal("unused ACK reservation must not rearm an inadmissible isolated request")
			default:
			}
			close(release)
			released = true
			synctest.Wait()
			require.Zero(t, c.emission.bbr.credit.pending)
			select {
			case <-result.available:
			default:
				t.Fatal("actual completion must wake the waiting probe")
			}
			require.True(t, c.triggerSending(now).progress)
			require.False(t, c.mtuDiscoverer.ShouldSendProbe(now))
			synctest.Wait()
			require.Equal(t, 1300, writes[len(writes)-1])
			require.NotNil(t, c.datagramQueue.Peek(), "ordinary traffic waits while the due probe drains")
		})
	})
	for _, isolated := range []bool{false, true} {
		t.Run(fmt.Sprintf("hard block isolated=%t", isolated), func(t *testing.T) {
			c := newEmissionTestConnection(t, false).conn
			now := monotime.Now()
			c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
			c.mtuDiscoverer = newMTUDiscoverer(c.rttStats, 1200, 1400, nil)
			c.mtuDiscoverer.Start(now.Add(-time.Hour))
			// Nonisolated debt leaves less than one control packet of capacity.
			held := c.emission.bbr.credit.reserve(3601, 4800, false, isolated)
			require.NotNil(t, held)
			defer held.complete()
			require.NoError(t, c.receivedPacketHandler.ReceivedPacket(4, protocol.ECNNon, protocol.Encryption1RTT, now, true))
			require.NoError(t, c.receivedPacketHandler.ReceivedPacket(5, protocol.ECNNon, protocol.Encryption1RTT, now, true))
			result := c.triggerSending(now)
			require.False(t, result.progress)
			require.Equal(t, blockModeHardBlocked, result.blocked)
			require.NotNil(t, result.available)
			require.Empty(t, c.emission.queue.(*sendQueue).queue)
			require.True(t, c.mtuDiscoverer.ShouldSendProbe(now))
		})
	}
	t.Run("paced probe", func(t *testing.T) {
		c := newEmissionTestConnection(t, false).conn
		now := monotime.Now()
		c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
		c.mtuDiscoverer = newMTUDiscoverer(c.rttStats, 1200, 1400, nil)
		c.mtuDiscoverer.Start(now.Add(-time.Hour))
		c.emission.bbr.sent(2400, now)
		result := c.triggerSending(now)
		require.Equal(t, emissionPaced, result.stop)
		require.True(t, c.mtuDiscoverer.ShouldSendProbe(now))
		require.Empty(t, c.emission.queue.(*sendQueue).queue)
		require.Equal(t, now.Add(2424243*time.Nanosecond), result.deadline, "a sub-Q probe waits for Q")
		require.True(t, c.triggerSending(result.deadline).progress)
		entry := <-c.emission.queue.(*sendQueue).queue
		defer entry.release()
		require.Len(t, entry.buf.Data, 1300)
		require.EqualValues(t, 1100, c.emission.bbr.budget(result.deadline))
	})

	c := newEmissionTestConnection(t, false).conn
	now := monotime.Now()
	c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
	p := c.emission.bbr
	c.mtuDiscoverer = newMTUDiscoverer(c.rttStats, 1200, 1400, nil)
	c.mtuDiscoverer.Start(now.Add(-time.Hour))
	held := p.credit.reserve(1200, 2*p.quantum, false, false)
	result := c.triggerSending(now)
	require.Equal(t, emissionQueueFull, result.stop)
	require.True(t, c.mtuDiscoverer.ShouldSendProbe(now), "refusal must not consume probe state")
	held.complete()
	result = c.triggerSending(now)
	require.NoError(t, result.err)
	require.True(t, result.progress)
	q := c.emission.queue.(*sendQueue)
	entry := <-q.queue
	defer func() {
		if entry.buf != nil {
			entry.release()
		}
	}()
	require.Len(t, entry.buf.Data, 1300)
	require.EqualValues(t, 1300, p.credit.pending)
	require.Nil(t, p.credit.reserve(1, 2*p.quantum, false, false), "even exempt control waits for the isolated probe")
	// Exercise the exceptional reservation itself beyond Q; no platform is
	// claimed to support that probe size by this typed credit test.
	entry.release()
	entry.buf = nil
	entry.metadata.credit = nil
	exception := p.credit.reserve(7000, 2*p.quantum, false, true)
	require.NotNil(t, exception)
	require.Nil(t, p.credit.reserve(1, 2*p.quantum, true, false))
	exception.complete()
	require.Zero(t, p.credit.pending)
	now = now.Add(time.Second)
	p.sentProbe(7000, now)
	require.Zero(t, p.budget(now))
	require.Equal(t, now.Add(7070708*time.Nanosecond), p.deadline(1200, now), "oversized probe debt must drain, then Q accrues")
	require.EqualValues(t, 1200, p.budget(now.Add(5858586*time.Nanosecond)))
	require.EqualValues(t, 2400, p.budget(now.Add(7070708*time.Nanosecond)))
}

func TestBBRPendingCreditMigrationDebt(t *testing.T) {
	t.Run("current generation GSO pressure preserves control", func(t *testing.T) {
		c := newEmissionTestConnection(t, true).conn
		now := monotime.Now()
		c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
		held := c.emission.bbr.credit.reserve(3000, 4800, true, false)
		require.NotNil(t, held)
		defer held.complete()
		require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("ordinary stays pending")}))
		require.NoError(t, c.receivedPacketHandler.ReceivedPacket(4, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		require.NoError(t, c.receivedPacketHandler.ReceivedPacket(5, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		result := c.triggerSending(now)
		require.True(t, result.progress, "Q cannot fit but one control packet can")
		ack := <-c.emission.queue.(*sendQueue).queue
		ack.release()
		require.NotNil(t, c.datagramQueue.Peek())
		result = c.triggerSending(now)
		require.Equal(t, blockModeCongestionLimited, result.blocked)
		select {
		case <-result.available:
			t.Fatal("unused ACK reservation must not rearm an oversized ordinary request")
		default:
		}
	})
	t.Run("connection preserves delayed ACK timer", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := newEmissionTestConnection(t, false)
			c := tc.conn
			now := monotime.Now()
			c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
			require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("old queue")}))
			require.True(t, c.triggerSending(now).progress)
			c.emission.resetLocalPath(1, now)
			require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("must wait")}))
			require.NoError(t, c.receivedPacketHandler.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
			alarm := c.receivedPacketHandler.GetAlarmTimeout()
			require.NotZero(t, alarm)
			release := make(chan struct{})
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func([]byte, uint16, protocol.ECN) error { <-release; return nil }).AnyTimes()
			done := make(chan error, 1)
			go func() { done <- c.run() }()
			t.Cleanup(func() {
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
				c.destroyImpl(nil)
				close(release)
				synctest.Wait()
				require.NoError(t, <-done)
			})
			synctest.Wait()
			time.Sleep(monotime.Until(alarm))
			synctest.Wait()
			require.Len(t, c.emission.queue.(*sendQueue).queue, 1, "ACK timer must enqueue control behind the stalled old worker")
			require.NotNil(t, c.datagramQueue.Peek())
		})
	})

	c := newEmissionTestConnection(t, false).conn
	now := monotime.Now()
	c.emission.bbr = newBBRSendPolicy(1_000_000, 1200, now)
	require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("old path")}))
	require.True(t, c.triggerSending(now).progress)
	q := c.emission.queue.(*sendQueue)
	old := <-q.queue
	defer func() {
		if old.buf != nil {
			old.release()
		}
	}()
	c.emission.resetLocalPath(1, now)
	require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("new path")}))
	result := c.triggerSending(now)
	require.Equal(t, emissionQueueFull, result.stop)
	require.NotNil(t, result.available)
	require.NotNil(t, c.datagramQueue.Peek())
	require.Equal(t, blockModeCongestionLimited, result.blocked, "ordinary debt must preserve control deadlines")
	require.NoError(t, c.receivedPacketHandler.ReceivedPacket(4, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.NoError(t, c.receivedPacketHandler.ReceivedPacket(5, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	ackResult := c.triggerSending(now)
	require.True(t, ackResult.progress, "old debt must not suppress an exempt ACK")
	ack := <-q.queue
	ack.release()
	require.NotNil(t, c.datagramQueue.Peek(), "ordinary payload remains blocked")
	require.EqualValues(t, 2400, c.emission.bbr.budget(now), "ACK is pacing exempt")
	// A control reservation is still permitted inside the total bound.
	control := c.emission.bbr.credit.reserve(1200, 4800, false, false)
	require.NotNil(t, control)
	control.complete()
	old.release()
	old.buf = nil
	old.metadata.credit = nil
	require.True(t, c.triggerSending(now).progress)
	current := <-q.queue
	defer current.release()
	require.EqualValues(t, 1, current.metadata.pathGeneration)
	require.EqualValues(t, 1, current.metadata.credit.generation)
}
