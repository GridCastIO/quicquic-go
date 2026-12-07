package quic

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type withdrawalTimeoutFixture struct {
	t          *testing.T
	ctrl       *gomock.Controller
	tc         *testConnection
	unpacker   *MockUnpacker
	raw        *recordingRawConn
	peerA      *net.UDPAddr
	localA     packetInfo
	localB     packetInfo
	cidA       protocol.ConnectionID
	cidB       protocol.ConnectionID
	cidC       protocol.ConnectionID
	cidD       protocol.ConnectionID
	cidBySeq   map[uint64]protocol.ConnectionID
	nextPN     protocol.PacketNumber
	errChan    chan error
	closedDone bool
}

func newWithdrawalTimeoutFixture(
	t *testing.T,
	controller string,
	maxIdleTimeout time.Duration,
	rtt time.Duration,
) *withdrawalTimeoutFixture {
	t.Helper()
	ctrl := gomock.NewController(t)
	peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
	localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
	localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
	cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
	cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
	cidC := protocol.ParseConnectionID([]byte{0xc1, 0xc2, 0xc3, 0xc4})
	cidD := protocol.ParseConnectionID([]byte{0xd1, 0xd2, 0xd3, 0xd4})

	conf := &Config{
		DisablePathMTUDiscovery: true,
		MaxIdleTimeout:          maxIdleTimeout,
		EnableDatagrams:         true,
	}
	require.NoError(t, conf.SetCongestionControlV1(controller))
	unpacker := NewMockUnpacker(ctrl)
	tc := newServerTestConnection(
		t,
		ctrl,
		conf,
		false,
		connectionOptUnpacker(unpacker),
		connectionOptHandshakeConfirmed(),
	)
	tc.conn.rttStats.UpdateRTT(rtt, 0)
	useSchedulingPacketPacker(t, ctrl, tc, nil)
	raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
	sc := newSendConn(raw, peerA, localA, utils.DefaultLogger)
	tc.conn.conn = sc
	tc.conn.emission.queue = newSendQueue(sc, &tc.conn.handshakeSendFeedback)
	tc.remoteAddr = peerA
	require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
		MaxUDPPayloadSize:              1456,
		MaxIdleTimeout:                 maxIdleTimeout,
		MaxAckDelay:                    25 * time.Millisecond,
		MaxDatagramFrameSize:           1200,
		MaxBidiStreamNum:               10,
		MaxUniStreamNum:                10,
		InitialMaxData:                 1 << 20,
		InitialMaxStreamDataBidiLocal:  1 << 16,
		InitialMaxStreamDataBidiRemote: 1 << 16,
	}))
	configureServerDestConnIDs(t, tc, cidA, cidB)
	tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()

	f := &withdrawalTimeoutFixture{
		t:        t,
		ctrl:     ctrl,
		tc:       tc,
		unpacker: unpacker,
		raw:      raw,
		peerA:    peerA,
		localA:   localA,
		localB:   localB,
		cidA:     cidA,
		cidB:     cidB,
		cidC:     cidC,
		cidD:     cidD,
		cidBySeq: map[uint64]protocol.ConnectionID{1: cidA, 2: cidB, 3: cidC, 4: cidD},
		nextPN:   10,
		errChan:  make(chan error, 1),
	}
	t.Cleanup(func() {
		if !f.closedDone {
			f.tc.conn.destroy(nil)
			synctest.Wait()
			<-f.errChan
		}
	})
	go func() { f.errChan <- f.tc.conn.run() }()
	synctest.Wait()
	return f
}

func (f *withdrawalTimeoutFixture) validateCandidate(info packetInfo, wantCID protocol.ConnectionID) {
	f.t.Helper()
	pnProbe := f.nextPN
	pnResp := f.nextPN + 1
	f.nextPN += 2
	validateLegacyCandidate(f.t, f.tc, f.unpacker, f.raw, f.peerA, info, 4, wantCID, pnProbe, pnResp)
}

func (f *withdrawalTimeoutFixture) deliverFrames(info packetInfo, frames ...wire.Frame) {
	f.t.Helper()
	pn := f.nextPN
	f.nextPN++
	f.unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
		pn, protocol.PacketNumberLen2, protocol.KeyPhaseZero,
		makeShortHeaderPayload(f.t, frames...), nil,
	)
	enqueueServerShortPacket(f.tc.conn, f.peerA, info, 100)
	synctest.Wait()
}

func (f *withdrawalTimeoutFixture) withdrawActive(heldSeq uint64, heldCID protocol.ConnectionID, tokenByte byte) monotime.Time {
	f.t.Helper()
	at := monotime.Now()
	f.deliverFrames(f.localA, &wire.NewConnectionIDFrame{
		SequenceNumber:      heldSeq,
		RetirePriorTo:       heldSeq,
		ConnectionID:        heldCID,
		StatelessResetToken: protocol.StatelessResetToken{tokenByte, byte(heldSeq)},
	})
	require.False(f.t, f.tc.conn.hasActiveDestConnID(), "active CID must be withdrawn")
	return at
}

func (f *withdrawalTimeoutFixture) assertStillOpen() {
	f.t.Helper()
	select {
	case err := <-f.errChan:
		f.closedDone = true
		f.t.Fatalf("connection closed unexpectedly early: %v", err)
	default:
	}
	require.NoError(f.t, f.tc.conn.Context().Err(), "connection context must still be open")
}

func (f *withdrawalTimeoutFixture) sendActivePing() protocol.PacketNumber {
	f.t.Helper()
	before := len(f.raw.snapshot())
	f.tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
	f.tc.conn.scheduleSending()
	synctest.Wait()
	writes := f.raw.snapshot()[before:]
	require.NotEmpty(f.t, writes, "expected server to emit active-path PING")
	_, pn, _, _, err := wire.ParseShortHeader(writes[len(writes)-1].data, 4)
	require.NoError(f.t, err)
	return pn
}

func (f *withdrawalTimeoutFixture) waitClosed() error {
	f.t.Helper()
	select {
	case err := <-f.errChan:
		f.closedDone = true
		return err
	default:
		f.t.Fatalf("expected connection to be closed")
		return nil
	}
}

func TestActiveCIDWithdrawalDeadlineExpiryUnderReceiveActivity(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		t.Run(controller, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const (
					idleTimeout = 2 * time.Second
					rtt         = 100 * time.Millisecond
					connIDLen   = 4
				)
				f := newWithdrawalTimeoutFixture(t, controller, idleTimeout, rtt)
				f.validateCandidate(f.localB, f.cidB)

				// Waiting callers on AcceptStream and ReceiveDatagram must unblock on expiry.
				acceptErrCh := make(chan error, 1)
				go func() {
					_, err := f.tc.conn.AcceptStream(context.Background())
					acceptErrCh <- err
				}()
				dgramErrCh := make(chan error, 1)
				go func() {
					_, err := f.tc.conn.ReceiveDatagram(context.Background())
					dgramErrCh <- err
				}()
				synctest.Wait()

				beforeWithdraw := len(f.raw.snapshot())
				withdrawAt := f.withdrawActive(2, f.cidB, 0xbb)

				// Keep receive activity going at 500ms intervals so ordinary idle timeout keeps refreshing.
				// Also verify eligible candidate PATH_RESPONSE still works during the wait.
				candCh := [8]byte{0xc1, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
				for i := 1; i <= 3; i++ {
					time.Sleep(500 * time.Millisecond)
					synctest.Wait()
					f.assertStillOpen()
					if i == 2 {
						f.deliverFrames(f.localB, &wire.PathChallengeFrame{Data: candCh})
					} else {
						f.deliverFrames(f.localA, &wire.PingFrame{})
					}
					f.assertStillOpen()
				}

				// At withdrawAt + 1.9s (100ms before fixed deadline), connection must still be open.
				time.Sleep(400 * time.Millisecond)
				synctest.Wait()
				f.assertStillOpen()

				// Advance to exact fixed deadline (withdrawAt + 2s): connection closes silently.
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()

				runErr := f.waitClosed()
				require.ErrorIs(t, runErr, &IdleTimeoutError{})
				require.Equal(t, withdrawAt.Add(idleTimeout), monotime.Now())
				require.ErrorIs(t, context.Cause(f.tc.conn.Context()), &IdleTimeoutError{})
				require.ErrorIs(t, <-acceptErrCh, &IdleTimeoutError{})
				require.ErrorIs(t, <-dgramErrCh, &IdleTimeoutError{})

				// Candidate PATH_RESPONSE emitted legally on cidB; withdrawn cidA was never used.
				var sawCandResp bool
				distinguishOOB := oobDistinguishesSources(f.localA, f.localB)
				for _, w := range f.raw.snapshot()[beforeWithdraw:] {
					dcid := shortHeaderDestConnID(t, w.data, connIDLen)
					require.NotEqual(t, f.cidA, dcid, "withdrawn cidA must never be packed")
					if distinguishOOB {
						require.False(t, bytes.Equal(w.oob, f.localA.OOB()), "no active-tuple packet may emit while withdrawn")
					}
					frames, err := decodeSchedulingFrames(w.data, connIDLen)
					require.NoError(t, err)
					for _, fr := range frames {
						if pr, ok := fr.(*wire.PathResponseFrame); ok && pr.Data == candCh {
							require.Equal(t, f.cidB, dcid)
							sawCandResp = true
						}
					}
				}
				require.True(t, sawCandResp, "eligible candidate PATH_RESPONSE must still emit during the wait")
				assertNoSelfRetiringPacket(t, f.raw.snapshot(), connIDLen, f.cidBySeq)
			})
		})
	}
}

func TestActiveCIDWithdrawalDeadlineUsesThreePTOFloor(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		t.Run(controller, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Independent RFC 9002 PTO calculation:
				// initial sample 400ms => smoothedRTT = 400ms, meanDev = 200ms, maxAckDelay = 25ms
				// PTO(true) = 400ms + 4*200ms + 25ms = 1225ms => 3*PTO = 3675ms > 500ms MaxIdleTimeout.
				const (
					maxIdleTimeout = 500 * time.Millisecond
					rtt            = 400 * time.Millisecond
					wantDeadline   = 3 * (rtt + 4*(rtt/2) + 25*time.Millisecond)
					connIDLen      = 4
				)
				f := newWithdrawalTimeoutFixture(t, controller, maxIdleTimeout, rtt)
				f.validateCandidate(f.localB, f.cidB)

				beforeWithdraw := len(f.raw.snapshot())
				withdrawAt := f.withdrawActive(2, f.cidB, 0xbb)

				// Keep receive activity going every 250ms past MaxIdleTimeout (500ms) up to 3500ms.
				for elapsed := 250 * time.Millisecond; elapsed <= 3500*time.Millisecond; elapsed += 250 * time.Millisecond {
					time.Sleep(250 * time.Millisecond)
					synctest.Wait()
					f.assertStillOpen()
					f.deliverFrames(f.localA, &wire.PingFrame{})
					f.assertStillOpen()
				}

				// Still open 75ms before 3*PTO (at 3600ms).
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()
				f.assertStillOpen()

				// Closes at exact withdrawAt + 3*PTO (3675ms).
				time.Sleep(75 * time.Millisecond)
				synctest.Wait()

				runErr := f.waitClosed()
				require.ErrorIs(t, runErr, &IdleTimeoutError{})
				require.Equal(t, withdrawAt.Add(wantDeadline), monotime.Now())
				require.Empty(t, f.raw.snapshot()[beforeWithdraw:], "no packet may emit during silent withdrawal timeout")
				assertNoSelfRetiringPacket(t, f.raw.snapshot(), connIDLen, f.cidBySeq)
			})
		})
	}
}

func TestActiveCIDWithdrawalDeadlineImmutableToTrafficDuplicateAndRTT(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		t.Run(controller+"/duplicate-retirement-and-rtt-increase", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const (
					idleTimeout = 2 * time.Second
					rtt         = 100 * time.Millisecond
					connIDLen   = 4
				)
				f := newWithdrawalTimeoutFixture(t, controller, idleTimeout, rtt)
				f.validateCandidate(f.localB, f.cidB)

				// Send an active-path PING before withdrawal so a delayed ACK during the wait
				// raises RTT and pushes 3*PTO above MaxIdleTimeout.
				pingPN := f.sendActivePing()

				beforeWithdraw := len(f.raw.snapshot())
				withdrawAt := f.withdrawActive(2, f.cidB, 0xbb)

				// Wait 1.5s, then send both a duplicate retirement request and an ACK that raises RTT (~1.5s => 3*PTO > 2s).
				time.Sleep(1500 * time.Millisecond)
				synctest.Wait()
				f.assertStillOpen()

				f.deliverFrames(f.localA,
					&wire.NewConnectionIDFrame{
						SequenceNumber:      2,
						RetirePriorTo:       2,
						ConnectionID:        f.cidB,
						StatelessResetToken: protocol.StatelessResetToken{0xbb, 2},
					},
					&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pingPN, Largest: pingPN}}},
				)
				f.assertStillOpen()
				require.Greater(t, f.tc.conn.observedRTT().PTO(true)*3, idleTimeout, "ACK must have pushed 3*PTO above MaxIdleTimeout")

				// Still open 50ms before original deadline.
				time.Sleep(450 * time.Millisecond)
				synctest.Wait()
				f.assertStillOpen()

				// Closes at exact original withdrawAt + idleTimeout despite duplicate retirement and larger RTT.
				time.Sleep(50 * time.Millisecond)
				synctest.Wait()

				runErr := f.waitClosed()
				require.ErrorIs(t, runErr, &IdleTimeoutError{})
				require.Equal(t, withdrawAt.Add(idleTimeout), monotime.Now())
				require.Empty(t, f.raw.snapshot()[beforeWithdraw:])
				assertNoSelfRetiringPacket(t, f.raw.snapshot(), connIDLen, f.cidBySeq)
			})
		})

		t.Run(controller+"/rtt-decrease-under-activity", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const (
					maxIdleTimeout = 500 * time.Millisecond
					rtt            = 400 * time.Millisecond
					wantDeadline   = 3 * (rtt + 4*(rtt/2) + 25*time.Millisecond) // 3675ms
					connIDLen      = 4
				)
				f := newWithdrawalTimeoutFixture(t, controller, maxIdleTimeout, rtt)
				f.validateCandidate(f.localB, f.cidB)

				// Pre-send several active-path PINGs right before withdrawal so short-RTT ACKs
				// drive 3*PTO sharply down during the wait.
				var pingPNs []protocol.PacketNumber
				for range 6 {
					pingPNs = append(pingPNs, f.sendActivePing())
				}

				beforeWithdraw := len(f.raw.snapshot())
				withdrawAt := f.withdrawActive(2, f.cidB, 0xbb)

				// Acknowledge pre-sent PINGs after 10ms to reduce RTT and 3*PTO below wantDeadline.
				time.Sleep(10 * time.Millisecond)
				synctest.Wait()
				for _, pn := range pingPNs {
					f.deliverFrames(f.localA, &wire.AckFrame{
						AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}},
					})
				}
				require.Less(t, f.tc.conn.observedRTT().PTO(true)*3, wantDeadline, "ACKs must have lowered 3*PTO below initial withdrawal floor")

				// Keep receive activity going past the lowered effective idle timeout:
				// the fixed withdrawal deadline must NOT move earlier.
				for elapsed := 260 * time.Millisecond; elapsed < wantDeadline-100*time.Millisecond; elapsed += 250 * time.Millisecond {
					time.Sleep(250 * time.Millisecond)
					synctest.Wait()
					f.assertStillOpen()
					f.deliverFrames(f.localA, &wire.PingFrame{})
					f.assertStillOpen()
				}

				// Advance to just before wantDeadline, then exact wantDeadline.
				rem := withdrawAt.Add(wantDeadline).Sub(monotime.Now())
				require.Greater(t, rem, 50*time.Millisecond)
				time.Sleep(rem - 50*time.Millisecond)
				synctest.Wait()
				f.assertStillOpen()

				time.Sleep(50 * time.Millisecond)
				synctest.Wait()

				runErr := f.waitClosed()
				require.ErrorIs(t, runErr, &IdleTimeoutError{})
				require.Equal(t, withdrawAt.Add(wantDeadline), monotime.Now())
				require.Empty(t, f.raw.snapshot()[beforeWithdraw:])
				assertNoSelfRetiringPacket(t, f.raw.snapshot(), connIDLen, f.cidBySeq)
			})
		})
	}
}

func TestActiveCIDWithdrawalRecoveryCancelsDeadline(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		for _, recovery := range []string{"spare-arrival", "candidate-promotion"} {
			t.Run(controller+"/"+recovery, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					const (
						idleTimeout = 2 * time.Second
						rtt         = 100 * time.Millisecond
						connIDLen   = 4
					)
					f := newWithdrawalTimeoutFixture(t, controller, idleTimeout, rtt)
					f.validateCandidate(f.localB, f.cidB)

					withdrawAt := f.withdrawActive(2, f.cidB, 0xbb)

					// Halfway through the wait, recover active destination CID.
					time.Sleep(1 * time.Second)
					synctest.Wait()
					f.assertStillOpen()

					beforeRecovery := len(f.raw.snapshot())
					var wantCID protocol.ConnectionID
					var wantOOB []byte
					switch recovery {
					case "spare-arrival":
						wantCID = f.cidC
						wantOOB = f.localA.OOB()
						f.deliverFrames(f.localA, &wire.NewConnectionIDFrame{
							SequenceNumber:      3,
							RetirePriorTo:       0,
							ConnectionID:        f.cidC,
							StatelessResetToken: protocol.StatelessResetToken{0xcc, 3},
						})
					case "candidate-promotion":
						wantCID = f.cidB
						wantOOB = f.localB.OOB()
						f.deliverFrames(f.localB, &wire.PingFrame{})
					}

					require.True(t, f.tc.conn.hasActiveDestConnID())
					require.Equal(t, wantCID, f.tc.conn.connIDManager.Get())

					var sawRetire1 bool
					for _, w := range f.raw.snapshot()[beforeRecovery:] {
						requireEqualOOB(t, wantOOB, w.oob)
						require.Equal(t, wantCID, shortHeaderDestConnID(t, w.data, connIDLen))
						frames, err := decodeSchedulingFrames(w.data, connIDLen)
						require.NoError(t, err)
						for _, fr := range frames {
							if rc, ok := fr.(*wire.RetireConnectionIDFrame); ok && rc.SequenceNumber == 1 {
								sawRetire1 = true
							}
						}
					}
					require.True(t, sawRetire1, "queued RETIRE_CONNECTION_ID(1) must be sent legally after recovery")

					// Keep receive activity going well past the former deadline (withdrawAt + 2s):
					// the recovered connection must stay alive.
					for range 5 {
						time.Sleep(500 * time.Millisecond)
						synctest.Wait()
						f.assertStillOpen()
						if recovery == "candidate-promotion" {
							f.deliverFrames(f.localB, &wire.PingFrame{})
						} else {
							f.deliverFrames(f.localA, &wire.PingFrame{})
						}
						f.assertStillOpen()
					}
					require.True(t, monotime.Now().After(withdrawAt.Add(idleTimeout)), "test must have advanced past former deadline")
					assertNoSelfRetiringPacket(t, f.raw.snapshot(), connIDLen, f.cidBySeq)
				})
			})
		}
	}
}

func TestActiveCIDWithdrawalSecondWithdrawalAndImmediateReplacement(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		t.Run(controller+"/second-withdrawal-gets-fresh-interval", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const (
					idleTimeout = 2 * time.Second
					rtt         = 100 * time.Millisecond
					connIDLen   = 4
				)
				f := newWithdrawalTimeoutFixture(t, controller, idleTimeout, rtt)
				f.validateCandidate(f.localB, f.cidB)

				// First withdrawal at T0.
				firstWithdrawAt := f.withdrawActive(2, f.cidB, 0xbb)

				// Recover at T0 + 1s by promoting candidate localB (active CID becomes cidB seq 2).
				time.Sleep(1 * time.Second)
				synctest.Wait()
				f.deliverFrames(f.localB, &wire.PingFrame{})
				require.True(t, f.tc.conn.hasActiveDestConnID())
				require.Equal(t, f.cidB, f.tc.conn.connIDManager.Get())

				// Supply spare cidC (seq 3) and validate candidate localA so localA reserves cidC (queue empty).
				f.deliverFrames(f.localB, &wire.NewConnectionIDFrame{
					SequenceNumber:      3,
					RetirePriorTo:       2,
					ConnectionID:        f.cidC,
					StatelessResetToken: protocol.StatelessResetToken{0xcc, 3},
				})
				f.validateCandidate(f.localA, f.cidC)

				// Advance past the first withdrawal's former deadline (T0 + 2.5s): still alive.
				time.Sleep(1500 * time.Millisecond)
				synctest.Wait()
				f.assertStillOpen()
				require.True(t, monotime.Now().After(firstWithdrawAt.Add(idleTimeout)))

				// Second distinct withdrawal at T2: re-advertise candidate-held cidC (seq 3) with RetirePriorTo=3.
				beforeSecond := len(f.raw.snapshot())
				secondWithdrawAt := monotime.Now()
				f.deliverFrames(f.localB, &wire.NewConnectionIDFrame{
					SequenceNumber:      3,
					RetirePriorTo:       3,
					ConnectionID:        f.cidC,
					StatelessResetToken: protocol.StatelessResetToken{0xcc, 3},
				})
				require.False(t, f.tc.conn.hasActiveDestConnID())

				// Keep receive activity going past T2 + 1.9s -> still open; closes at exact T2 + 2s.
				for range 3 {
					time.Sleep(500 * time.Millisecond)
					synctest.Wait()
					f.assertStillOpen()
					f.deliverFrames(f.localB, &wire.PingFrame{})
					f.assertStillOpen()
				}
				time.Sleep(400 * time.Millisecond)
				synctest.Wait()
				f.assertStillOpen()

				time.Sleep(100 * time.Millisecond)
				synctest.Wait()

				runErr := f.waitClosed()
				require.ErrorIs(t, runErr, &IdleTimeoutError{})
				require.Equal(t, secondWithdrawAt.Add(idleTimeout), monotime.Now())
				for _, w := range f.raw.snapshot()[beforeSecond:] {
					dcid := shortHeaderDestConnID(t, w.data, connIDLen)
					require.NotEqual(t, f.cidB, dcid, "withdrawn cidB must never be packed")
					require.NotEqual(t, f.cidA, dcid, "previously retired cidA must never be packed")
				}
				assertNoSelfRetiringPacket(t, f.raw.snapshot(), connIDLen, f.cidBySeq)
			})
		})

		t.Run(controller+"/immediate-replacement-queued-spare", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const (
					idleTimeout = 2 * time.Second
					rtt         = 100 * time.Millisecond
					connIDLen   = 4
				)
				f := newWithdrawalTimeoutFixture(t, controller, idleTimeout, rtt)
				// cidB (seq 2) is already in the spare queue (not reserved by any candidate).
				retireAt := monotime.Now()
				f.deliverFrames(f.localA, &wire.NewConnectionIDFrame{
					SequenceNumber:      3,
					RetirePriorTo:       2,
					ConnectionID:        f.cidC,
					StatelessResetToken: protocol.StatelessResetToken{0xcc, 3},
				})
				require.True(t, f.tc.conn.hasActiveDestConnID())
				require.Equal(t, f.cidB, f.tc.conn.connIDManager.Get())

				// Keep receive activity going well past retireAt + idleTimeout: no lingering timer may fire.
				for range 6 {
					time.Sleep(500 * time.Millisecond)
					synctest.Wait()
					f.assertStillOpen()
					f.deliverFrames(f.localA, &wire.PingFrame{})
					f.assertStillOpen()
				}
				require.True(t, monotime.Now().After(retireAt.Add(idleTimeout)))
				assertNoSelfRetiringPacket(t, f.raw.snapshot(), connIDLen, f.cidBySeq)
			})
		})

		t.Run(controller+"/immediate-replacement-same-packet", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const (
					idleTimeout = 2 * time.Second
					rtt         = 100 * time.Millisecond
					connIDLen   = 4
				)
				f := newWithdrawalTimeoutFixture(t, controller, idleTimeout, rtt)
				f.validateCandidate(f.localB, f.cidB)

				// One packet withdraws cidA (frame 1) and immediately supplies spare cidC (frame 2).
				retireAt := monotime.Now()
				f.deliverFrames(f.localA,
					&wire.NewConnectionIDFrame{
						SequenceNumber:      2,
						RetirePriorTo:       2,
						ConnectionID:        f.cidB,
						StatelessResetToken: protocol.StatelessResetToken{0xbb, 2},
					},
					&wire.NewConnectionIDFrame{
						SequenceNumber:      3,
						RetirePriorTo:       2,
						ConnectionID:        f.cidC,
						StatelessResetToken: protocol.StatelessResetToken{0xcc, 3},
					},
				)
				require.True(t, f.tc.conn.hasActiveDestConnID())
				require.Equal(t, f.cidC, f.tc.conn.connIDManager.Get())

				// Keep receive activity going well past retireAt + idleTimeout: no lingering timer may fire.
				for range 6 {
					time.Sleep(500 * time.Millisecond)
					synctest.Wait()
					f.assertStillOpen()
					f.deliverFrames(f.localA, &wire.PingFrame{})
					f.assertStillOpen()
				}
				require.True(t, monotime.Now().After(retireAt.Add(idleTimeout)))
				assertNoSelfRetiringPacket(t, f.raw.snapshot(), connIDLen, f.cidBySeq)
			})
		})
	}
}

func TestActiveCIDWithdrawalEarlierTimeoutOrCloseWins(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		t.Run(controller+"/earlier-ordinary-idle-timeout", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const (
					maxIdleTimeout = 2500 * time.Millisecond
					rtt            = 400 * time.Millisecond
					withdrawFloor  = 3 * (rtt + 4*(rtt/2) + 25*time.Millisecond) // 3675ms
					connIDLen      = 4
				)
				f := newWithdrawalTimeoutFixture(t, controller, maxIdleTimeout, rtt)
				f.validateCandidate(f.localB, f.cidB)

				// Pre-send active PINGs so rapid ACKs during the wait lower 3*PTO below MaxIdleTimeout.
				var pingPNs []protocol.PacketNumber
				for range 12 {
					pingPNs = append(pingPNs, f.sendActivePing())
				}

				beforeWithdraw := len(f.raw.snapshot())
				withdrawAt := f.withdrawActive(2, f.cidB, 0xbb)

				// At withdrawAt + 10ms, ACK all pre-sent PINGs so RTT drops and 3*PTO < maxIdleTimeout (2.5s).
				time.Sleep(10 * time.Millisecond)
				synctest.Wait()
				ackAt := monotime.Now()
				for _, pn := range pingPNs {
					f.deliverFrames(f.localA, &wire.AckFrame{
						AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}},
					})
				}
				require.Less(t, f.tc.conn.observedRTT().PTO(true)*3, maxIdleTimeout, "ACKs must lower 3*PTO below MaxIdleTimeout")

				// Stop all further traffic: ordinary idle timeout (ackAt + 2.5s = withdrawAt + 2.51s)
				// must fire well before the fixed withdrawal deadline (withdrawAt + 3.675s).
				time.Sleep(maxIdleTimeout - 50*time.Millisecond)
				synctest.Wait()
				f.assertStillOpen()

				time.Sleep(50 * time.Millisecond)
				synctest.Wait()

				runErr := f.waitClosed()
				require.ErrorIs(t, runErr, &IdleTimeoutError{})
				require.Equal(t, ackAt.Add(maxIdleTimeout), monotime.Now())
				require.True(t, monotime.Now().Before(withdrawAt.Add(withdrawFloor)), "ordinary idle timeout must win before withdrawal deadline")
				require.Empty(t, f.raw.snapshot()[beforeWithdraw:])
				assertNoSelfRetiringPacket(t, f.raw.snapshot(), connIDLen, f.cidBySeq)
			})
		})

		t.Run(controller+"/earlier-explicit-close", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const (
					idleTimeout = 2 * time.Second
					rtt         = 100 * time.Millisecond
					connIDLen   = 4
				)
				f := newWithdrawalTimeoutFixture(t, controller, idleTimeout, rtt)
				f.validateCandidate(f.localB, f.cidB)

				acceptErrCh := make(chan error, 1)
				go func() {
					_, err := f.tc.conn.AcceptStream(context.Background())
					acceptErrCh <- err
				}()
				synctest.Wait()

				beforeWithdraw := len(f.raw.snapshot())
				withdrawAt := f.withdrawActive(2, f.cidB, 0xbb)

				// Before withdrawal expiry, explicitly close the connection.
				time.Sleep(500 * time.Millisecond)
				synctest.Wait()
				f.assertStillOpen()

				f.tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).Do(
					func(_ []protocol.ConnectionID, packet []byte, _ time.Duration) {
						require.Nil(t, packet, "explicit close while withdrawn must install silent nil closed handler")
					},
				)
				require.NoError(t, f.tc.conn.CloseWithError(0x42, "explicit close"))
				synctest.Wait()

				runErr := f.waitClosed()
				var appErr *qerr.ApplicationError
				require.ErrorAs(t, runErr, &appErr)
				require.Equal(t, ApplicationErrorCode(0x42), appErr.ErrorCode)
				require.Equal(t, "explicit close", appErr.ErrorMessage)
				require.True(t, monotime.Now().Before(withdrawAt.Add(idleTimeout)))
				require.ErrorAs(t, <-acceptErrCh, &appErr)
				require.Empty(t, f.raw.snapshot()[beforeWithdraw:], "explicit close while withdrawn must emit no CONNECTION_CLOSE")
				assertNoSelfRetiringPacket(t, f.raw.snapshot(), connIDLen, f.cidBySeq)
			})
		})
	}
}
