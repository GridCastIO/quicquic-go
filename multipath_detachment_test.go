//go:build darwin || linux || freebsd

package quic

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

// Admission consults the operation deadline when it starts validation, after
// registering routes. Hold that point so cancellation cleanup can't race the wait.
type validationDeadlineGate struct {
	context.Context
	reached, resume chan struct{}
	once            sync.Once
}

func (g *validationDeadlineGate) Deadline() (time.Time, bool) {
	g.once.Do(func() { close(g.reached); <-g.resume })
	return g.Context.Deadline()
}

// Sample the fresh endpoint synchronously. A busy endpoint must neither hold
// up the timeout nor leave a polling goroutine running during teardown.
func waitForTargetReservation(t *testing.T, endpoint *nativeEndpoint) {
	t.Helper()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case <-timeout.C:
			t.Fatal("waiting for target reservation")
		case <-ticker.C:
			if !endpoint.mutex.TryLock() {
				continue
			}
			for _, participant := range endpoint.state.participants[:endpointParticipants] {
				if participant != nil {
					endpoint.mutex.Unlock()
					return
				}
			}
			endpoint.mutex.Unlock()
		}
	}
}

func TestMultipathCanceledTargetDetachment(t *testing.T) {
	for _, operation := range []string{"open", "migrate"} {
		t.Run(operation, func(t *testing.T) {
			pair := newMultipathPair(t)
			target := grantedTransport(t)
			require.NoError(t, target.init(false))
			limit, stop := context.WithTimeout(t.Context(), 10*time.Second)
			defer stop()
			ctx, cancel := context.WithCancel(limit)
			gate := &validationDeadlineGate{Context: ctx, reached: make(chan struct{}), resume: make(chan struct{})}
			resume := sync.OnceFunc(func() { close(gate.resume) })

			// This fresh target has no other users. Its first participant witnesses
			// admission, and the transport mutex keeps route registration from finishing.
			target.mutex.Lock()
			unlock := sync.OnceFunc(target.mutex.Unlock)
			result := make(chan error, 1)
			var workers sync.WaitGroup
			defer func() {
				cancel()
				unlock()
				resume()
				workers.Wait()
			}()
			workers.Go(func() {
				if operation == "open" {
					_, err := pair.client.OpenPathV1(gate, target, pair.serverAddr)
					result <- err
				} else {
					result <- pair.client.PathsV1()[0].MigrateV1(gate, target)
				}
			})
			endpoint := nativeTransportEndpoint(target)
			waitForTargetReservation(t, endpoint)
			cancel()
			select {
			case err := <-result:
				require.ErrorIs(t, err, context.Canceled)
			case <-limit.Done():
				t.Fatal("operation waited for route registration despite cancellation")
			}

			// The short deadline must actually expire while admission is held. The
			// outer limit catches a waiter stuck acquiring a lock across registration.
			checkHeld := func() {
				t.Helper()
				wait, end := context.WithTimeout(limit, 20*time.Millisecond)
				defer end()
				waited := make(chan error, 1)
				workers.Go(func() { waited <- pair.client.WaitTransportDetachedV1(wait, target) })
				select {
				case err := <-waited:
					require.ErrorIs(t, err, context.DeadlineExceeded)
				case <-limit.Done():
					t.Fatal("detachment waiter ignored its deadline")
				}
			}
			checkHeld()
			unlock()
			select {
			case <-gate.reached:
			case <-limit.Done():
				t.Fatal("validation did not start")
			}
			target.mutex.Lock()
			registered := len(target.handlers)
			target.mutex.Unlock()
			require.Positive(t, registered, "target routes must be live at the second wait")
			checkHeld()
			resume()
			require.NoError(t, pair.client.WaitTransportDetachedV1(limit, target))
			require.NoError(t, target.Close())
			require.NoError(t, target.WaitMultipathIOStoppedV1(limit))

			stream, err := pair.client.OpenUniStreamSync(limit)
			require.NoError(t, err)
			_, err = stream.Write([]byte("survived"))
			require.NoError(t, err)
			require.NoError(t, stream.Close())
			incoming, err := pair.server.AcceptUniStream(limit)
			require.NoError(t, err)
			deadline, _ := limit.Deadline()
			require.NoError(t, incoming.SetReadDeadline(deadline))
			data, err := io.ReadAll(incoming)
			require.NoError(t, err)
			require.Equal(t, "survived", string(data))
		})
	}
}

// Interleave an expiry with the connection's final target checks. The real
// sender still decides usability and performs any subsequent reservation.
type targetCheckSender struct {
	localPacketSender
	onCheck func()
}

func (s targetCheckSender) routeUsable(target *Transport) bool {
	if target != nil {
		s.onCheck()
	}
	return s.localPacketSender.routeUsable(target)
}

func TestPathAdmissionExpiredBeforeAttachment(t *testing.T) {
	for _, operation := range []string{"open", "migrate"} {
		t.Run(operation, func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := newAdmissionFixture(t, protocol.PerspectiveClient)
				f.supplyPeerCIDs(t)
				target, _ := migrationTarget(t, f)
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				var result <-chan error
				if operation == "open" {
					result = f.openAsync(ctx, target, admissionTupleA)
				} else {
					result = migrateAsync(ctx, f, 0, target)
				}

				// Let the caller return and observe detachment after the first cancellation
				// check but before admission has acquired anything on this target.
				sender := f.c.emission.local
				expired := false
				f.c.emission.local = targetCheckSender{sender, sync.OnceFunc(func() {
					time.Sleep(time.Second)
					synctest.Wait()
					require.ErrorIs(t, <-result, context.DeadlineExceeded)
					require.NoError(t, f.c.waitTransportDetachedPrivate(t.Context(), target))
					expired = true
				})}
				require.NoError(t, f.c.pathCredit.serviceRequest(monotime.Now()))
				require.True(t, expired)
				require.Empty(t, target.handlers, "no routes may appear after a successful wait")
				require.Nil(t, sender.(*nativeOrdinarySender).transportParticipant(target))
				require.Nil(t, f.c.pathOpen.Load())
			})
		})
	}
}

// Start a waiter at reservation, before the endpoint or the route table can
// refuse the attempt. It must wait for rollback and then observe detachment.
type reservationObserver struct {
	localPacketSender
	observe       func()
	beforeRelease func()
}

func (s reservationObserver) reserveTarget(target *Transport) error {
	s.observe()
	return s.localPacketSender.reserveTarget(target)
}

func (s reservationObserver) detachTransport(target *Transport) {
	s.beforeRelease()
	s.localPacketSender.detachTransport(target)
}

func TestPathAdmissionRefusalWakesDetachmentWaiter(t *testing.T) {
	for _, refusal := range []string{"endpoint", "routes"} {
		t.Run(refusal, func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := newAdmissionFixture(t, protocol.PerspectiveClient)
				f.supplyPeerCIDs(t)
				target, _ := migrationTarget(t, f)
				other := &Conn{}
				id := f.issuedCID(1)
				if refusal == "routes" {
					require.True(t, (*packetHandlerMap)(target).Add(id, other))
				}
				sender := f.c.emission.local
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				waited := make(chan error, 1)
				var retired <-chan struct{}
				f.c.emission.local = reservationObserver{localPacketSender: sender, observe: func() {
					// No other observer is running yet. A waiter stuck on this
					// mutex would prevent synctest.Wait from returning.
					require.True(t, f.c.pathCredit.attachMu.TryLock(), "attachment lock held during endpoint reservation")
					f.c.pathCredit.attachMu.Unlock()
					go func() { waited <- f.c.waitTransportDetachedPrivate(ctx, target) }()
					synctest.Wait()
					require.Empty(t, waited, "waiter returned during reservation")
					if refusal == "endpoint" {
						nativeTransportEndpoint(target).seal()
					}
				}, beforeRelease: func() {
					participant := sender.(*nativeOrdinarySender).transportParticipant(target)
					require.NotNil(t, participant)
					retired = participant.retired
					synctest.Wait()
					require.Empty(t, waited, "waiter returned before rollback")
					require.Contains(t, f.c.pathCredit.attachments, target)
				}}
				result := migrateAsync(ctx, f, 0, target)
				require.NoError(t, f.c.pathCredit.serviceRequest(monotime.Now()))
				if refusal == "endpoint" {
					require.ErrorIs(t, <-result, net.ErrClosed)
					require.Empty(t, target.handlers)
				} else {
					require.ErrorIs(t, <-result, ErrMultipathInvalidConfigV1)
					require.Len(t, target.handlers, 1)
					require.Same(t, other, target.handlers[id].handler)
					select {
					case <-retired:
					default:
						t.Fatal("refused target still holds the endpoint slot")
					}
				}
				require.NoError(t, <-waited)
				require.Nil(t, sender.(*nativeOrdinarySender).transportParticipant(target))
				require.NotContains(t, f.c.pathCredit.attachments, target)
			})
		})
	}
}
