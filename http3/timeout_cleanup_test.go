package http3

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/testutils/simnet"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type timeoutTestSocket struct {
	net.PacketConn
	hold    atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (s *timeoutTestSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	if s.hold.CompareAndSwap(true, false) {
		close(s.entered)
		<-s.release
	}
	return s.PacketConn.WriteTo(p, addr)
}

// newTimeoutTestPair uses only in-memory sockets. The selected endpoint can
// hold one write through its own idle timeout inside a synctest bubble.
func newTimeoutTestPair(t *testing.T, holdServer bool, peerUniLimit int64) (*quic.Conn, func(), func()) {
	t.Helper()
	router := &simnet.PerfectRouter{}
	socket := &timeoutTestSocket{entered: make(chan struct{}), release: make(chan struct{})}
	unblock := sync.OnceFunc(func() { close(socket.release) })
	var sockets [2]net.PacketConn
	for i := range sockets {
		sockets[i] = simnet.NewSimConn(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9001 + i}, router)
		t.Cleanup(func() { sockets[i].Close() })
	}
	index := 0
	if holdServer {
		index = 1
	}
	socket.PacketConn = sockets[index]
	sockets[index] = socket
	serverTransport := &quic.Transport{Conn: sockets[1]}
	clientTransport := &quic.Transport{Conn: sockets[0]}
	t.Cleanup(func() {
		clientTransport.Close()
		serverTransport.Close()
	})
	conf := &quic.Config{MaxIdleTimeout: 5 * time.Second, EnableDatagrams: true}
	ln, err := serverTransport.Listen(getTLSConfig(), conf)
	require.NoError(t, err)
	clientTLS := getTLSClientConfig()
	cert, err := x509.ParseCertificate(tlsConfig.Certificates[0].Certificate[0])
	require.NoError(t, err)
	clientTLS.Time = func() time.Time { return cert.NotBefore.Add(time.Minute) }
	clientConfig := conf.Clone()
	clientConfig.MaxIncomingUniStreams = peerUniLimit
	client, err := clientTransport.Dial(t.Context(), ln.Addr(), clientTLS, clientConfig)
	require.NoError(t, err)
	server, err := ln.Accept(t.Context())
	require.NoError(t, err)
	conn := client
	if holdServer {
		conn = server
	}
	t.Cleanup(unblock)
	return conn, func() {
		t.Helper()
		socket.hold.Store(true)
		require.NoError(t, conn.SendDatagram([]byte{1}))
		<-socket.entered
		<-conn.Context().Done()
		require.ErrorIs(t, context.Cause(conn.Context()), &quic.IdleTimeoutError{})
		synctest.Wait()
	}, unblock
}

func TestServerWaitsForTimeoutCleanup(t *testing.T) {
	for _, mode := range []string{"serving", "guarded-setup"} {
		for _, method := range []string{"Close", "Shutdown"} {
			t.Run(mode+"/"+method, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var uniLimit int64
					if mode == "guarded-setup" {
						uniLimit = -1
					}
					conn, expire, release := newTimeoutTestPair(t, true, uniLimit)
					entered := make(chan struct{})
					s := &Server{
						CloseDrainedConnectionsOnShutdown: mode == "guarded-setup",
						testOnRawServerConn:               func(*RawServerConn) { close(entered) },
					}
					served := make(chan error, 1)
					go func() { served <- s.ServeQUICConn(conn) }()
					<-entered
					expire()
					done := make(chan error, 1)
					go func() {
						if method == "Close" {
							done <- s.Close()
						} else {
							done <- s.Shutdown(t.Context())
						}
					}()
					synctest.Wait()
					require.Empty(t, done, "shutdown completed before writer release")
					release()
					require.NoError(t, <-done)
					err := <-served
					if mode == "guarded-setup" {
						require.ErrorContains(t, err, "opening the control stream failed")
					} else {
						require.ErrorIs(t, err, &quic.IdleTimeoutError{})
					}
				})
			})
		}
	}
}

func TestTransportRetiresTimedOutClient(t *testing.T) {
	for _, mode := range []string{"zero-use", "last-user", "idle-sweep"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, expire, release := newTimeoutTestPair(t, false, 0)
				const host = "old.example:443"
				tr := &Transport{Dial: func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
					return nil, assert.AnError
				}}
				dialing := make(chan struct{})
				close(dialing)
				entry := &roundTripperWithCount{dialing: dialing, cancel: func() {}, conn: conn, clientConn: tr.NewClientConn(conn)}
				tr.clients = map[string]*roundTripperWithCount{host: entry}
				if mode == "last-user" {
					_, _, err := tr.getClient(t.Context(), host, true)
					require.NoError(t, err)
				}
				expire()
				if mode == "idle-sweep" {
					swept := make(chan struct{})
					go func() {
						tr.CloseIdleConnections()
						close(swept)
					}()
					synctest.Wait()
					select {
					case <-swept:
					default:
						t.Fatal("idle sweep waited for the timed-out writer")
					}
					// Check before starting a retry that could block on the pool mutex.
					require.True(t, tr.mutex.TryLock(), "idle sweep left the pool locked during writer cleanup")
					tr.mutex.Unlock()
					require.NotContains(t, tr.clients, host)
				}
				healthy, _, _ := newTimeoutTestPair(t, false, 0)
				healthyClient := NewMockClientConn(gomock.NewController(t))
				healthyClient.EXPECT().RoundTrip(gomock.Any()).Return(&http.Response{StatusCode: http.StatusOK}, nil)
				if tr.clients == nil {
					tr.clients = make(map[string]*roundTripperWithCount)
				}
				tr.clients["other.example:443"] = &roundTripperWithCount{dialing: dialing, cancel: func() {}, conn: healthy, clientConn: healthyClient}
				request := func(host string) <-chan error {
					done := make(chan error, 1)
					go func() {
						_, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, "https://"+host, nil))
						done <- err
					}()
					return done
				}
				retry := request(host)
				synctest.Wait()
				if mode == "last-user" {
					go tr.releaseClient(entry)
					synctest.Wait()
				}
				// A goroutine waiting on sync.Mutex is not durably blocked in a synctest bubble.
				require.True(t, tr.mutex.TryLock(), "retirement held the pool mutex across writer cleanup")
				tr.mutex.Unlock()
				other := request("other.example")
				synctest.Wait()
				require.Len(t, retry, 1, "retry waited for the retiring writer")
				require.ErrorIs(t, <-retry, assert.AnError, "retry should reach the new dial")
				require.Len(t, other, 1, "healthy origin waited for the retiring writer")
				require.NoError(t, <-other)
				closed := make(chan error, 1)
				go func() { closed <- tr.Close() }()
				synctest.Wait()
				require.Empty(t, closed, "explicit transport close must join the timed-out writer")
				release()
				require.NoError(t, <-closed)
			})
		})
	}
}
