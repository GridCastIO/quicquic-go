//go:build darwin || linux || freebsd

package http3

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/GridCastIO/quicquic-go"

	"github.com/stretchr/testify/require"
)

// expectedMultipathProfile states the qualified public profile independently of the quic
// package's gate: Linux amd64 and arm64, and Darwin arm64 running Darwin 27 (macOS 27),
// read through sysctl. A wrong production gate fails these tests instead of skipping them.
func expectedMultipathProfile(t *testing.T) bool {
	t.Helper()
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "linux/amd64", "linux/arm64":
		return true
	case "darwin/arm64":
		return testDarwinKernelMajor(t) == 27
	default:
		return false
	}
}

func multipathQUICConfig(t *testing.T) *quic.Config {
	t.Helper()
	conf := &quic.Config{}
	require.NoError(t, conf.ConfigureMultipathV1(true, 2, "primary-backup"))
	return conf
}

// requireMultipathProfile skips a test that needs the public profile on a build where it
// isn't qualified. TestMultipathHTTP3PublicRefusal covers those builds.
func requireMultipathProfile(t *testing.T) {
	t.Helper()
	if !expectedMultipathProfile(t) {
		t.Skipf("multipath is qualified only on linux/amd64, linux/arm64, and darwin/arm64 with Darwin 27, not %s/%s", runtime.GOOS, runtime.GOARCH)
	}
}

func TestMultipathHTTP3PublicRefusal(t *testing.T) {
	if expectedMultipathProfile(t) {
		t.Skip("the qualified platform accepts the profile; the lifecycle tests cover it")
	}
	conf := multipathQUICConfig(t)
	t.Run("default client", func(t *testing.T) {
		tr := &Transport{QUICConfig: conf, TLSClientConfig: getTLSClientConfig()}
		defer tr.Close()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://127.0.0.1:9/", nil)
		require.NoError(t, err)
		_, err = tr.RoundTrip(req)
		require.ErrorIs(t, err, quic.ErrMultipathUnsupportedV1)
	})
	t.Run("address server", func(t *testing.T) {
		s := &Server{Addr: "127.0.0.1:0", TLSConfig: getTLSConfig(), QUICConfig: conf}
		require.ErrorIs(t, s.ListenAndServe(), quic.ErrMultipathUnsupportedV1)
	})
}

func TestMultipathHTTP3DefaultClientOwnsItsEndpoint(t *testing.T) {
	requireMultipathProfile(t)
	serverTr := &quic.Transport{Conn: newUDPConnLocalhost(t)}
	require.NoError(t, serverTr.ConfigureMultipathIOV1(time.Second))
	defer serverTr.Close()
	ln, err := serverTr.ListenEarly(getTLSConfig(), multipathQUICConfig(t))
	require.NoError(t, err)
	defer ln.Close()
	serverConns := make(chan *quic.Conn, 1)
	s := &Server{
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			serverConns <- c
			return ctx
		},
	}
	defer s.Close()
	go s.ServeListener(ln)

	tr := &Transport{QUICConfig: multipathQUICConfig(t), TLSClientConfig: getTLSClientConfig()}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+serverTr.Conn.LocalAddr().String()+"/", nil)
	require.NoError(t, err)
	rsp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	rsp.Body.Close()
	server := <-serverConns
	<-server.HandshakeComplete()
	negotiated, err := server.MultipathNegotiatedV1()
	require.NoError(t, err)
	require.True(t, negotiated, "the default client advertised on its granted socket")

	socket := tr.transport4.Conn.(*net.UDPConn)
	require.NoError(t, tr.Close())
	_, err = socket.WriteToUDP([]byte("x"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
	require.ErrorIs(t, err, net.ErrClosed, "the owner joined and released its socket")
	// Well inside the 30 s default idle timeout, and the close itself rather than a timeout.
	select {
	case <-server.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the client's close didn't arrive")
	}
	var closeErr *quic.ApplicationError
	require.ErrorAs(t, context.Cause(server.Context()), &closeErr)
	require.True(t, closeErr.Remote)
}

func TestMultipathHTTP3CallerSockets(t *testing.T) {
	requireMultipathProfile(t)
	t.Run("Serve can't grant a caller's socket", func(t *testing.T) {
		s := &Server{TLSConfig: getTLSConfig(), QUICConfig: multipathQUICConfig(t)}
		socket := newUDPConnLocalhost(t)
		require.ErrorIs(t, s.Serve(socket), quic.ErrMultipathUnsupportedV1)
		_, err := socket.WriteToUDP([]byte("x"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
		require.NoError(t, err, "the socket stays the caller's")
	})
	t.Run("a dial hook keeps its constructor's gate", func(t *testing.T) {
		ungranted := &quic.Transport{Conn: newUDPConnLocalhost(t)}
		defer ungranted.Close()
		tr := &Transport{
			QUICConfig:      multipathQUICConfig(t),
			TLSClientConfig: getTLSClientConfig(),
			Dial: func(ctx context.Context, _ string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
				return ungranted.DialEarly(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, tlsConf, conf)
			},
		}
		defer tr.Close()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://127.0.0.1:9/", nil)
		require.NoError(t, err)
		_, err = tr.RoundTrip(req)
		require.ErrorIs(t, err, quic.ErrMultipathNotConfiguredV1)
	})
	t.Run("an address server owns its endpoint", func(t *testing.T) {
		s := &Server{Addr: "127.0.0.1:0", TLSConfig: getTLSConfig(), QUICConfig: multipathQUICConfig(t), Handler: http.NewServeMux()}
		served := make(chan error, 1)
		go func() { served <- s.ListenAndServe() }()
		serverExited := false
		t.Cleanup(func() {
			if serverExited {
				return
			}
			_ = s.Close()
			select {
			case <-served:
			case <-time.After(5 * time.Second):
				t.Error("ListenAndServe did not exit after Close")
			}
		})

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		addr, exited, err := waitForAddressServerListener(ctx, s, served)
		serverExited = exited
		require.NoError(t, err)

		dialer := &quic.Transport{Conn: newUDPConnLocalhost(t)}
		require.NoError(t, dialer.ConfigureMultipathIOV1(time.Second))
		t.Cleanup(func() {
			if closeErr := dialer.Close(); closeErr != nil {
				t.Errorf("close client transport: %v", closeErr)
			}
			stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer stopCancel()
			if stopErr := dialer.WaitMultipathIOStoppedV1(stopCtx); stopErr != nil {
				t.Errorf("wait for client multipath IO stop: %v", stopErr)
			}
		})
		conn, err := dialer.Dial(ctx, addr, getTLSClientConfig(), multipathQUICConfig(t))
		require.NoError(t, err)
		t.Cleanup(func() { conn.CloseWithError(0, "") })

		negotiated, err := conn.MultipathNegotiatedV1()
		require.NoError(t, err)
		require.True(t, negotiated, "the helper granted its own socket before advertising")
		require.NoError(t, s.Close())
		select {
		case err = <-served:
			serverExited = true
		case <-time.After(5 * time.Second):
			serverExited = true
			t.Fatal("ListenAndServe did not exit after Close")
		}
		require.ErrorIs(t, err, http.ErrServerClosed)
	})
}

func firstServerListenerAddr(s *Server) net.Addr {
	if !s.mutex.TryRLock() {
		return nil
	}
	defer s.mutex.RUnlock()
	if len(s.listeners) == 0 {
		return nil
	}
	return (*s.listeners[0].ln).Addr()
}

func earlyServerExitError(err error) error {
	if err == nil {
		return errors.New("ListenAndServe returned nil before registering a listener")
	}
	return err
}

// waitForAddressServerListener waits until ListenAndServe registers its bound
// listener on s or exits via served.
//
// Borrowed invariant: setupListenerForConn appends the bound QUICListener to
// s.listeners under s.mutex after quic.ListenAddrEarly binds the socket and
// before serveListener begins accepting, and removeListener deletes it under
// s.mutex before ListenAndServe returns.
func waitForAddressServerListener(ctx context.Context, s *Server, served <-chan error) (addr net.Addr, exited bool, err error) {
	select {
	case err := <-served:
		return nil, true, earlyServerExitError(err)
	default:
	}
	if addr := firstServerListenerAddr(s); addr != nil {
		return addr, false, nil
	}

	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-served:
			return nil, true, earlyServerExitError(err)
		case <-ctx.Done():
			select {
			case err := <-served:
				return nil, true, earlyServerExitError(err)
			default:
				return nil, false, ctx.Err()
			}
		case <-ticker.C:
			if addr := firstServerListenerAddr(s); addr != nil {
				return addr, false, nil
			}
		}
	}
}

type addrOnlyQUICListener struct {
	addr net.Addr
}

func (l addrOnlyQUICListener) Accept(context.Context) (*quic.Conn, error) {
	return nil, errors.New("not implemented")
}

func (l addrOnlyQUICListener) Close() error { return nil }

func (l addrOnlyQUICListener) Addr() net.Addr { return l.addr }

func TestWaitForAddressServerListener(t *testing.T) {
	t.Run("startup error fails immediately", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := &Server{}
			served := make(chan error, 1)
			wantErr := errors.New("bind: address already in use")
			go func() {
				time.Sleep(5 * time.Millisecond)
				served <- wantErr
			}()

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			start := time.Now()
			addr, exited, err := waitForAddressServerListener(ctx, s, served)
			require.Nil(t, addr)
			require.True(t, exited)
			require.ErrorIs(t, err, wantErr)
			require.Less(t, time.Since(start), time.Second)
		})
	})

	t.Run("startup error wins over concurrent deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			wantErr := errors.New("bind: address already in use")
			for range 50 {
				s := &Server{}
				served := make(chan error, 1)
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() {
					defer close(done)
					time.Sleep(5 * time.Millisecond)
					served <- wantErr
					cancel()
				}()

				addr, exited, err := waitForAddressServerListener(ctx, s, served)
				<-done
				require.Nil(t, addr)
				require.True(t, exited)
				require.ErrorIs(t, err, wantErr)
			}
		})
	})

	t.Run("listener registered returns bound address", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := &Server{}
			served := make(chan error, 1)
			wantAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4242}
			go func() {
				time.Sleep(5 * time.Millisecond)
				var ln QUICListener = addrOnlyQUICListener{addr: wantAddr}
				s.mutex.Lock()
				_ = s.addListener(&ln, true)
				s.mutex.Unlock()
			}()

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			addr, exited, err := waitForAddressServerListener(ctx, s, served)
			require.NoError(t, err)
			require.False(t, exited)
			require.Equal(t, wantAddr, addr)
		})
	})

	t.Run("deadline exceeded", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := &Server{}
			served := make(chan error, 1)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			addr, exited, err := waitForAddressServerListener(ctx, s, served)
			require.Nil(t, addr)
			require.False(t, exited)
			require.ErrorIs(t, err, context.DeadlineExceeded)
		})
	})

	t.Run("deadline not blocked by server mutex", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := &Server{}
			served := make(chan error, 1)
			s.mutex.Lock()
			released := make(chan struct{})
			go func() {
				defer close(released)
				time.Sleep(50 * time.Millisecond)
				s.mutex.Unlock()
			}()

			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			start := time.Now()
			addr, exited, err := waitForAddressServerListener(ctx, s, served)
			elapsed := time.Since(start)
			<-released

			require.Nil(t, addr)
			require.False(t, exited)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Equal(t, 20*time.Millisecond, elapsed)
		})
	})
}
