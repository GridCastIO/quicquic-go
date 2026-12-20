package self_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/testutils/simnet"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConnectionCloseRetransmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rtt = 10 * time.Millisecond
		serverAddr := &net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002}

		var drop atomic.Bool
		var mx sync.Mutex
		var dropped [][]byte
		n := &simnet.Simnet{
			Router: &droppingRouter{Drop: func(p simnet.Packet) bool {
				shouldDrop := drop.Load() && p.From.String() == serverAddr.String()
				if shouldDrop {
					mx.Lock()
					dropped = append(dropped, p.Data)
					mx.Unlock()
				}
				return shouldDrop
			}},
		}
		settings := simnet.NodeBiDiLinkSettings{Latency: rtt / 2}
		clientConn := n.NewEndpoint(&net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001}, settings)
		serverConn := n.NewEndpoint(serverAddr, settings)
		require.NoError(t, n.Start())
		defer n.Close()

		tr := &quic.Transport{Conn: serverConn}
		defer tr.Close()
		server, err := tr.Listen(
			getTLSConfig(),
			getQuicConfig(&quic.Config{DisablePathMTUDiscovery: true}),
		)
		require.NoError(t, err)
		defer server.Close()

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		conn, err := quic.Dial(ctx, clientConn, server.Addr(), getTLSClientConfig(), getQuicConfig(nil))
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")

		sconn, err := server.Accept(ctx)
		require.NoError(t, err)

		time.Sleep(rtt)

		drop.Store(true)
		sconn.CloseWithError(1337, "closing")

		// send 100 packets
		for range 100 {
			str, err := conn.OpenStream()
			require.NoError(t, err)
			_, err = str.Write([]byte("foobar"))
			require.NoError(t, err)

			// A closed connection will drop packets if a very short queue overflows.
			// Waiting for one nanosecond makes synctest process the packet before advancing
			// the synthetic clock.
			time.Sleep(time.Nanosecond)
		}

		time.Sleep(rtt)

		mx.Lock()
		defer mx.Unlock()

		// Expect retransmissions of the CONNECTION_CLOSE for the
		// 1st, 2nd, 4th, 8th, 16th, 32th, 64th packet: 7 in total (+1 for the original packet)
		require.Len(t, dropped, 8)

		// verify all retransmitted packets were identical
		for i := 1; i < len(dropped); i++ {
			require.Equal(t, dropped[0], dropped[i])
		}
	})
}

func TestDrainServerAcceptQueue(t *testing.T) {
	server := newAcceptQueueListener(t)
	dialer := &quic.Transport{Conn: newUDPConnLocalhost(t)}
	defer dialer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(time.Second))
	defer cancel()
	conns := fillAcceptQueue(t, ctx, dialer, server, protocol.MaxAcceptQueueSize)
	require.NoError(t, server.Close())
	requireAcceptQueueDrains(t, ctx, server, conns)
}

func requireAcceptQueueDrains(t *testing.T, ctx context.Context, server *acceptQueueListener, conns []*quic.Conn, accepted ...*quic.Conn) {
	t.Helper()
	// The accept queue isn't ordered by dial order: accept all connections before closing any of them.
	for range protocol.MaxAcceptQueueSize {
		c, err := server.Accept(ctx)
		require.NoError(t, err)
		accepted = append(accepted, c)
	}
	// Check the terminal result independently of the traffic deadline.
	terminal, cancel := context.WithTimeout(t.Context(), scaleDuration(time.Second))
	defer cancel()
	_, err := server.Accept(terminal)
	require.ErrorIs(t, err, quic.ErrServerClosed)

	// An open context alone would miss a listener that stopped routing packets.
	// Include the connection accepted before refill, whose client is also in conns.
	require.Len(t, accepted, len(conns))
	deadline, ok := ctx.Deadline()
	require.True(t, ok)
	want := make([]byte, len(conns))
	for i, conn := range conns {
		require.NoError(t, context.Cause(conn.Context()), "client connection closed")
		str, err := conn.OpenUniStreamSync(ctx)
		require.NoError(t, err)
		require.NoError(t, str.SetWriteDeadline(deadline))
		want[i] = byte(i)
		_, err = str.Write(want[i : i+1])
		require.NoError(t, err)
		require.NoError(t, str.Close())
	}
	got := make([]byte, len(accepted))
	for i, c := range accepted {
		require.NoError(t, context.Cause(c.Context()), "server connection closed")
		str, err := c.AcceptUniStream(ctx)
		require.NoError(t, err)
		require.NoError(t, str.SetReadDeadline(deadline))
		_, err = io.ReadFull(str, got[i:i+1])
		require.NoError(t, err)
	}
	require.ElementsMatch(t, want, got)
	for _, c := range accepted {
		require.NoError(t, c.CloseWithError(0, ""))
	}
}

type brokenConn struct {
	net.PacketConn

	broken   chan struct{}
	breakErr atomic.Pointer[error]
}

func newBrokenConn(conn net.PacketConn) *brokenConn {
	c := &brokenConn{
		PacketConn: conn,
		broken:     make(chan struct{}),
	}
	go func() {
		<-c.broken
		// make calls to ReadFrom return
		c.SetDeadline(time.Now())
	}()
	return c
}

func (c *brokenConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if err := c.breakErr.Load(); err != nil {
		return 0, nil, *err
	}
	n, addr, err := c.PacketConn.ReadFrom(b)
	if err != nil {
		select {
		case <-c.broken:
			err = *c.breakErr.Load()
		default:
		}
	}
	return n, addr, err
}

func (c *brokenConn) Break(e error) {
	c.breakErr.Store(&e)
	close(c.broken)
}

func TestTransportClose(t *testing.T) {
	t.Run("Close", func(t *testing.T) {
		conn := newUDPConnLocalhost(t)
		testTransportClose(t, conn, func() { conn.Close() }, nil)
	})

	t.Run("connection error", func(t *testing.T) {
		t.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")

		bc := newBrokenConn(newUDPConnLocalhost(t))
		testTransportClose(t, bc, func() { bc.Break(assert.AnError) }, assert.AnError)
	})
}

func testTransportClose(t *testing.T, conn net.PacketConn, closeFn func(), expectedErr error) {
	server := newUDPConnLocalhost(t)
	tr := &quic.Transport{Conn: conn}

	errChan := make(chan error, 1)
	go func() {
		_, err := tr.Dial(context.Background(), server.LocalAddr(), &tls.Config{}, getQuicConfig(nil))
		errChan <- err
	}()

	select {
	case <-errChan:
		t.Fatal("didn't expect Dial to return yet")
	case <-time.After(scaleDuration(10 * time.Millisecond)):
	}

	closeFn()

	select {
	case err := <-errChan:
		require.Error(t, err)
		require.ErrorIs(t, err, quic.ErrTransportClosed)
		if expectedErr != nil {
			require.ErrorIs(t, err, expectedErr)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	// it's not possible to dial new connections
	ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(50*time.Millisecond))
	defer cancel()
	_, err := tr.Dial(ctx, server.LocalAddr(), &tls.Config{}, getQuicConfig(nil))
	require.Error(t, err)
	require.ErrorIs(t, err, quic.ErrTransportClosed)
	if expectedErr != nil {
		require.ErrorIs(t, err, expectedErr)
	}

	// it's not possible to create new listeners
	_, err = tr.Listen(&tls.Config{}, nil)
	require.Error(t, err)
	require.ErrorIs(t, err, quic.ErrTransportClosed)
	if expectedErr != nil {
		require.ErrorIs(t, err, expectedErr)
	}
}

// Regression scenario from https://github.com/quic-go/quic-go/issues/5857.
func TestCloseImmediatelyAfterDial(t *testing.T) {
	config := func() *quic.Config {
		return getQuicConfig(&quic.Config{InitialPacketSize: 1452, DisablePathMTUDiscovery: true})
	}
	server, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), config())
	require.NoError(t, err)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
	defer cancel()
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		conn, err := server.Accept(ctx)
		if err != nil {
			return
		}
		defer conn.CloseWithError(0, "cleanup")
		select {
		case <-conn.Context().Done():
		case <-ctx.Done():
		}
	}()
	// Cancel and join the accept worker even when dialing or closing fails.
	defer func() {
		cancel()
		<-workerDone
	}()
	conn, err := quic.Dial(ctx, newUDPConnLocalhost(t), server.Addr(), getTLSClientConfig(), config())
	require.NoError(t, err)
	defer conn.CloseWithError(0, "cleanup")
	require.NoError(t, conn.CloseWithError(42, "immediate close"))
	var appErr *quic.ApplicationError
	require.ErrorAs(t, context.Cause(conn.Context()), &appErr)
	require.False(t, appErr.Remote)
	require.Equal(t, quic.ApplicationErrorCode(42), appErr.ErrorCode)
	require.Equal(t, "immediate close", appErr.ErrorMessage)
}
