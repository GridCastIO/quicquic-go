package quic

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/testdata"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func exchangeBidirectionalStreamAndDatagram(t *testing.T, ctx context.Context, client, server *Conn, tag string) {
	t.Helper()

	// Bidirectional stream: client -> server -> client.
	srvDone := make(chan error, 1)
	go func() {
		str, err := server.AcceptStream(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		buf, err := io.ReadAll(str)
		if err != nil {
			srvDone <- err
			return
		}
		if _, err := str.Write(append([]byte("echo:"), buf...)); err != nil {
			srvDone <- err
			return
		}
		srvDone <- str.Close()
	}()

	cliStr, err := client.OpenStreamSync(ctx)
	require.NoError(t, err)
	_, err = cliStr.Write([]byte("stream-" + tag))
	require.NoError(t, err)
	require.NoError(t, cliStr.Close())
	reply, err := io.ReadAll(cliStr)
	require.NoError(t, err)
	require.Equal(t, "echo:stream-"+tag, string(reply))
	require.NoError(t, <-srvDone)

	// Bidirectional datagrams: client -> server and server -> client.
	c2s := []byte("dgram-c2s-" + tag)
	s2c := []byte("dgram-s2c-" + tag)
	require.NoError(t, client.SendDatagram(c2s))
	gotC2S, err := server.ReceiveDatagram(ctx)
	require.NoError(t, err)
	require.Equal(t, c2s, gotC2S)

	require.NoError(t, server.SendDatagram(s2c))
	gotS2C, err := client.ReceiveDatagram(ctx)
	require.NoError(t, err)
	require.Equal(t, s2c, gotS2C)
}

func TestLegacyMigrationRejectsClosedAndMismatchedTargets(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	serverTr := &Transport{Conn: newUDPConnLocalhost(t), ConnectionIDLength: 4}
	t.Cleanup(func() { serverTr.Close() })
	conf := &Config{EnableDatagrams: true}
	ln, err := serverTr.Listen(testdata.GetTLSConfig(), conf)
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })

	accepted := make(chan *Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	clientTr := &Transport{Conn: newUDPConnLocalhost(t), ConnectionIDLength: 4}
	t.Cleanup(func() { clientTr.Close() })
	client, err := clientTr.Dial(ctx, ln.Addr(), candidateClientTLS(), conf)
	require.NoError(t, err)
	t.Cleanup(func() { client.CloseWithError(0, "") })

	var server *Conn
	select {
	case server = <-accepted:
		t.Cleanup(func() { server.CloseWithError(0, "") })
	case err := <-acceptErr:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("timed out waiting for server accept")
	}

	// Warm up the connection with bidirectional stream and datagram traffic.
	exchangeBidirectionalStreamAndDatagram(t, ctx, client, server, "warmup")
	originAddr := client.LocalAddr()

	// Case 1: target with matching 4-byte decoder closed after AddPath and before Probe.
	closedTarget := &Transport{Conn: newUDPConnLocalhost(t), ConnectionIDLength: 4}
	closedPath, err := client.AddPath(closedTarget)
	require.NoError(t, err)
	require.NoError(t, closedTarget.Close())

	probeCtx1, cancel1 := context.WithTimeout(ctx, time.Second)
	defer cancel1()
	err = closedPath.Probe(probeCtx1)
	require.Error(t, err)
	require.NotErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorIs(t, err, net.ErrClosed)
	require.NoError(t, probeCtx1.Err(), "closed target must fail before probe deadline")
	require.ErrorIs(t, closedPath.Switch(), ErrPathNotValidated)
	require.ErrorIs(t, closedPath.Probe(probeCtx1), net.ErrClosed)

	closedTarget.mutex.Lock()
	closedRoutes := len(closedTarget.handlers)
	closedTarget.mutex.Unlock()
	require.Zero(t, closedRoutes, "closed target must acquire zero routes")

	exchangeBidirectionalStreamAndDatagram(t, ctx, client, server, "after-closed-target")
	require.Equal(t, originAddr, client.LocalAddr())

	// Case 2: live target with mismatched 8-byte short-header decoder.
	mismatchedTarget := &Transport{Conn: newUDPConnLocalhost(t), ConnectionIDLength: 8}
	t.Cleanup(func() { mismatchedTarget.Close() })
	mismatchedPath, err := client.AddPath(mismatchedTarget)
	require.NoError(t, err)

	incumbentCID := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8})
	incumbent := &mockPacketHandler{}
	require.True(t, (*packetHandlerMap)(mismatchedTarget).AddPath(incumbentCID, 0, incumbent))

	probeCtx2, cancel2 := context.WithTimeout(ctx, time.Second)
	defer cancel2()
	err = mismatchedPath.Probe(probeCtx2)
	require.Error(t, err)
	require.NotErrorIs(t, err, context.DeadlineExceeded)
	require.NoError(t, probeCtx2.Err(), "mismatched target must fail before probe deadline")
	require.ErrorIs(t, mismatchedPath.Switch(), ErrPathNotValidated)
	require.Error(t, mismatchedPath.Probe(probeCtx2))

	mismatchedTarget.mutex.Lock()
	mismatchedRoutes := len(mismatchedTarget.handlers)
	mismatchedTarget.mutex.Unlock()
	require.Equal(t, 1, mismatchedRoutes, "mismatched target must acquire zero client routes")
	gotIncumbent, ok := (*packetHandlerMap)(mismatchedTarget).Get(incumbentCID)
	require.True(t, ok)
	require.Same(t, incumbent, gotIncumbent)

	exchangeBidirectionalStreamAndDatagram(t, ctx, client, server, "after-mismatched-target")
	require.Equal(t, originAddr, client.LocalAddr())

	// Case 3: compatible live 4-byte target still probes and switches cleanly.
	compatibleTarget := &Transport{Conn: newUDPConnLocalhost(t), ConnectionIDLength: 4}
	t.Cleanup(func() { compatibleTarget.Close() })
	compatiblePath, err := client.AddPath(compatibleTarget)
	require.NoError(t, err)

	probeCtx3, cancel3 := context.WithTimeout(ctx, time.Second)
	defer cancel3()
	require.NoError(t, compatiblePath.Probe(probeCtx3))
	require.NoError(t, compatiblePath.Switch())

	exchangeBidirectionalStreamAndDatagram(t, ctx, client, server, "after-compatible-switch")
	require.Equal(t, compatibleTarget.Conn.LocalAddr(), client.LocalAddr())

	// Close client and verify rejected targets were never added to connRunners.
	require.NoError(t, client.CloseWithError(0, "done"))
	<-client.Context().Done()
	_, closedAttached := client.connIDGenerator.connRunners[(*packetHandlerMap)(closedTarget)]
	require.False(t, closedAttached)
	_, mismatchedAttached := client.connIDGenerator.connRunners[(*packetHandlerMap)(mismatchedTarget)]
	require.False(t, mismatchedAttached)
	_, compatibleAttached := client.connIDGenerator.connRunners[(*packetHandlerMap)(compatibleTarget)]
	require.True(t, compatibleAttached)
	gotIncumbent, ok = (*packetHandlerMap)(mismatchedTarget).Get(incumbentCID)
	require.True(t, ok)
	require.Same(t, incumbent, gotIncumbent)
}

func TestPacketHandlerMapShutdownAndOriginalDestCIDAlias(t *testing.T) {
	t.Run("closed transport rejects all route registrations", func(t *testing.T) {
		tr := &Transport{Conn: newUDPConnLocalhost(t), ConnectionIDLength: 4}
		require.NoError(t, tr.init(false))
		require.NoError(t, tr.Close())

		m := (*packetHandlerMap)(tr)
		h := &mockPacketHandler{}
		cid := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
		alias := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})

		require.False(t, m.Add(cid, h))
		require.False(t, m.AddPath(cid, 0, h))
		require.False(t, m.AddWithConnID(alias, cid, h))

		tr.mutex.Lock()
		n := len(tr.handlers)
		tr.mutex.Unlock()
		require.Zero(t, n)
	})

	t.Run("server original dest CID alias routes by encoded long-header length", func(t *testing.T) {
		tr := &Transport{
			connIDLen: 4,
			handlers:  make(map[protocol.ConnectionID]packetHandlerEntry),
			logger:    utils.DefaultLogger,
		}
		m := (*packetHandlerMap)(tr)
		packets := make(chan receivedPacket, 2)
		h := &mockPacketHandler{packets: packets}

		alias8B := protocol.ParseConnectionID([]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88})
		local4B := protocol.ParseConnectionID([]byte{0xaa, 0xbb, 0xcc, 0xdd})

		require.True(t, m.AddWithConnID(alias8B, local4B, h))
		// Locally issued CID with mismatched length is rejected by AddPath.
		require.False(t, m.AddPath(alias8B, 0, h))

		// Incoming Initial long-header packet with 8-byte DCID routes to h despite connIDLen == 4.
		hdr := &wire.ExtendedHeader{
			Header: wire.Header{
				Type:             protocol.PacketTypeInitial,
				DestConnectionID: alias8B,
				SrcConnectionID:  protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
				Version:          protocol.Version1,
				Length:           2,
			},
			PacketNumber:    1,
			PacketNumberLen: protocol.PacketNumberLen1,
		}
		raw, err := hdr.Append(nil, protocol.Version1)
		require.NoError(t, err)
		raw = append(raw, 0, 0)
		buf := getPacketBuffer()
		buf.Data = append(buf.Data[:0], raw...)
		tr.handlePacket(receivedPacket{buffer: buf, data: buf.Data})
		p := <-packets
		p.buffer.Release()

		// Incoming short-header packet with 4-byte local DCID also routes to h.
		shortBuf := getPacketBuffer()
		shortBuf.Data = append(append(shortBuf.Data[:0], 0x40), local4B.Bytes()...)
		tr.handlePacket(receivedPacket{buffer: shortBuf, data: shortBuf.Data})
		p = <-packets
		p.buffer.Release()
	})

	t.Run("attachLegacyRoutes validates local width and preserves alias and incumbents", func(t *testing.T) {
		alias8B := protocol.ParseConnectionID([]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88})
		local4BA := protocol.ParseConnectionID([]byte{0x01, 0x02, 0x03, 0x04})
		local4BB := protocol.ParseConnectionID([]byte{0x05, 0x06, 0x07, 0x08})

		owner := &mockPacketHandler{}
		incumbent := &mockPacketHandler{}

		// Compatible 4-byte transport accepts 8-byte alias + 4-byte local CIDs.
		compat := newTestPacketHandlerMap(4)
		require.NoError(t, compat.attachLegacyRoutes(&alias8B, []protocol.ConnectionID{local4BA, local4BB}, -1, owner))
		for _, cid := range []protocol.ConnectionID{alias8B, local4BA, local4BB} {
			h, ok := compat.Get(cid)
			require.True(t, ok)
			require.Same(t, owner, h)
		}

		// Mismatched 8-byte transport rejects 4-byte local CIDs atomically without installing alias or touching incumbent.
		mismatched := newTestPacketHandlerMap(8)
		incCID := protocol.ParseConnectionID([]byte{0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98})
		require.True(t, mismatched.AddPath(incCID, 0, incumbent))
		err := mismatched.attachLegacyRoutes(&alias8B, []protocol.ConnectionID{local4BA, local4BB}, -1, owner)
		require.Error(t, err)
		require.True(t, isLegacyTargetRejection(err))
		for _, cid := range []protocol.ConnectionID{alias8B, local4BA, local4BB} {
			_, ok := mismatched.Get(cid)
			require.False(t, ok)
		}
		h, ok := mismatched.Get(incCID)
		require.True(t, ok)
		require.Same(t, incumbent, h)

		// Occupancy collision on a compatible 4-byte transport returns non-rejection errConnIDRegistrationFailed and leaves zero partial routes.
		colliding := newTestPacketHandlerMap(4)
		require.True(t, colliding.AddPath(local4BB, 0, incumbent))
		err = colliding.attachLegacyRoutes(&alias8B, []protocol.ConnectionID{local4BA, local4BB}, -1, owner)
		require.ErrorIs(t, err, errConnIDRegistrationFailed)
		require.False(t, isLegacyTargetRejection(err))
		_, ok = colliding.Get(alias8B)
		require.False(t, ok)
		_, ok = colliding.Get(local4BA)
		require.False(t, ok)
		h, ok = colliding.Get(local4BB)
		require.True(t, ok)
		require.Same(t, incumbent, h)

		// Through connIDGenerator.AddConnRunner with connectionRunnerCallbacks, rejected targets leave no runner membership.
		origin := newTestPacketHandlerMap(4)
		fakeConn := &Conn{}
		require.True(t, origin.AddPath(local4BA, 0, fakeConn))
		aliasCopy := alias8B
		g := newConnIDGenerator(
			origin,
			local4BA,
			&aliasCopy,
			newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
			connectionRunnerCallbacks(origin, fakeConn),
			func(wire.Frame) {},
			&scriptedConnIDGenerator{
				connLen: 4,
				next:    func(int) (protocol.ConnectionID, error) { return local4BB, nil },
			},
		)
		require.NoError(t, g.SetMaxActiveConnIDs(2))

		closedRunner := newTestPacketHandlerMap(4)
		(*Transport)(closedRunner).transportClosed = true
		err = g.AddConnRunner(closedRunner, connectionRunnerCallbacks(closedRunner, fakeConn))
		require.ErrorIs(t, err, net.ErrClosed)
		require.True(t, isLegacyTargetRejection(err))
		require.NotContains(t, g.connRunners, closedRunner)

		err = g.AddConnRunner(mismatched, connectionRunnerCallbacks(mismatched, fakeConn))
		require.Error(t, err)
		require.True(t, isLegacyTargetRejection(err))
		require.NotContains(t, g.connRunners, mismatched)

		err = g.AddConnRunner(colliding, connectionRunnerCallbacks(colliding, fakeConn))
		require.ErrorIs(t, err, errConnIDRegistrationFailed)
		require.False(t, isLegacyTargetRejection(err))
		require.NotContains(t, g.connRunners, colliding)

		g.RemoveAll()
		h, ok = mismatched.Get(incCID)
		require.True(t, ok)
		require.Same(t, incumbent, h)
		h, ok = colliding.Get(local4BB)
		require.True(t, ok)
		require.Same(t, incumbent, h)
	})

	t.Run("attachLegacyRoutes refuses in-batch duplicate keys and validates empty-active-set width", func(t *testing.T) {
		local4BA := protocol.ParseConnectionID([]byte{0x01, 0x02, 0x03, 0x04})
		local4BB := protocol.ParseConnectionID([]byte{0x05, 0x06, 0x07, 0x08})
		owner := &mockPacketHandler{}

		// Equal alias and local CID on a compatible map fails atomically with errConnIDRegistrationFailed.
		dupAliasMap := newTestPacketHandlerMap(4)
		aliasEqual := local4BA
		err := dupAliasMap.attachLegacyRoutes(&aliasEqual, []protocol.ConnectionID{local4BA, local4BB}, -1, owner)
		require.ErrorIs(t, err, errConnIDRegistrationFailed)
		require.False(t, isLegacyTargetRejection(err))
		for _, cid := range []protocol.ConnectionID{local4BA, local4BB} {
			_, ok := dupAliasMap.Get(cid)
			require.False(t, ok)
		}

		// Duplicate local CIDs in one batch also fail atomically with errConnIDRegistrationFailed.
		dupLocalMap := newTestPacketHandlerMap(4)
		err = dupLocalMap.attachLegacyRoutes(nil, []protocol.ConnectionID{local4BA, local4BA}, -1, owner)
		require.ErrorIs(t, err, errConnIDRegistrationFailed)
		_, ok := dupLocalMap.Get(local4BA)
		require.False(t, ok)

		// Through AddConnRunner, equal alias and active local CID leaves no routes or runner membership.
		origin := newTestPacketHandlerMap(4)
		fakeConn := &Conn{}
		aliasCopy := local4BA
		g := newConnIDGenerator(
			origin,
			local4BA,
			&aliasCopy,
			newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
			connectionRunnerCallbacks(origin, fakeConn),
			func(wire.Frame) {},
			&protocol.DefaultConnectionIDGenerator{ConnLen: 4},
		)
		target := newTestPacketHandlerMap(4)
		err = g.AddConnRunner(target, connectionRunnerCallbacks(target, fakeConn))
		require.ErrorIs(t, err, errConnIDRegistrationFailed)
		_, attached := g.connRunners[target]
		require.False(t, attached)
		_, ok = target.Get(local4BA)
		require.False(t, ok)

		// Empty active local CID set falls back to generator width: matching succeeds, mismatched rejects.
		emptyMatch := newTestPacketHandlerMap(4)
		require.NoError(t, emptyMatch.attachLegacyRoutes(nil, nil, 4, owner))
		emptyMismatch := newTestPacketHandlerMap(8)
		err = emptyMismatch.attachLegacyRoutes(nil, nil, 4, owner)
		require.Error(t, err)
		require.True(t, isLegacyTargetRejection(err))
	})

	t.Run("attachLegacyRoutes serializes with concurrent Transport.Close", func(t *testing.T) {
		local4B := protocol.ParseConnectionID([]byte{0x01, 0x02, 0x03, 0x04})
		for range 32 {
			tr := &Transport{Conn: newUDPConnLocalhost(t), ConnectionIDLength: 4}
			require.NoError(t, tr.init(false))
			destroyed := make(chan error, 1)
			h := &mockPacketHandler{destruction: destroyed}

			start := make(chan struct{})
			var wg sync.WaitGroup
			var attachErr error
			wg.Go(func() {
				<-start
				attachErr = (*packetHandlerMap)(tr).attachLegacyRoutes(nil, []protocol.ConnectionID{local4B}, -1, h)
			})
			wg.Go(func() {
				<-start
				_ = tr.Close()
			})
			close(start)
			wg.Wait()

			if attachErr == nil {
				// Attached before shutdown began: Close's endHandlers must have observed and destroyed h.
				select {
				case err := <-destroyed:
					require.Error(t, err)
				default:
					t.Fatal("handler attached before Close was not destroyed by shutdown")
				}
			} else {
				// Shutdown won: target rejection with net.ErrClosed and zero routes installed.
				require.True(t, isLegacyTargetRejection(attachErr))
				require.ErrorIs(t, attachErr, net.ErrClosed)
				_, ok := (*packetHandlerMap)(tr).Get(local4B)
				require.False(t, ok, "route installed after Transport.Close began")
			}
		}
	})
}
