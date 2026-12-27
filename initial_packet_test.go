package quic

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/handshake"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/testdata"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// An inspectedPacketConn shows each datagram to inspect before the Transport
// reads it, like a program that reads its packets itself.
type inspectedPacketConn struct {
	net.PacketConn
	inspect func(packet []byte, remote net.Addr)
}

func (c *inspectedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	if err == nil {
		c.inspect(b[:n], addr)
	}
	return n, addr, err
}

func TestCheckInitialPacketAcrossRetry(t *testing.T) {
	key := TokenGeneratorKey{1, 2, 3}
	// Only a hung test may reach a limit, so a paused process doesn't fail.
	conf := &Config{HandshakeIdleTimeout: time.Minute}
	clientTLS := candidateClientTLS()
	var mu sync.Mutex
	var found []InitialPacketStatusV1
	tr := &Transport{
		Conn: &inspectedPacketConn{
			PacketConn: newUDPConnLocalhost(t),
			inspect: func(packet []byte, remote net.Addr) {
				mu.Lock()
				defer mu.Unlock()
				found = append(found, CheckInitialPacketV1(key, conf, 0, packet, remote))
			},
		},
		TokenGeneratorKey:   &key,
		VerifySourceAddress: func(net.Addr) bool { return true },
	}
	defer tr.Close()
	ln, err := tr.Listen(testdata.GetTLSConfig(), conf)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(2*time.Minute))
	defer cancel()
	clientTr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer clientTr.Close()
	client, err := clientTr.Dial(ctx, ln.Addr(), clientTLS, conf)
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")

	mu.Lock()
	defer mu.Unlock()
	// A ClientHello can take more than one datagram, both before and after the Retry.
	// Later packets of the handshake are not first packets.
	found = slices.Compact(found)
	require.GreaterOrEqual(t, len(found), 2)
	require.Equal(t, []InitialPacketStatusV1{InitialPacketWithoutTokenV1, InitialPacketWithTokenV1}, found[:2])
}

// longHeaderDatagram returns a datagram of the given size that one packet fills.
func longHeaderDatagram(t testing.TB, hdr wire.Header, size int) []byte {
	t.Helper()
	extHdr := &wire.ExtendedHeader{Header: hdr, PacketNumberLen: protocol.PacketNumberLen4}
	b, err := extHdr.Append(nil, hdr.Version)
	require.NoError(t, err)
	require.LessOrEqual(t, len(b), size)
	extHdr.Length = protocol.ByteCount(size-len(b)) + protocol.ByteCount(extHdr.PacketNumberLen)
	b, err = extHdr.Append(nil, hdr.Version)
	require.NoError(t, err)
	return append(b, make([]byte, size-len(b))...)
}

func initialHeader(token []byte) wire.Header {
	return wire.Header{
		Type:             protocol.PacketTypeInitial,
		Version:          protocol.Version1,
		SrcConnectionID:  protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		DestConnectionID: protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}),
		Token:            token,
	}
}

func TestCheckInitialPacketToken(t *testing.T) {
	key := TokenGeneratorKey{1, 2, 3}
	ip := net.IP{192, 0, 2, 1}
	client := &net.UDPAddr{IP: ip, Port: 1234}
	changeByte := func(token []byte) { token[len(token)-1] ^= 1 }

	const (
		invalid      = InitialPacketInvalidV1
		withoutToken = InitialPacketWithoutTokenV1
		withToken    = InitialPacketWithTokenV1
	)
	for _, tc := range []struct {
		name        string
		key         TokenGeneratorKey // if set, the key of the check
		conf        *Config
		maxTokenAge time.Duration
		age         time.Duration
		remote      net.Addr // if set, where the packet comes from
		change      func(token []byte)

		wantRetry   InitialPacketStatusV1 // for a token from a Retry
		wantEarlier InitialPacketStatusV1 // for a token from an earlier connection
	}{
		{name: "new", wantRetry: withToken, wantEarlier: withToken},
		// The token proves the IP address and not the port.
		{name: "another port", remote: &net.UDPAddr{IP: ip, Port: 4321}, wantRetry: withToken, wantEarlier: withToken},

		// A server starts no connection for a Retry token that proves nothing, and ignores the other one.
		{name: "another address", remote: &net.UDPAddr{IP: net.IP{192, 0, 2, 2}, Port: 1234}, wantRetry: invalid, wantEarlier: withoutToken},
		{name: "address mapped to IPv6", remote: &net.UDPAddr{IP: ip.To16(), Port: 1234}, wantRetry: invalid, wantEarlier: withoutToken},
		{name: "expired", age: 24*time.Hour + 1, wantRetry: invalid, wantEarlier: withoutToken},

		// Both kinds have a maximum age of their own.
		{name: "Retry's default age", age: 10 * time.Second, wantRetry: withToken, wantEarlier: withToken},
		{name: "above Retry's default age", age: 10*time.Second + 1, wantRetry: invalid, wantEarlier: withToken},
		{name: "above Retry's configured age", conf: &Config{HandshakeIdleTimeout: time.Second}, age: 2*time.Second + 1, wantRetry: invalid, wantEarlier: withToken},
		{name: "default age", age: 24 * time.Hour, wantRetry: invalid, wantEarlier: withToken},
		{name: "configured age", maxTokenAge: 48 * time.Hour, age: 24*time.Hour + 1, wantRetry: invalid, wantEarlier: withToken},
		{name: "above the configured age", maxTokenAge: time.Second, age: time.Second + 1, wantRetry: withToken, wantEarlier: withoutToken},

		// A token that doesn't decode is ignored, whatever it was.
		{name: "changed byte", change: changeByte, wantRetry: withoutToken, wantEarlier: withoutToken},
		{name: "another key", key: TokenGeneratorKey{3, 2, 1}, wantRetry: withoutToken, wantEarlier: withoutToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				generator := handshake.NewTokenGenerator(key)
				retryToken, err := generator.NewRetryToken(client, protocol.ParseConnectionID([]byte{8, 7, 6, 5, 4, 3, 2, 1}), protocol.ParseConnectionID([]byte{4, 3, 2, 1}))
				require.NoError(t, err)
				earlierToken, err := generator.NewToken(client, 10*time.Millisecond)
				require.NoError(t, err)
				time.Sleep(tc.age)

				checkKey := key
				if tc.key != (TokenGeneratorKey{}) {
					checkKey = tc.key
				}
				var remote net.Addr = client
				if tc.remote != nil {
					remote = tc.remote
				}
				check := func(token []byte) InitialPacketStatusV1 {
					if tc.change != nil {
						tc.change(token)
					}
					packet := longHeaderDatagram(t, initialHeader(token), protocol.MinInitialPacketSize)
					before := slices.Clone(packet)
					status := CheckInitialPacketV1(checkKey, tc.conf, tc.maxTokenAge, packet, remote)
					require.Equal(t, before, packet, "the packet still has to reach a Transport")
					return status
				}
				require.Equal(t, tc.wantRetry, check(retryToken), "token from a Retry")
				require.Equal(t, tc.wantEarlier, check(earlierToken), "token from an earlier connection")
			})
		})
	}
}

func TestCheckInitialPacketHeader(t *testing.T) {
	const size = protocol.MinInitialPacketSize
	datagram := func(size int, change func(*wire.Header)) []byte {
		hdr := initialHeader(nil)
		change(&hdr)
		return longHeaderDatagram(t, hdr, size)
	}
	valid := datagram(size, func(*wire.Header) {})
	withVersion := func(v protocol.Version) []byte {
		b := slices.Clone(valid)
		binary.BigEndian.PutUint32(b[1:], uint32(v))
		return b
	}
	tokenLenAboveSize := slices.Clone(valid)
	// The token length follows the first byte, the version and both connection IDs with their lengths.
	tokenLenOffset := 1 + 4 + (1 + 8) + (1 + 4)
	require.Zero(t, valid[tokenLenOffset], "no token")
	binary.BigEndian.PutUint16(tokenLenAboveSize[tokenLenOffset:], 0x4000|size)
	random := make([]byte, size)
	rand.Read(random)
	shortHeader, err := wire.AppendShortHeader(nil, protocol.ParseConnectionID([]byte{1, 2, 3, 4}), 1337, protocol.PacketNumberLen2, protocol.KeyPhaseOne)
	require.NoError(t, err)
	retry := initialHeader(make([]byte, size))
	retry.Type = protocol.PacketTypeRetry
	retryPacket, err := (&wire.ExtendedHeader{Header: retry}).Append(nil, retry.Version)
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		conf   *Config
		packet []byte
		want   InitialPacketStatusV1
	}{
		{name: "QUIC v1", packet: valid, want: InitialPacketWithoutTokenV1},
		{name: "QUIC v2", packet: datagram(size, func(h *wire.Header) { h.Version = protocol.Version2 }), want: InitialPacketWithoutTokenV1},
		{
			name:   "version that the server doesn't accept",
			conf:   &Config{Versions: []Version{Version1}},
			packet: datagram(size, func(h *wire.Header) { h.Version = protocol.Version2 }),
			want:   InitialPacketInvalidV1,
		},
		{name: "unknown version", packet: withVersion(0x1234), want: InitialPacketInvalidV1},
		{name: "Version Negotiation packet", packet: withVersion(0), want: InitialPacketInvalidV1},

		{name: "datagram too small", packet: datagram(size-1, func(*wire.Header) {}), want: InitialPacketInvalidV1},
		{
			name:   "destination connection ID too short",
			packet: datagram(size, func(h *wire.Header) { h.DestConnectionID = protocol.ParseConnectionID(make([]byte, 7)) }),
			want:   InitialPacketInvalidV1,
		},
		{
			// After a Retry the server chose this ID, so its length says nothing. It isn't checked for any token.
			name: "short destination connection ID with a token",
			packet: datagram(size, func(h *wire.Header) {
				h.DestConnectionID = protocol.ParseConnectionID(make([]byte, 7))
				h.Token = []byte("made up")
			}),
			want: InitialPacketWithoutTokenV1,
		},

		{name: "Handshake packet", packet: datagram(size, func(h *wire.Header) { h.Type = protocol.PacketTypeHandshake }), want: InitialPacketInvalidV1},
		{name: "0-RTT packet", packet: datagram(size, func(h *wire.Header) { h.Type = protocol.PacketType0RTT }), want: InitialPacketInvalidV1},
		{name: "Retry packet", packet: append(retryPacket, make([]byte, 16)...), want: InitialPacketInvalidV1},
		{name: "short header packet", packet: append(shortHeader, make([]byte, size)...), want: InitialPacketInvalidV1},

		{name: "cut packet", packet: datagram(size+100, func(*wire.Header) {})[:size+50], want: InitialPacketInvalidV1},
		{name: "cut token", packet: tokenLenAboveSize, want: InitialPacketInvalidV1},
		{name: "cut version", packet: valid[:4], want: InitialPacketInvalidV1},
		{name: "random bytes", packet: random, want: InitialPacketInvalidV1},
		{name: "no bytes", packet: nil, want: InitialPacketInvalidV1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remote := &net.UDPAddr{IP: net.IP{192, 0, 2, 1}, Port: 1234}
			require.Equal(t, tc.want, CheckInitialPacketV1(TokenGeneratorKey{1}, tc.conf, 0, tc.packet, remote))
		})
	}
}

func FuzzCheckInitialPacketV1(f *testing.F) {
	key, anotherKey := TokenGeneratorKey{1}, TokenGeneratorKey{2}
	remote := &net.UDPAddr{IP: net.IP{192, 0, 2, 1}, Port: 1234}
	generator := handshake.NewTokenGenerator(key)
	retryToken, err := generator.NewRetryToken(remote, protocol.ParseConnectionID([]byte{8, 7, 6, 5, 4, 3, 2, 1}), protocol.ParseConnectionID([]byte{4, 3, 2, 1}))
	require.NoError(f, err)
	earlierToken, err := generator.NewToken(remote, 10*time.Millisecond)
	require.NoError(f, err)

	for _, version := range []protocol.Version{protocol.Version1, protocol.Version2} {
		for _, token := range [][]byte{nil, retryToken, earlierToken, []byte("made up")} {
			hdr := initialHeader(token)
			hdr.Version = version
			f.Add(longHeaderDatagram(f, hdr, protocol.MinInitialPacketSize))
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		CheckInitialPacketV1(key, nil, 0, data, remote)
		require.NotEqual(t, InitialPacketWithTokenV1, CheckInitialPacketV1(anotherKey, nil, 0, data, remote), "nobody has a token for this key")
	})
}
