package quic

import (
	"bytes"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestCryptoStreamDataAssembly(t *testing.T) {
	str := newCryptoStream()
	require.NoError(t, str.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("bar"), Offset: 3}))
	require.NoError(t, str.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("foo")}))
	// receive a retransmission
	require.NoError(t, str.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("bar"), Offset: 3}))

	var data []byte
	for {
		b := str.GetCryptoData()
		if b == nil {
			break
		}
		data = append(data, b...)
	}
	require.Equal(t, []byte("foobar"), data)
}

func TestCryptoStreamReceiveWindow(t *testing.T) {
	testCases := []struct {
		name      string
		newStream func() interface {
			HandleCryptoFrame(*wire.CryptoFrame) error
			GetCryptoData() []byte
		}
		window protocol.ByteCount
	}{
		{
			name: "Initial client",
			newStream: func() interface {
				HandleCryptoFrame(*wire.CryptoFrame) error
				GetCryptoData() []byte
			} {
				return newInitialCryptoStream(true)
			},
			window: 16 * 1024,
		},
		{
			name: "Initial server",
			newStream: func() interface {
				HandleCryptoFrame(*wire.CryptoFrame) error
				GetCryptoData() []byte
			} {
				return newInitialCryptoStream(false)
			},
			window: 16 * 1024,
		},
		{
			name: "Handshake and 1-RTT",
			newStream: func() interface {
				HandleCryptoFrame(*wire.CryptoFrame) error
				GetCryptoData() []byte
			} {
				return newCryptoStream()
			},
			window: 64 * 1024,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			stream := tc.newStream()
			bufferExceeded := &qerr.TransportError{ErrorCode: qerr.CryptoBufferExceeded}

			require.NoError(t, stream.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("foobar")}))

			// ReadPos is still 0: exact boundary ReadPos + window is accepted, ReadPos + window + 1 is rejected.
			require.NoError(t, stream.HandleCryptoFrame(&wire.CryptoFrame{
				Offset: tc.window - 1,
				Data:   []byte("x"),
			}))
			err := stream.HandleCryptoFrame(&wire.CryptoFrame{
				Offset: tc.window,
				Data:   []byte("y"),
			})
			require.ErrorIs(t, err, bufferExceeded)
			require.ErrorContains(t, err, fmt.Sprintf("maximum allowed %d", tc.window))

			// Advance ReadPos by 6 bytes: exact boundary 6 + window is accepted, 6 + window + 1 is rejected.
			require.Equal(t, []byte("foobar"), stream.GetCryptoData())
			require.Nil(t, stream.GetCryptoData())

			require.NoError(t, stream.HandleCryptoFrame(&wire.CryptoFrame{
				Offset: tc.window + 5,
				Data:   []byte("y"),
			}))
			require.Nil(t, stream.GetCryptoData())

			err = stream.HandleCryptoFrame(&wire.CryptoFrame{
				Offset: tc.window + 6,
				Data:   []byte("z"),
			})
			require.ErrorIs(t, err, bufferExceeded)
			require.ErrorContains(t, err, fmt.Sprintf("maximum allowed %d", tc.window+6))
		})
	}
}

func TestCryptoStreamOverlapAfterReceiveWindowAdvances(t *testing.T) {
	const window = 64 * 1024
	stream := newCryptoStream()

	prefix := make([]byte, window)
	require.NoError(t, stream.HandleCryptoFrame(&wire.CryptoFrame{Data: prefix}))
	require.Len(t, stream.GetCryptoData(), window)

	require.NoError(t, stream.HandleCryptoFrame(&wire.CryptoFrame{
		Offset: window + 3,
		Data:   []byte("def"),
	}))
	require.NoError(t, stream.HandleCryptoFrame(&wire.CryptoFrame{
		Offset: window,
		Data:   []byte("abcdef"),
	}))
	require.NoError(t, stream.HandleCryptoFrame(&wire.CryptoFrame{
		Offset: window,
		Data:   []byte("abcdef"),
	}))

	require.Equal(t, []byte("abcdef"), stream.GetCryptoData())
	require.Nil(t, stream.GetCryptoData())
}

func TestCryptoStreamAtMaximumOffset(t *testing.T) {
	stream := newCryptoStream()
	stream.queue.readPos = protocol.MaxByteCount - 3
	stream.queue.gaps[0][0].Start = protocol.MaxByteCount - 3
	frame := &wire.CryptoFrame{
		Offset: protocol.MaxByteCount - 3,
		Data:   []byte("end"),
	}

	require.NoError(t, stream.HandleCryptoFrame(frame))
	require.Equal(t, []byte("end"), stream.GetCryptoData())
	require.NoError(t, stream.HandleCryptoFrame(frame))
	require.Nil(t, stream.GetCryptoData())
}

func TestCryptoStreamAtMaximumOffsetWithMultipleGapChunks(t *testing.T) {
	const fragmentedWindow = 256
	start := protocol.MaxByteCount - fragmentedWindow
	stream := newCryptoStream()
	stream.queue.readPos = start
	stream.queue.gaps[0][0].Start = start

	for offset := start + 1; offset < protocol.MaxByteCount; offset += 2 {
		require.NoError(t, stream.HandleCryptoFrame(&wire.CryptoFrame{
			Offset: offset,
			Data:   []byte("x"),
		}))
	}
	require.Greater(t, len(stream.queue.gaps), 1)

	lastChunk := stream.queue.gaps[len(stream.queue.gaps)-1]
	suffixStart := lastChunk[0].Start
	suffix := bytes.Repeat([]byte("s"), int(protocol.MaxByteCount-suffixStart))
	require.NoError(t, stream.HandleCryptoFrame(&wire.CryptoFrame{
		Offset: suffixStart,
		Data:   suffix,
	}))
	require.NotEmpty(t, stream.queue.gaps)

	prefix := bytes.Repeat([]byte("p"), int(suffixStart-start))
	require.NoError(t, stream.HandleCryptoFrame(&wire.CryptoFrame{
		Offset: start,
		Data:   prefix,
	}))
	var received []byte
	for data := stream.GetCryptoData(); data != nil; data = stream.GetCryptoData() {
		received = append(received, data...)
	}
	require.Len(t, received, fragmentedWindow)
	require.Equal(t, protocol.MaxByteCount, stream.queue.ReadPos())
}

func TestCryptoStreamPartialRetransmissionAfterLastGap(t *testing.T) {
	start := protocol.MaxByteCount - 6
	stream := newCryptoStream()
	stream.queue.readPos = start
	stream.queue.gaps[0][0].Start = start

	require.NoError(t, stream.HandleCryptoFrame(&wire.CryptoFrame{
		Offset: start + 3,
		Data:   []byte("def"),
	}))
	require.NoError(t, stream.HandleCryptoFrame(&wire.CryptoFrame{
		Offset: start + 4,
		Data:   []byte("ef"),
	}))
	require.NoError(t, stream.HandleCryptoFrame(&wire.CryptoFrame{
		Offset: start,
		Data:   []byte("abc"),
	}))
	require.Equal(t, []byte("abc"), stream.GetCryptoData())
	require.Equal(t, []byte("def"), stream.GetCryptoData())
	require.Nil(t, stream.GetCryptoData())
}

func TestCryptoStreamFinishWithQueuedData(t *testing.T) {
	t.Run("with data at current offset", func(t *testing.T) {
		str := newCryptoStream()
		require.NoError(t, str.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("foo")}))
		require.Equal(t, []byte("foo"), str.GetCryptoData())
		require.NoError(t, str.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("bar"), Offset: 3}))
		require.ErrorIs(t, str.Finish(), &qerr.TransportError{ErrorCode: qerr.ProtocolViolation})
	})

	t.Run("with data at a higher offset", func(t *testing.T) {
		str := newCryptoStream()
		require.NoError(t, str.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("foobar"), Offset: 20}))
		require.ErrorIs(t, str.Finish(), &qerr.TransportError{ErrorCode: qerr.ProtocolViolation})
	})
}

func TestCryptoStreamReceiveDataAfterFinish(t *testing.T) {
	testCases := []struct {
		name      string
		newStream func() interface {
			HandleCryptoFrame(*wire.CryptoFrame) error
			GetCryptoData() []byte
			Finish() error
		}
		window protocol.ByteCount
	}{
		{
			name: "Initial",
			newStream: func() interface {
				HandleCryptoFrame(*wire.CryptoFrame) error
				GetCryptoData() []byte
				Finish() error
			} {
				return newInitialCryptoStream(false)
			},
			window: 16 * 1024,
		},
		{
			name: "Handshake",
			newStream: func() interface {
				HandleCryptoFrame(*wire.CryptoFrame) error
				GetCryptoData() []byte
				Finish() error
			} {
				return newCryptoStream()
			},
			window: 64 * 1024,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			str := tc.newStream()
			require.NoError(t, str.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("foobar")}))
			require.Equal(t, []byte("foobar"), str.GetCryptoData())

			// ReadPos is now 6: empty frame at exact boundary 6 + window is allowed,
			// while 6 + window + 1 exceeds the window both before and after Finish.
			atEdge := &wire.CryptoFrame{Offset: tc.window + 6}
			pastEdge := &wire.CryptoFrame{Offset: tc.window + 7}
			require.NoError(t, str.HandleCryptoFrame(atEdge))
			require.ErrorIs(t, str.HandleCryptoFrame(pastEdge), &qerr.TransportError{ErrorCode: qerr.CryptoBufferExceeded})

			require.NoError(t, str.Finish())
			require.NoError(t, str.HandleCryptoFrame(atEdge))
			require.ErrorIs(t, str.HandleCryptoFrame(pastEdge), &qerr.TransportError{ErrorCode: qerr.CryptoBufferExceeded})

			// receiving a retransmission is ok
			require.NoError(t, str.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("bar"), Offset: 3}))
			// but receiving new data is not
			require.ErrorIs(t,
				str.HandleCryptoFrame(&wire.CryptoFrame{Data: []byte("new"), Offset: 100}),
				&qerr.TransportError{ErrorCode: qerr.ProtocolViolation},
			)
		})
	}
}

func expectedCryptoFrameLen(offset protocol.ByteCount) protocol.ByteCount {
	f := &wire.CryptoFrame{Offset: offset}
	return f.Length(protocol.Version1)
}

func TestCryptoStreamWrite(t *testing.T) {
	str := newCryptoStream()

	require.False(t, str.HasData())
	_, err := str.Write([]byte("foo"))
	require.NoError(t, err)
	require.True(t, str.HasData())
	_, err = str.Write([]byte("bar"))
	require.NoError(t, err)
	_, err = str.Write([]byte("baz"))
	require.NoError(t, err)
	require.True(t, str.HasData())

	for i := range expectedCryptoFrameLen(0) {
		require.Nil(t, str.PopCryptoFrame(i))
	}

	f := str.PopCryptoFrame(expectedCryptoFrameLen(0) + 1)
	require.Equal(t, &wire.CryptoFrame{Data: []byte("f")}, f)
	require.True(t, str.HasData())
	f = str.PopCryptoFrame(expectedCryptoFrameLen(1) + 3)
	// the three write calls were coalesced into a single frame
	require.Equal(t, &wire.CryptoFrame{Offset: 1, Data: []byte("oob")}, f)
	f = str.PopCryptoFrame(protocol.MaxByteCount)
	require.Equal(t, &wire.CryptoFrame{Offset: 4, Data: []byte("arbaz")}, f)
	require.False(t, str.HasData())
}

func TestInitialCryptoStreamServer(t *testing.T) {
	str := newInitialCryptoStream(false)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)

	f := str.PopCryptoFrame(expectedCryptoFrameLen(0) + 3)
	require.Equal(t, &wire.CryptoFrame{Offset: 0, Data: []byte("foo")}, f)
	require.True(t, str.HasData())

	// append another CRYPTO frame to the existing slice
	f = str.PopCryptoFrame(expectedCryptoFrameLen(3) + 3)
	require.Equal(t, &wire.CryptoFrame{Offset: 3, Data: []byte("bar")}, f)
	require.False(t, str.HasData())
}

func reassembleCryptoData(t *testing.T, segments map[protocol.ByteCount][]byte) []byte {
	t.Helper()

	var reassembled []byte
	var offset protocol.ByteCount
	for len(segments) > 0 {
		b, ok := segments[offset]
		if !ok {
			break
		}
		reassembled = append(reassembled, b...)
		delete(segments, offset)
		offset = protocol.ByteCount(len(reassembled))
	}
	require.Empty(t, segments)
	return reassembled
}

func skipIfDisableScramblingEnvSet(t *testing.T) {
	t.Helper()
	disabled, err := strconv.ParseBool(os.Getenv(disableClientHelloScramblingEnv))
	if err == nil && disabled {
		t.Skip("ClientHello scrambling disabled via " + disableClientHelloScramblingEnv)
	}
}

func TestInitialCryptoStreamClientStatic(t *testing.T) {
	skipIfDisableScramblingEnvSet(t)

	str := newInitialCryptoStream(true)
	clientHello, err := getClientHello("quic-go.net")
	require.NoError(t, err)
	_, err = str.Write(clientHello)
	require.NoError(t, err)
	require.True(t, str.HasData())
	_, err = str.Write([]byte("foobar"))
	require.NoError(t, err)

	segments := make(map[protocol.ByteCount][]byte)

	f1 := str.PopCryptoFrame(protocol.MaxByteCount)
	require.NotNil(t, f1)
	segments[f1.Offset] = f1.Data
	require.True(t, str.HasData())

	f2 := str.PopCryptoFrame(protocol.MaxByteCount)
	require.NotNil(t, f2)
	require.NotContains(t, segments, f2.Offset)
	segments[f2.Offset] = f2.Data
	require.True(t, str.HasData())
	require.NotEqual(t, f2.Offset, protocol.ByteCount(len(f1.Data)))

	f3 := str.PopCryptoFrame(protocol.MaxByteCount)
	require.NotNil(t, f2)
	require.NotContains(t, segments, f3.Offset)
	segments[f3.Offset] = f3.Data
	require.True(t, str.HasData())
	require.NotEqual(t, f3.Offset, protocol.ByteCount(len(f2.Data)))

	f4 := str.PopCryptoFrame(protocol.MaxByteCount)
	require.NotNil(t, f4)
	require.NotContains(t, segments, f4.Offset)
	segments[f4.Offset] = f4.Data
	require.Equal(t, []byte("foobar"), f4.Data)
	require.False(t, str.HasData())
	require.NotEqual(t, f4.Offset, protocol.ByteCount(len(f3.Data)))

	reassembled := reassembleCryptoData(t, segments)
	require.Equal(t, append(clientHello, []byte("foobar")...), reassembled)
}

func randomDomainName(length int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz"
	b := make([]byte, length)
	for i := range b {
		if i > 0 && i < length-1 && mrand.IntN(5) == 0 && b[i-1] != '.' {
			b[i] = '.'
		} else {
			b[i] = alphabet[mrand.IntN(len(alphabet))]
		}
	}
	return string(b)
}

func TestInitialCryptoStreamClientRandomizedSizes(t *testing.T) {
	skipIfDisableScramblingEnvSet(t)

	for i := range 100 {
		t.Run(fmt.Sprintf("run %d", i), func(t *testing.T) {
			var serverName string
			if mrand.Int()%4 > 0 {
				serverName = randomDomainName(6 + mrand.IntN(20))
			}
			var clientHello []byte
			if serverName == "" || !strings.Contains(serverName, ".") || mrand.Int()%2 == 0 {
				t.Logf("using a ClientHello without ECH, hostname: %q", serverName)
				var err error
				clientHello, err = getClientHello(serverName)
				require.NoError(t, err)
			} else {
				t.Logf("using a ClientHello with ECH, hostname: %q", serverName)
				var err error
				clientHello, err = getClientHelloWithECH(serverName)
				require.NoError(t, err)
			}
			testInitialCryptoStreamClientRandomizedSizes(t, clientHello, serverName)
		})
	}
}

func testInitialCryptoStreamClientRandomizedSizes(t *testing.T, clientHello []byte, expectedServerName string) {
	str := newInitialCryptoStream(true)

	b := slices.Clone(clientHello)
	for len(b) > 0 {
		n := min(len(b), mrand.IntN(2*len(b)))
		_, err := str.Write(b[:n])
		require.NoError(t, err)
		b = b[n:]
	}

	require.True(t, str.HasData())
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)

	segments := make(map[protocol.ByteCount][]byte)

	var frames []*wire.CryptoFrame
	for str.HasData() {
		// fmt.Println("popping a frame")
		var maxSize protocol.ByteCount
		if mrand.Int()%4 == 0 {
			maxSize = protocol.ByteCount(mrand.IntN(512) + 1)
		} else {
			maxSize = protocol.ByteCount(mrand.IntN(32) + 1)
		}
		f := str.PopCryptoFrame(maxSize)
		if f == nil {
			continue
		}
		frames = append(frames, f)
		require.LessOrEqual(t, f.Length(protocol.Version1), maxSize)
	}
	t.Logf("received %d frames", len(frames))

	for _, f := range frames {
		t.Logf("offset %d: %d bytes", f.Offset, len(f.Data))
		if expectedServerName != "" {
			require.NotContainsf(t, string(f.Data), expectedServerName, "frame at offset %d contains the server name", f.Offset)
		}
		segments[f.Offset] = f.Data
	}

	reassembled := reassembleCryptoData(t, segments)
	require.Equal(t, append(clientHello, []byte("foobar")...), reassembled)
	if expectedServerName != "" {
		require.Contains(t, string(reassembled), expectedServerName)
	}
}
