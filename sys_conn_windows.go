//go:build windows

package quic

import (
	"encoding/binary"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
)

const oobBufferSize = 128

// windowsConn is the Windows message-I/O datapath (Windows datapath plan,
// Slices W1, W2, and W3). Reads and writes go through
// net.UDPConn.ReadMsgUDP/WriteMsgUDP, which execute WSARecvMsg/WSASendMsg on
// the runtime's IOCP poller with standard deadline, cancellation, and close
// semantics. This conn owns Windows control-message encoding and parsing:
// IPv4/IPv6 packet info, giving sockets bound to an unspecified address the
// same authoritative local-address handling as the OOB platforms; the
// per-send UDP_SEND_MSG_SIZE segment-size message that hands a batched send
// to USO the way UDP_SEGMENT hands one to Linux GSO (W2); and, on
// explicitly permitted sockets, the UDP_RECV_MAX_COALESCED_SIZE receive-coalescing
// (URO) capability with UDP_COALESCED_INFO parsing (W3). A coalesced read stays
// in the reader's buffer, and ReadPacket copies one datagram per call into an
// ordinary pooled buffer (#860), as the Linux GRO reader does (#853).
type windowsConn struct {
	packetCeiling packetCeiling
	OOBCapablePacketConn

	// ReadPacket is only ever called from a single reader goroutine, so one
	// control buffer can be reused across reads. Its contents are consumed
	// (parsed into the receivedPacket) before the next read overwrites it.
	oobBuffer []byte

	// readBuffer receives every read while URO is on or the reader is
	// managed. It never leaves the reader: datagrams are copied out of it.
	// It is taken from the coalesced tier on first use and returned by
	// releaseReadBuffers.
	readBuffer *packetBuffer
	// The read whose datagrams are still in readBuffer.
	cursor coalescedReadCursor

	// uroGuardTripped records that the guard has tripped, and uroFallback
	// that it then turned URO off for the rest of the socket's life. Only the
	// reader uses them; cap.GRO keeps its value.
	uroGuardTripped bool
	uroFallback     bool
	// uroFallbacks counts the guard's trips, at most one per socket. It is
	// read by ReceiveCoalescingFallbacksV1 from other goroutines.
	uroFallbacks atomic.Uint64

	// managed confines full-datagram metadata and native send normalization to the endpoint.
	managed bool
	cap     connCapabilities
}

var _ rawConn = &windowsConn{}

// allowReceiveCoalescing grants receive-format mutation independently of Close.
// The read-only USO probe is independent of that permission and close ownership;
// segmented sends still go through the supplied connection's WriteMsgUDP.
func newConn(c OOBCapablePacketConn, supportsDF, allowReceiveCoalescing bool) (*windowsConn, error) {
	return newConnWithPacketCeiling(c, supportsDF, allowReceiveCoalescing, 0)
}

func newConnWithPacketCeiling(c OOBCapablePacketConn, supportsDF, allowReceiveCoalescing bool, ceiling packetCeiling) (*windowsConn, error) {
	var needsPacketInfo bool
	if udpAddr, ok := c.LocalAddr().(*net.UDPAddr); ok && udpAddr.IP.IsUnspecified() {
		needsPacketInfo = true
	}
	rawConn, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	if needsPacketInfo {
		// We don't know if this a IPv4-only, IPv6-only or a IPv4-and-IPv6
		// connection. Try enabling receiving of packet info for both IP
		// versions. We expect at least one of those calls to succeed.
		var errPIIPv4, errPIIPv6 error
		if err := rawConn.Control(func(fd uintptr) {
			errPIIPv4 = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windows.IP_PKTINFO, 1)
			errPIIPv6 = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_PKTINFO, 1)
		}); err != nil {
			return nil, err
		}
		switch {
		case errPIIPv4 == nil && errPIIPv6 == nil:
			utils.DefaultLogger.Debugf("Activating reading of packet info for IPv4 and IPv6.")
		case errPIIPv4 == nil && errPIIPv6 != nil:
			utils.DefaultLogger.Debugf("Activating reading of packet info for IPv4.")
		case errPIIPv4 != nil && errPIIPv6 == nil:
			utils.DefaultLogger.Debugf("Activating reading of packet info for IPv6.")
		case errPIIPv4 != nil && errPIIPv6 != nil:
			return nil, errors.New("activating packet info failed for both IPv4 and IPv6")
		}
	}
	uso := isUSOEnabled(rawConn)
	receive := receiveCoalescingState{eligible: true}
	var uro bool
	if allowReceiveCoalescing {
		// enableURO mutates the socket-wide receive format. Only the
		// transport grant authorizes this, never native method discovery.
		uro, receive.disabledReason = enableURO(rawConn)
	}
	return &windowsConn{
		packetCeiling:        ceiling,
		OOBCapablePacketConn: c,
		oobBuffer:            make([]byte, oobBufferSize),
		cap:                  connCapabilities{DF: supportsDF, GSO: uso, GRO: uro, receiveCoalescing: receive},
	}, nil
}

// isUSOEnabled tests if this Windows build supports UDP segmentation offload
// (USO) by reading the UDP_SEND_MSG_SIZE socket option; a build without USO
// rejects the option. The read mutates nothing, mirroring the Linux
// UDP_SEGMENT getsockopt probe, and honors the QUIC_GO_DISABLE_GSO kill
// switch that governs segmented send on every platform.
func isUSOEnabled(conn syscall.RawConn) bool {
	if disabled, err := strconv.ParseBool(os.Getenv("QUIC_GO_DISABLE_GSO")); err == nil && disabled {
		return false
	}
	var serr error
	if err := conn.Control(func(fd uintptr) {
		_, serr = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_UDP, windows.UDP_SEND_MSG_SIZE)
	}); err != nil {
		return false
	}
	return serr == nil
}

// enableURO enables UDP receive coalescing (URO) on the socket and
// reports whether it succeeded. The setsockopt is itself the probe, as with
// the Linux UDP_GRO probe: on success Winsock coalesces consecutive
// same-flow datagrams into a single read of up to the coalesced buffer
// tier's capacity and reports the segment size in a UDP_COALESCED_INFO
// control message. It requires explicit receive-format permission and
// honors the QUIC_GO_DISABLE_GRO kill switch that governs
// coalesced receive on every platform.
func enableURO(conn syscall.RawConn) (bool, string) {
	return enableUROWith(conn, func(fd uintptr) error {
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_UDP, windows.UDP_RECV_MAX_COALESCED_SIZE, protocol.MaxCoalescedPacketBufferSize)
	})
}

// enableUROWith separates the probe's control flow from the live Winsock
// call so the error classification is testable without a URO-incapable
// Windows build: every setRecvCoalescing failure — WSAENOPROTOOPT from a
// build without URO, or any other error — classifies uniformly as
// "capability off".
func enableUROWith(conn syscall.RawConn, setRecvCoalescing func(fd uintptr) error) (bool, string) {
	if disabled, err := strconv.ParseBool(os.Getenv("QUIC_GO_DISABLE_GRO")); err == nil && disabled {
		return false, "explicit_opt_out"
	}
	var serr error
	if err := conn.Control(func(fd uintptr) {
		serr = setRecvCoalescing(fd)
	}); err != nil || serr != nil {
		return false, "activation_failed_or_unavailable"
	}
	return true, "none"
}

func (c *windowsConn) ReadPacket() (receivedPacket, error) {
	return c.readPacketWithPacketCeiling(c.packetCeiling)
}

// The endpoint passes its current lease's frozen input without changing the
// decoder's retained URO state or buffers. Its read lock owns serialization.
func (c *windowsConn) readPacketWithPacketCeiling(ceiling packetCeiling) (receivedPacket, error) {
	// A coalesced read stays in the reader's buffer. Each call copies out one
	// datagram, preserving ReadPacket's one-datagram contract.
	if p, ok := c.cursor.next(c.managed, ceiling); ok {
		return p, nil
	}
	if !c.cap.GRO && !c.managed {
		return c.readOrdinaryPacket(ceiling)
	}
	if c.readBuffer == nil {
		// a single coalesced read can deliver up to 65535 bytes
		c.readBuffer = getCoalescedPacketBuffer()
		c.readBuffer.Data = c.readBuffer.Data[:protocol.MaxCoalescedPacketBufferSize]
	}
	// A rejected read yields no datagrams. Keep reading after malformed
	// metadata or truncation, while real socket errors retain their identity.
	for {
		n, oobn, flags, addr, err := c.ReadMsgUDP(c.readBuffer.Data, c.oobBuffer)
		if err != nil {
			// Winsock reports truncated payload or control data as WSAEMSGSIZE.
			// That datagram has been consumed; it must not terminate the reader.
			if errors.Is(err, windows.WSAEMSGSIZE) {
				continue
			}
			return receivedPacket{}, err
		}
		if flags&(windows.MSG_TRUNC|windows.MSG_CTRUNC) != 0 || n < 0 || n > len(c.readBuffer.Data) || oobn < 0 || oobn > len(c.oobBuffer) {
			continue
		}
		info, segmentSize, ecn, valid := parseWindowsControlMessages(c.oobBuffer[:oobn], c.managed)
		if !valid || segmentSize < 0 || segmentSize > n {
			continue
		}
		if !c.cap.GRO {
			// Without URO, a read is one datagram.
			segmentSize = 0
		} else if !c.uroFallback && segmentSize == 0 && protocol.ByteCount(n) > ceiling.size() {
			if !c.uroGuardTripped {
				c.fallBackFromURO()
			}
			continue
		}
		c.cursor.start(receivedPacket{
			remoteAddr: addr,
			rcvTime:    monotime.Now(),
			data:       c.readBuffer.Data[:n],
			info:       info,
			ecn:        ecn,
		}, segmentSize)
		p, _ := c.cursor.next(c.managed, ceiling)
		return p, nil
	}
}

// readOrdinaryPacket reads one datagram into an ordinary pooled buffer, for
// an unmanaged reader without URO.
func (c *windowsConn) readOrdinaryPacket(ceiling packetCeiling) (receivedPacket, error) {
	// The packet size should not exceed the endpoint ceiling.
	// If it does, we only read a truncated packet, which will then end up undecryptable
	buffer := getPacketBufferForCeiling(ceiling)
	buffer.Data = buffer.Data[:ceiling.size()]
	n, oobn, _, addr, err := c.ReadMsgUDP(buffer.Data, c.oobBuffer)
	if err != nil {
		buffer.Release()
		return receivedPacket{}, err
	}
	info, _, ecn, _ := parseWindowsControlMessages(c.oobBuffer[:oobn], c.managed)
	return receivedPacket{
		remoteAddr: addr,
		rcvTime:    monotime.Now(),
		data:       buffer.Data[:n],
		buffer:     buffer,
		info:       info,
		ecn:        ecn,
	}, nil
}

// fallBackFromURO handles the first read longer than any packet that arrived
// without its UDP_COALESCED_INFO record while URO is on. Some Windows hosts
// deliver coalesced reads that way (quinn-rs/quinn#2041), and every datagram
// in them would be lost as one undecryptable datagram, read after read. A
// genuine single datagram that long trips the guard too. The trip is counted
// once and the caller drops the read, which QUIC resends. URO is turned off
// once for the rest of the socket's life. After that, a read without its
// record is one datagram, copied out as copyCoalescedDatagram copies any
// datagram: whole up to the 20 KiB tier, and above it whole for a managed
// reader and as a prefix up to its endpoint ceiling (1,452 bytes by default)
// for any other. A read with its record is still split.
// If URO cannot be turned off, it may still be on, so the guard stays armed
// and keeps dropping such reads rather than deliver one as a datagram.
func (c *windowsConn) fallBackFromURO() {
	c.uroGuardTripped = true
	c.uroFallbacks.Add(1)
	raw, err := c.SyscallConn()
	if err == nil {
		err = disableURO(raw)
	}
	if err != nil {
		utils.DefaultLogger.Debugf("Turning off receive coalescing after a read without its segment size failed; long reads without it stay dropped: %s", err)
		return
	}
	c.uroFallback = true
}

func disableURO(conn syscall.RawConn) error {
	var serr error
	if err := conn.Control(func(fd uintptr) {
		serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_UDP, windows.UDP_RECV_MAX_COALESCED_SIZE, 0)
	}); err != nil {
		return err
	}
	return serr
}

func (c *windowsConn) receiveCoalescingFallbackCount() *atomic.Uint64 { return &c.uroFallbacks }

// releaseReadBuffers runs only after reading stops (the transport's read
// loop releases the conn's read buffer once it exits). Returned packets
// belong to their consumers, and the socket stays open.
func (c *windowsConn) releaseReadBuffers() {
	c.cursor = coalescedReadCursor{}
	if c.readBuffer != nil {
		c.readBuffer.Release()
		c.readBuffer = nil
	}
}

func (c *windowsConn) WritePacket(b []byte, addr net.Addr, packetInfoOOB []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	oob := packetInfoOOB
	if gsoSize > 0 {
		if !c.cap.GSO {
			panic("GSO disabled")
		}
		// USO's per-send segment size is a DWORD, unlike the uint16 Linux
		// UDP_SEGMENT carries.
		var data []byte
		oob, data = appendCmsg(oob, windows.IPPROTO_UDP, windows.UDP_SEND_MSG_SIZE, 4)
		binary.NativeEndian.PutUint32(data, uint32(gsoSize))
	}
	if ecn != protocol.ECNUnsupported && !c.managed {
		panic("cannot use ECN with a windowsConn")
	}
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		// The replaced basicConn returned the socket's error for a nil or
		// non-UDP destination; keep that behavior instead of panicking on
		// the assertion. WriteTo rejects every non-UDP address, so this
		// never sends.
		return c.WriteTo(b, addr)
	}
	if c.managed {
		oob = appendExternalECN(oob, udpAddr, ecn)
	}
	n, _, err := c.WriteMsgUDP(b, oob, udpAddr)
	if err == nil && n == 0 {
		// Go's native WSASendMsg may complete synchronously with a zero
		// count, including through a wrapper forwarding UDP_SEND_MSG_SIZE.
		// Preserve unsegmented callback counts when the socket owner is unknown.
		_, native := c.OOBCapablePacketConn.(*net.UDPConn)
		if c.managed || native || gsoSize > 0 {
			n = len(b)
		}
	}
	return n, err
}

func (c *windowsConn) capabilities() connCapabilities { return c.cap }

// WritePacket preserves the ambiguous count from an ordinary Windows
// WriteMsgUDP wrapper. Native and segmented successes are normalized above.
func (c *windowsConn) scalarZeroMayHaveSubmitted(addr net.Addr) bool {
	_, ok := addr.(*net.UDPAddr)
	return ok
}

func inspectReadBuffer(c syscall.RawConn) (int, error) {
	var size int
	var serr error
	if err := c.Control(func(fd uintptr) {
		size, serr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF)
	}); err != nil {
		return 0, err
	}
	return size, serr
}

func inspectWriteBuffer(c syscall.RawConn) (int, error) {
	var size int
	var serr error
	if err := c.Control(func(fd uintptr) {
		size, serr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_SNDBUF)
	}); err != nil {
		return 0, err
	}
	return size, serr
}

type packetInfo struct {
	addr    netip.Addr
	ifIndex uint32
	// pktinfoV6 records that the kernel delivered the packet info as
	// IPV6_PKTINFO (an IPv6 or dual-stack socket). The reply control message
	// must use the family the socket actually speaks: a dual-stack socket
	// carries IPv4 traffic as v4-mapped addresses at the IPPROTO_IPV6 level,
	// while addr stays unmapped for parity with the OOB platforms.
	pktinfoV6 bool
}

// Control-message layout per ws2def.h: WSACMSGHDR is SIZE_T cmsg_len, INT
// cmsg_level, INT cmsg_type; data starts at
// WSA_CMSGDATA_ALIGN(sizeof(WSACMSGHDR)) and successive headers at
// WSA_CMSGHDR_ALIGN(cmsg_len). Both alignments equal the platform pointer
// size, so header size and data offset coincide on 32- and 64-bit builds.
const (
	wsaCmsgHdrSize    = int(unsafe.Sizeof(windows.WSACMSGHDR{}))
	wsaCmsgAlignTo    = int(unsafe.Alignof(windows.WSACMSGHDR{}))
	wsaCmsgDataOffset = (wsaCmsgHdrSize + wsaCmsgAlignTo - 1) &^ (wsaCmsgAlignTo - 1)
)

func wsaCmsgAlign(n int) int { return (n + wsaCmsgAlignTo - 1) &^ (wsaCmsgAlignTo - 1) }

// appendCmsg appends a control message and returns the extended buffer along
// with the message's zeroed data section. The buffer grows by
// WSA_CMSG_SPACE(dataLen) — WSASendMsg rejects a control buffer that is not
// padded to the platform alignment — while cmsg_len stays the unpadded
// WSA_CMSG_LEN(dataLen).
func appendCmsg(b []byte, level, typ int32, dataLen int) ([]byte, []byte) {
	startLen := len(b)
	b = append(b, make([]byte, wsaCmsgAlign(wsaCmsgDataOffset+dataLen))...)
	h := (*windows.WSACMSGHDR)(unsafe.Pointer(&b[startLen]))
	h.Len = uintptr(wsaCmsgDataOffset + dataLen)
	h.Level = level
	h.Type = typ
	return b, b[startLen+wsaCmsgDataOffset:]
}

var invalidCmsgOnceV4, invalidCmsgOnceV6, invalidCmsgOnceCoalesced sync.Once

// parsePacketInfo extracts IPv4/IPv6 packet info from a WSAMSG control
// buffer.
func parsePacketInfo(oob []byte) packetInfo {
	info, _ := parseControlMessages(oob)
	return info
}

// parseControlMessages extracts IPv4/IPv6 packet info and the
// UDP_COALESCED_INFO segment size (0 when absent: the read is a single
// datagram) from a WSAMSG control buffer. Packet info is best-effort with an
// absent-info fallback, so a structurally invalid buffer stops parsing
// without failing the read.
func parseControlMessages(oob []byte) (packetInfo, int) {
	info, size, _ := parseControlMessagesChecked(oob)
	return info, size
}

// The ordinary packet-info API retains its best-effort fallback. Coalesced
// receive also requires a complete, unambiguous control buffer before splitting.
func parseControlMessagesChecked(oob []byte) (packetInfo, int, bool) {
	info, size, _, valid := parseWindowsControlMessages(oob, false)
	return info, size, valid
}

func parseWindowsControlMessages(oob []byte, managed bool) (packetInfo, int, protocol.ECN, bool) {
	ecn := protocol.ECNUnsupported
	valid := true
	var info packetInfo
	var segmentSize int
	for len(oob) >= wsaCmsgDataOffset {
		hdr := (*windows.WSACMSGHDR)(unsafe.Pointer(&oob[0]))
		if hdr.Len < uintptr(wsaCmsgDataOffset) || hdr.Len > uintptr(len(oob)) {
			return info, segmentSize, ecn, false
		}
		body := oob[wsaCmsgDataOffset:hdr.Len]
		if managed && (hdr.Level == windows.IPPROTO_IP || hdr.Level == windows.IPPROTO_IPV6) && hdr.Type == windowsECN {
			if ecn != protocol.ECNUnsupported || len(body) != 4 || binary.NativeEndian.Uint32(body) > 3 {
				return info, segmentSize, protocol.ECNUnsupported, false
			}
			ecn = protocol.ParseECNHeaderBits(byte(binary.NativeEndian.Uint32(body)))
		}
		if hdr.Level == windows.IPPROTO_UDP && hdr.Type == windows.UDP_COALESCED_INFO {
			// payload is one DWORD: the size of every segment of the
			// coalesced read except a possibly shorter final one
			if len(body) == 4 {
				if segmentSize != 0 {
					valid = false
				}
				segmentSize = int(binary.NativeEndian.Uint32(body))
				if segmentSize <= 0 {
					valid = false
				}
			} else {
				valid = false
				invalidCmsgOnceCoalesced.Do(func() {
					log.Printf("Received invalid UDP_COALESCED_INFO control message: %+x. "+
						"This should never occur, please open a new issue and include details about the architecture.", body)
				})
			}
		}
		if hdr.Level == windows.IPPROTO_IP && hdr.Type == windows.IP_PKTINFO {
			// struct in_pktinfo { IN_ADDR ipi_addr; ULONG ipi_ifindex; }
			if len(body) == 8 {
				info.addr = netip.AddrFrom4(*(*[4]byte)(body[:4]))
				info.ifIndex = binary.NativeEndian.Uint32(body[4:])
				info.pktinfoV6 = false
			} else {
				valid = false
				invalidCmsgOnceV4.Do(func() {
					log.Printf("Received invalid IPv4 packet info control message: %+x. "+
						"This should never occur, please open a new issue and include details about the architecture.", body)
				})
			}
		}
		if hdr.Level == windows.IPPROTO_IPV6 && hdr.Type == windows.IPV6_PKTINFO {
			// struct in6_pktinfo { IN6_ADDR ipi6_addr; ULONG ipi6_ifindex; }
			if len(body) == 20 {
				info.addr = netip.AddrFrom16(*(*[16]byte)(body[:16])).Unmap()
				info.ifIndex = binary.NativeEndian.Uint32(body[16:])
				info.pktinfoV6 = true
			} else {
				valid = false
				invalidCmsgOnceV6.Do(func() {
					log.Printf("Received invalid IPv6 packet info control message: %+x. "+
						"This should never occur, please open a new issue and include details about the architecture.", body)
				})
			}
		}
		next := wsaCmsgAlign(int(hdr.Len))
		if next >= len(oob) {
			// The final message need not include trailing alignment padding.
			return info, segmentSize, ecn, valid
		}
		oob = oob[next:]
	}
	return info, segmentSize, ecn, valid && len(oob) == 0
}

func (info *packetInfo) OOB() []byte {
	if info == nil {
		return nil
	}
	switch {
	case info.pktinfoV6 || info.addr.Is6():
		// As16 yields the v4-mapped form for an unmapped IPv4 address, which
		// is how a dual-stack socket addresses IPv4 traffic.
		ip := info.addr.As16()
		b, data := appendCmsg(nil, windows.IPPROTO_IPV6, windows.IPV6_PKTINFO, 20)
		copy(data, ip[:])
		binary.NativeEndian.PutUint32(data[16:], info.ifIndex)
		return b
	case info.addr.Is4():
		ip := info.addr.As4()
		b, data := appendCmsg(nil, windows.IPPROTO_IP, windows.IP_PKTINFO, 8)
		copy(data, ip[:])
		binary.NativeEndian.PutUint32(data[4:], info.ifIndex)
		return b
	}
	return nil
}
