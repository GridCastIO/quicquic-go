package quic

import (
	"errors"
	"net"
	"sync/atomic"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
)

// A sendConn allows sending using a simple Write() on a non-connected packet conn.
type sendConn interface {
	Write(b []byte, gsoSize uint16, ecn protocol.ECN) error
	WriteTo([]byte, net.Addr, packetInfo) error
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	ChangeRemoteAddr(addr net.Addr, info packetInfo)

	capabilities() connCapabilities
}

type remoteAddrInfo struct {
	addr       net.Addr
	info       packetInfo
	oob        []byte
	generation uint64
}

func packetInfoOOBWithCapacity(info packetInfo) []byte {
	oob := info.OOB()
	// increase oob slice capacity, so we can add the UDP_SEGMENT and ECN control messages without allocating
	l := len(oob)
	return append(oob, make([]byte, 64)...)[:l]
}

type sconn struct {
	rawConn

	localAddr net.Addr
	external  *externalPacketIO

	remoteAddrInfo atomic.Pointer[remoteAddrInfo]

	logger utils.Logger

	// If GSO enabled, and we receive a GSO error for this remote address, GSO is disabled.
	// Published by the socket writer and read by connection state and packet emission.
	gotGSOError atomic.Bool
	// Used to catch the error sometimes returned by the first sendmsg call on Linux,
	// see https://github.com/golang/go/issues/63322.
	wroteFirstPacket bool

	// The platform's batched-send state; empty on platforms without a
	// batched send path.
	sconnBatchState
}

var _ sendConn = &sconn{}

func newSendConn(c rawConn, remote net.Addr, info packetInfo, logger utils.Logger) *sconn {
	localAddr := c.LocalAddr()
	if info.addr.IsValid() {
		if udpAddr, ok := localAddr.(*net.UDPAddr); ok {
			addrCopy := *udpAddr
			addrCopy.IP = info.addr.AsSlice()
			localAddr = &addrCopy
		}
	}

	oob := packetInfoOOBWithCapacity(info)
	sc := &sconn{
		rawConn:   c,
		localAddr: localAddr,
		logger:    logger,
		// The platform's batched-send state starts zero; only the darwin
		// sendmsg_x path populates it, from the send worker's goroutine.
		sconnBatchState: sconnBatchState{},
	}
	if ec, ok := packetIOConn(c).(interface{ packetIOConfig() *externalPacketIO }); ok {
		sc.external = ec.packetIOConfig()
	}
	sc.remoteAddrInfo.Store(&remoteAddrInfo{
		addr: remote,
		info: info,
		oob:  oob,
	})
	return sc
}

func (c *sconn) Write(p []byte, gsoSize uint16, ecn protocol.ECN) error {
	_, err := c.writeAuthorized(p, gsoSize, ecn, submissionPermit{}, nil)
	return err
}

// writeAuthorized is Write with each socket submission authorized by permit
// immediately before it is issued: the first attempt, every segment of a GSO
// fallback and the first-send permission retry. A denied submission ends the
// write with errSubmissionDenied. On a non-nil error it also reports the byte
// length of the datagram or GSO segment whose submission failed.
func (c *sconn) writeAuthorized(p []byte, gsoSize uint16, ecn protocol.ECN, permit submissionPermit, carrier *packetBuffer) (protocol.ByteCount, error) {
	return c.writeAuthorizedSnapshot(p, c.routeSnapshot(), gsoSize, ecn, permit, carrier)
}

func (c *sconn) writeAuthorizedSnapshot(p []byte, route *remoteAddrInfo, gsoSize uint16, ecn protocol.ECN, permit submissionPermit, carrier *packetBuffer) (protocol.ByteCount, error) {
	return c.writeAuthorizedTarget(p, route.addr, route.oob, gsoSize, ecn, permit, carrier)
}

func (c *sconn) writeAuthorizedTo(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN, permit submissionPermit, carrier *packetBuffer) error {
	_, err := c.writeAuthorizedTarget(p, addr, oob, gsoSize, ecn, permit, carrier)
	return err
}

func (c *sconn) writeAuthorizedTarget(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN, permit submissionPermit, carrier *packetBuffer) (protocol.ByteCount, error) {
	n, noProgress, err := c.writePacket(p, addr, oob, gsoSize, ecn, permit)
	if carrier != nil && carrier.ackReport != nil && err == nil {
		if n == len(p) {
			carrier.finishAckReport(true)
		} else if n == 0 && gsoSize == 0 && scalarZeroMayHaveSubmitted(c.rawConn, addr) {
			carrier.uncertainAckReport()
		} else {
			carrier.finishAckReport(false)
		}
	}
	// Only a write with a segment size can fail for GSO. Without one, the
	// fallback below would resend p as empty pieces and never shorten it.
	// Older Linux kernels use EINVAL for an oversized UDP_SEGMENT. It is
	// ambiguous, so retry only jumbo segments through the scalar path: its
	// result supplies definitive size feedback or retains normal fatal errors.
	if err != nil && gsoSize > 0 && (isGSOError(err) ||
		(gsoSize > uint16(protocol.MaxPacketBufferSize) && isGSOInvalidArgument(err))) {
		// Preserve the existing EIO fallback latch. Jumbo EINVAL is still
		// ambiguous until the scalar attempts establish their outcome.
		if isGSOError(err) {
			c.gotGSOError.Store(true)
		}
		if c.logger.Debug() {
			c.logger.Debugf("GSO failed when sending to %s", addr)
		}
		if !noProgress {
			// Preserve possible submission if scalar fallback stops before
			// reaching the carrier. A later scalar result can still settle it.
			carrier.failAckWrite(0, len(p), gsoSize, false, err)
		}
		// The initial attempt may already have submitted the whole train.
		if !noProgress && carrier != nil {
			carrier.finishLossSubmission(len(p))
		}
		// send out the packets one by one
		for len(p) > 0 {
			l := min(len(p), int(gsoSize))
			n, scalarNoProgress, err := c.writePacket(p[:l], addr, oob, 0, ecn, permit)
			if err != nil {
				if carrier != nil {
					through := len(carrier.Data) - len(p)
					if !scalarNoProgress {
						through += l
					}
					if errors.Is(err, errSubmissionDenied) {
						carrier.finishDeniedSubmission(through, permit.connID)
					} else {
						carrier.finishLossSubmission(through)
					}
					carrier.failAckWrite(len(carrier.Data)-len(p), l, 0, noProgress && scalarNoProgress, err)
				}
				return protocol.ByteCount(l), err
			}
			if carrier != nil && len(p) > l {
				carrier.lossSubmission.SubmittedPrefix(len(carrier.Data) - len(p) + l)
			}
			if carrier != nil && carrier.ackReport != nil {
				start := len(carrier.Data) - len(p)
				if end := carrier.ackReport.end; end > start && end <= start+l {
					carrier.finishAckReport(n == l)
				}
			}
			p = p[l:]
		}
		// Every scalar submission succeeded, so segmentation itself failed.
		c.gotGSOError.Store(true)
		return 0, nil
	}
	if err != nil {
		if !noProgress {
			carrier.finishLossSubmission(len(p))
		}
		carrier.failAckWrite(0, len(p), gsoSize, noProgress, err)
		if gsoSize != 0 {
			return protocol.ByteCount(gsoSize), err
		}
		return protocol.ByteCount(len(p)), err
	}
	return 0, nil
}

// These decorators forward scalar writes to the selected socket. Managed
// checked singleton writes already turn a short result into an error.
func scalarZeroMayHaveSubmitted(conn rawConn, addr net.Addr) bool {
	conn = packetIOConn(conn)
	if e, ok := conn.(*externalPacketConn); ok {
		conn = e.rawConn
	}
	reporter, ok := conn.(interface{ scalarZeroMayHaveSubmitted(net.Addr) bool })
	return ok && reporter.scalarZeroMayHaveSubmitted(addr)
}

// writePacket reports the last write result and whether all attempts recorded
// zero progress, including a first-send permission retry.
func (c *sconn) writePacket(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN, permit submissionPermit) (n int, noProgress bool, err error) {
	if !permit.allows() {
		return 0, true, errSubmissionDenied
	}
	n, err = c.WritePacket(p, addr, oob, gsoSize, ecn)
	noProgress = n == 0
	if err != nil && !c.wroteFirstPacket && isPermissionError(err) {
		if !permit.allows() {
			c.wroteFirstPacket = true
			return 0, noProgress, errSubmissionDenied
		}
		n, err = c.WritePacket(p, addr, oob, gsoSize, ecn)
		noProgress = noProgress && n == 0
	}
	c.wroteFirstPacket = true
	return n, noProgress, err
}

func (c *sconn) WriteTo(b []byte, addr net.Addr, info packetInfo) error {
	_, err := c.WritePacket(b, addr, info.OOB(), 0, protocol.ECNUnsupported)
	return err
}

func (c *sconn) capabilities() connCapabilities {
	capabilities := c.rawConn.capabilities()
	if capabilities.GSO {
		capabilities.GSO = !c.gotGSOError.Load()
	}
	return capabilities
}

func (c *sconn) routeSnapshot() *remoteAddrInfo { return c.remoteAddrInfo.Load() }

// ChangeRemoteAddr updates the destination tuple while preserving the current
// path generation. Only the connection goroutine mutates remoteAddrInfo.
func (c *sconn) ChangeRemoteAddr(addr net.Addr, info packetInfo) {
	var generation uint64
	if prev := c.remoteAddrInfo.Load(); prev != nil {
		generation = prev.generation
	}
	c.rebindRoute(addr, info, generation)
}

// rebindRoute atomically publishes the destination tuple and path generation
// as one immutable snapshot so legacy sendQueue workers bind staleness checks
// and socket submissions to the same route.
func (c *sconn) rebindRoute(addr net.Addr, info packetInfo, generation uint64) {
	c.remoteAddrInfo.Store(&remoteAddrInfo{
		addr:       addr,
		info:       info,
		oob:        packetInfoOOBWithCapacity(info),
		generation: generation,
	})
}

func (c *sconn) localPacketInfo() packetInfo { return c.remoteAddrInfo.Load().info }

func (c *sconn) RemoteAddr() net.Addr { return c.remoteAddrInfo.Load().addr }
func (c *sconn) LocalAddr() net.Addr  { return c.localAddr }

func (c *sconn) batchSendAvailable() bool {
	return c.batchSendAvailableForRoute(c.routeSnapshot())
}

func (c *sconn) batchSendAvailableForRoute(route *remoteAddrInfo) bool {
	if c.external != nil {
		addr, ok := route.addr.(*net.UDPAddr)
		return c.external.sendBatch != nil && ok && addr != nil
	}
	return c.nativeBatchSendAvailableForRoute(route)
}

func (c *sconn) sendBatch(bufs [][]byte, ecn protocol.ECN) (int, error) {
	return c.sendBatchForRoute(bufs, ecn, c.routeSnapshot())
}

func (c *sconn) sendBatchForRoute(bufs [][]byte, ecn protocol.ECN, route *remoteAddrInfo) (int, error) {
	if c.external == nil {
		return c.sendNativeBatch(bufs, ecn, route)
	}
	addr, ok := route.addr.(*net.UDPAddr)
	if !ok || addr == nil || c.external.sendBatch == nil {
		return 0, nil
	}
	oob := appendExternalECN(route.oob, addr, ecn)
	if err := c.checkPacketSend(addr, oob); err != nil {
		return 0, err
	}
	n, err := c.external.sendBatch(bufs, oob, addr)
	calls := c.external.batchCalls.Add(1)
	if n >= 0 && n <= len(bufs) {
		c.external.acceptedPackets.Add(uint64(n))
	}
	if c.logger.Debug() {
		c.logger.Debugf("external_packet_io batch_calls=%d accepted_packets=%d receive_exercised=0", calls, c.external.acceptedPackets.Load())
	}
	return n, err
}
