package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/connstate"
	"github.com/GridCastIO/quicquic-go/internal/handshake"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/utils/ringbuffer"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/qlog"
	"github.com/GridCastIO/quicquic-go/qlogwriter"
)

type unpacker interface {
	UnpackLongHeader(hdr *wire.Header, data []byte) (*unpackedPacket, error)
	UnpackShortHeader(pathID protocol.PathID, rcvTime monotime.Time, data []byte) (protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, []byte, error)
}

type cryptoStreamHandler interface {
	StartHandshake(context.Context) error
	ChangeConnectionID(protocol.ConnectionID)
	Set1RTTAcked(protocol.ApplicationKeyReceipt, monotime.Time) error
	SetHandshakeConfirmed()
	GetSessionTicket() ([]byte, error)
	NextEvent() handshake.Event
	DiscardInitialKeys()
	HandleMessage([]byte, protocol.EncryptionLevel) error
	io.Closer
	ConnectionState() handshake.ConnectionState
}

type receivedPacket struct {
	buffer *packetBuffer

	remoteAddr net.Addr
	rcvTime    monotime.Time
	data       []byte

	ecn protocol.ECN

	pathID protocol.PathID // supplied by the destination-CID routing entry, before authentication
	// transport delivered this packet. Only multipath reads it, to tell tuples apart
	// when the remote address is the same on both.
	transport *Transport

	info packetInfo // only valid if the contained IP address is valid
}

type receivedPacketWithChecksum struct {
	receivedPacket
	checksum qlog.DatagramPayloadChecksum
}

func (p *receivedPacket) Size() protocol.ByteCount { return protocol.ByteCount(len(p.data)) }

func (p *receivedPacket) Clone() *receivedPacket {
	return &receivedPacket{
		remoteAddr: p.remoteAddr,
		rcvTime:    p.rcvTime,
		data:       p.data,
		buffer:     p.buffer,
		ecn:        p.ecn,
		info:       p.info,
		pathID:     p.pathID,
		transport:  p.transport,
	}
}

type connRunner interface {
	Add(protocol.ConnectionID, packetHandler) bool
	Remove(protocol.ConnectionID)
	ReplaceWithClosed([]protocol.ConnectionID, []byte, time.Duration)
	AddResetToken(protocol.StatelessResetToken, packetHandler)
	RemoveResetToken(protocol.StatelessResetToken)
}

type closeError struct {
	err       error
	immediate bool
	// Set only by a connection deadline on the compatibility send queue.
	// Context can announce that timeout before the writer and cleanup finish.
	timeoutCleanupDone chan struct{}
}

type errCloseForRecreating struct {
	nextPacketNumber protocol.PacketNumber
	nextVersion      protocol.Version
	// initialPacketSizeLowered reports that the connection had lowered its unset initial
	// packet size, so the recreated connection starts at 1200 bytes too.
	initialPacketSizeLowered bool
}

func (e *errCloseForRecreating) Error() string {
	return "closing connection in order to recreate it"
}

var deadlineSendImmediately = monotime.Time(42 * time.Millisecond) // any value > time.Time{} and before time.Now() is fine

type blockMode uint8

const (
	// blockModeNone means that the connection is not blocked.
	blockModeNone blockMode = iota
	// blockModeCongestionLimited means that the connection is congestion limited.
	// In that case, we can still send acknowledgments and PTO probe packets.
	blockModeCongestionLimited
	// blockModeHardBlocked means that no packet can be sent, under no circumstances. This can happen when:
	// * the send queue is full
	// * the SentPacketHandler returns SendNone, e.g. when we are tracking the maximum number of packets
	// In that case, the timer will be set to the idle timeout.
	blockModeHardBlocked
)

// A Conn is a QUIC connection between two peers.
// Calls to the connection (and to streams) can return the following types of errors:
//   - [ApplicationError]: for errors triggered by the application running on top of QUIC
//   - [TransportError]: for errors triggered by the QUIC transport (in many cases a misbehaving peer)
//   - [IdleTimeoutError]: when the peer goes away unexpectedly (this is a [net.Error] timeout error)
//   - [HandshakeTimeoutError]: when the cryptographic handshake takes too long (this is a [net.Error] timeout error)
//   - [StatelessResetError]: when we receive a stateless reset
//   - [VersionNegotiationError]: returned by the client, when there's no version overlap between the peers
type Conn struct {
	packetCeiling packetCeiling
	pathCredit    *pathCreditRegistry
	// pathSurface is set before the connection runs, and only if it advertises multipath.
	pathSurface *multipathSurface
	// pathOpen holds the one local path operation, from request until its fence resolves.
	pathOpen atomic.Pointer[pathOpenRequest]
	// ingressPath is the routed path of the short-header packet being handled.
	ingressPath protocol.PathID
	emission    packetEmission
	// Destination connection ID used during the handshake.
	// Used to check source connection ID on incoming packets.
	handshakeDestConnID protocol.ConnectionID
	// Set for the client. Destination connection ID used on the first Initial sent.
	origDestConnID protocol.ConnectionID
	// Set for the client. Source connection ID used on the first Initial sent.
	initialSrcConnID protocol.ConnectionID
	retrySrcConnID   *protocol.ConnectionID // only set for the client (and if a Retry was performed)

	srcConnIDLen int

	perspective protocol.Perspective
	version     protocol.Version
	config      *Config

	// Active send connection: initialized before exposure, then published by
	// emission.replacePath on the connection goroutine. Public inspection uses
	// emission.activeConn; other direct reads are connection-goroutine owned.
	conn                  sendConn
	handshakeSendFeedback handshakeSendFeedback
	packetSizeFeedback    packetSizeFeedback
	mtuFallback           mtuFallback
	mtuRetry              packetSizeRetry
	mtuWatch              packetSizeWatch
	pathGeneration        uint64

	// lazily initialzed: most connections never migrate
	pathManager                  *pathManager
	largestRcvdAppData           protocol.PacketNumber
	largestRcvdNonProbingAppData protocol.PacketNumber
	pathManagerOutgoing          atomic.Pointer[pathManagerOutgoing]

	streamsMap      *streamsMap
	connIDManager   *connIDManager
	connIDGenerator *connIDGenerator

	rttStats       *utils.RTTStats
	rttObservation *rttObservation
	connStats      utils.ConnectionStats

	cryptoStreamManager   *cryptoStreamManager
	sentPacketHandler     ackhandler.SentPacketHandler
	receivedPacketHandler ackhandler.ReceivedPacketHandler
	retransmissionQueue   *retransmissionQueue
	framer                *framer
	connFlowController    *connectionFlowController
	tokenStoreKey         string                    // only set for the client
	tokenGenerator        *handshake.TokenGenerator // only set for the server

	unpacker                   unpacker
	frameParser                wire.FrameParser
	mtuDiscoverer              *mtuFinder // initialized when the transport parameters are received
	effectiveInitialPacketSize protocol.ByteCount
	// handshakeTimeouts counts eligible handshake PTO expirations; see countHandshakeTimeout.
	handshakeTimeouts     int
	handshakeTimeoutsPath uint64 // the pathGeneration that handshakeTimeouts counts for

	maxPayloadSizeEstimate atomic.Uint32
	// pathZeroDestConnIDLen caches path zero's active destination CID length
	// on the connection run loop so ACK-path MTU updates avoid manager lookups.
	pathZeroDestConnIDLen int
	// pathPayloadLimit is the smallest DATAGRAM payload limit over the eligible paths,
	// and stays zero without path admission. Emission stores it.
	pathPayloadLimit atomic.Uint32
	// failureOwner is published at activation, for a transport's close to read.
	failureOwner            atomic.Pointer[pathCreditRegistry]
	pathMTUSettled          pathMTUSettled // see PathMTUSettledV1
	pathMTUEffectiveCeiling atomic.Uint32
	pathMTUStageOneSize     atomic.Uint32

	cryptoStreamHandler cryptoStreamHandler

	notifyReceivedPacket  chan struct{}
	sendingScheduled      chan struct{}
	receivedPacketMx      sync.Mutex
	receivedPackets       ringbuffer.RingBuffer[receivedPacket]
	receivedPacketsClosed bool // guarded by receivedPacketMx
	// receivedPacketsConfirmed deepens the queue to
	// protocol.MaxConnUnprocessedPacketsConfirmed once the handshake is
	// confirmed. Guarded by receivedPacketMx, under which the transport's
	// reader admits packets.
	receivedPacketsConfirmed bool
	// unprocessedPacketDrops counts the packets the queue refused while open.
	unprocessedPacketDrops atomic.Uint64

	// closeChan is used to notify the run loop that it should terminate
	closeChan chan struct{}
	closeErr  atomic.Pointer[closeError]
	// authority is bound before publication on candidate-group transports.
	authority *connAuthority
	// setup is bound before publication for server or dial setup admission.
	setup *setupReservation
	// receivePhase is installed before publication on transports that start
	// connections in a closed receive phase.
	receivePhase *receivePhase

	ctx                   context.Context
	ctxCancel             context.CancelCauseFunc
	handshakeCompleteChan chan struct{}

	undecryptablePackets          []receivedPacketWithChecksum // undecryptable packets, waiting for a change in encryption level
	undecryptablePacketsToProcess []receivedPacketWithChecksum

	earlyConnReadyChan chan struct{}
	sentFirstPacket    bool
	droppedInitialKeys bool
	handshakeComplete  bool
	handshakeConfirmed bool

	receivedRetry       bool
	versionNegotiated   bool
	receivedFirstPacket bool
	// recreateErr records the *errCloseForRecreating created by this connection's
	// handleVersionNegotiationPacket (Conn.run only) so foreign values cannot
	// trigger recreation, setup detach, or qlog preservation.
	recreateErr *errCloseForRecreating

	blocked blockMode

	// the minimum of the max_idle_timeout values advertised by both endpoints
	idleTimeout  time.Duration
	creationTime monotime.Time
	// The idle timeout is set based on the max of the time we received the last packet...
	lastPacketReceivedTime monotime.Time
	// ... and the time we sent a new ack-eliciting packet after receiving a packet.
	firstAckElicitingPacketAfterIdleSentTime monotime.Time
	// pacingDeadline is the time when the next packet should be sent
	pacingDeadline monotime.Time
	// activeCIDUnavailableDeadline is the fixed deadline bounding one continuous
	// period without a usable nonzero active destination CID on an ordinary
	// connection (Conn.run only; zero when an active destination CID is usable).
	activeCIDUnavailableDeadline monotime.Time

	// peerParams is written solely on Conn.run under connStateMutex; published
	// structs are immutable. Off-run-loop readers must hold connStateMutex or
	// load a snapshot via peerTransportParameters.
	peerParams *wire.TransportParameters
	// zeroRTTParamsActive is true on the client from restoreTransportParameters
	// until applyTransportParameters runs at handshake completion (Conn.run only).
	zeroRTTParamsActive bool

	timer *time.Timer
	// pacingKick, when not nil, makes the runtime service timer at BBR's pacing
	// deadline (Linux only; see pacingKick).
	pacingKick *pacingKick
	// keepAlivePingSent stores whether a keep alive PING is in flight.
	// It is reset as soon as we receive a packet from the peer, or if the
	// local endpoint definitively expires the staged packet before submission.
	keepAlivePingSent   bool
	keepAlivePending    bool   // true from queueing a keep-alive PING until a local packet claims it
	keepAliveRearmed    bool   // true after a local non-submission re-arms keep-alive until peer activity
	keepAliveGeneration uint64 // monotonically incremented for each queued keep-alive PING
	keepAliveInterval   time.Duration

	datagramQueue *datagramQueue

	connStateMutex sync.Mutex
	connState      ConnectionState

	logID     string
	qlogTrace qlogwriter.Trace
	qlogger   qlogwriter.Recorder
	logger    utils.Logger
}

var _ streamSender = &Conn{}

type connTestHooks struct {
	run                     func() error
	earlyConnReady          func() <-chan struct{}
	context                 func() context.Context
	handshakeComplete       func() <-chan struct{}
	closeWithTransportError func(TransportErrorCode)
	destroy                 func(error)
	handlePacket            func(receivedPacket)
}

type wrappedConn struct {
	testHooks *connTestHooks
	*Conn
}

var newConnection = func(
	ctx context.Context,
	ctxCancel context.CancelCauseFunc,
	conn sendConn,
	runner connRunner,
	origDestConnID protocol.ConnectionID,
	retrySrcConnID *protocol.ConnectionID,
	clientDestConnID protocol.ConnectionID,
	destConnID protocol.ConnectionID,
	srcConnID protocol.ConnectionID,
	connIDGenerator ConnectionIDGenerator,
	statelessResetter *statelessResetter,
	conf *Config,
	tlsConf *tls.Config,
	tokenGenerator *handshake.TokenGenerator,
	clientAddressValidated bool,
	rtt time.Duration,
	qlogTrace qlogwriter.Trace,
	logger utils.Logger,
	v protocol.Version,
	ceiling packetCeiling,
) *wrappedConn {
	s := &Conn{
		ctx:                 ctx,
		ctxCancel:           ctxCancel,
		conn:                conn,
		config:              conf,
		packetCeiling:       ceiling,
		handshakeDestConnID: destConnID,
		srcConnIDLen:        srcConnID.Len(),
		tokenGenerator:      tokenGenerator,
		perspective:         protocol.PerspectiveServer,
		qlogTrace:           qlogTrace,
		logger:              logger,
		version:             v,
	}
	if qlogTrace != nil {
		s.qlogger = newConnRecorder(qlogTrace.AddProducer())
	}
	if origDestConnID.Len() > 0 {
		s.logID = origDestConnID.String()
	} else {
		s.logID = destConnID.String()
	}
	s.connIDManager = newConnIDManager(
		destConnID,
		func(token protocol.StatelessResetToken) { runner.AddResetToken(token, s) },
		runner.RemoveResetToken,
		s.onActiveConnIDChange,
	)
	s.connIDGenerator = newConnIDGenerator(
		runner,
		srcConnID,
		&clientDestConnID,
		statelessResetter,
		connectionRunnerCallbacks(runner, s),
		s.queueControlFrame,
		connIDGenerator,
	)
	s.preSetup()
	s.rttStats.SetInitialRTT(rtt)
	s.sentPacketHandler = ackhandler.NewSentPacketHandler(
		0,
		s.config.initialPacketSize(),
		s.rttStats,
		&s.connStats,
		clientAddressValidated,
		s.conn.capabilities().ECN,
		s.receivedPacketHandler.IgnorePacketsBelowOnPath,
		s.perspective,
		s.qlogger,
		s.logger,
	)
	if s.packetCeiling.size() > protocol.MaxPacketBufferSize {
		ackhandler.ObservePacketSize(s.sentPacketHandler, s.confirmPacketSizeFallback, s.notePacketSizeLoss)
	}
	s.pathZeroDestConnIDLen = destConnID.Len()
	s.publishPathZeroDatagramLimit(s.maxPacketSize(), s.pathZeroDestConnIDLen)
	s.pathMTUSettled = newPathMTUSettled()
	statelessResetToken := statelessResetter.GetStatelessResetToken(srcConnID)
	params := &wire.TransportParameters{
		InitialMaxStreamDataBidiLocal:   protocol.ByteCount(s.config.InitialStreamReceiveWindow),
		InitialMaxStreamDataBidiRemote:  protocol.ByteCount(s.config.InitialStreamReceiveWindow),
		InitialMaxStreamDataUni:         protocol.ByteCount(s.config.InitialStreamReceiveWindow),
		InitialMaxData:                  protocol.ByteCount(s.config.InitialConnectionReceiveWindow),
		MaxIdleTimeout:                  s.config.MaxIdleTimeout,
		MaxBidiStreamNum:                protocol.StreamNum(s.config.MaxIncomingStreams),
		MaxUniStreamNum:                 protocol.StreamNum(s.config.MaxIncomingUniStreams),
		MaxAckDelay:                     protocol.MaxAckDelayInclGranularity,
		AckDelayExponent:                protocol.AckDelayExponent,
		MaxUDPPayloadSize:               ceiling.size(),
		StatelessResetToken:             &statelessResetToken,
		OriginalDestinationConnectionID: origDestConnID,
		DisableActiveMigration:          networkDisablesActiveMigration(conn),
		// For interoperability with quic-go versions before May 2023, this value must be set to a value
		// different from protocol.DefaultActiveConnectionIDLimit.
		// If set to the default value, it will be omitted from the transport parameters, which will make
		// old quic-go versions interpret it as 0, instead of the default value of 2.
		// See https://github.com/quic-go/quic-go/pull/3806.
		ActiveConnectionIDLimit:   protocol.MaxActiveConnectionIDs,
		InitialSourceConnectionID: srcConnID,
		RetrySourceConnectionID:   retrySrcConnID,
		EnableResetStreamAt:       conf.EnableStreamResetPartialDelivery,
		VersionInformation: wire.VersionInformation{
			ChosenVersion:     s.version,
			AvailableVersions: s.config.Versions,
		},
	}
	s.advertiseMultipath(params)
	s.advertiseAckFrequency(params)
	if s.config.EnableDatagrams {
		params.MaxDatagramFrameSize = wire.MaxDatagramSize
	} else {
		params.MaxDatagramFrameSize = protocol.InvalidByteCount
	}
	if s.qlogger != nil {
		s.qlogTransportParameters(params, protocol.PerspectiveServer)
	}
	cs := handshake.NewCryptoSetupServer(
		clientDestConnID,
		conn.LocalAddr(),
		conn.RemoteAddr(),
		params,
		tlsConf,
		conf.Allow0RTT,
		s.rttStats,
		s.qlogger,
		logger,
		s.version,
	)
	s.cryptoStreamHandler = cs
	packer := newPacketPacker(srcConnID, s.connIDManager, s.cryptoStreamManager, s.sentPacketHandler, s.retransmissionQueue, cs, s.framer, &s.receivedPacketHandler, s.datagramQueue, s.perspective)
	s.initPacketEmission(packer)
	s.unpacker = newPacketUnpacker(cs, s.srcConnIDLen)
	return &wrappedConn{Conn: s}
}

// declare this as a variable, such that we can it mock it in the tests
var newClientConnection = func(
	ctx context.Context,
	conn sendConn,
	runner connRunner,
	destConnID protocol.ConnectionID,
	srcConnID protocol.ConnectionID,
	connIDGenerator ConnectionIDGenerator,
	statelessResetter *statelessResetter,
	conf *Config,
	tlsConf *tls.Config,
	initialPacketNumber protocol.PacketNumber,
	enable0RTT bool,
	hasNegotiatedVersion bool,
	initialPacketSizeLowered bool,
	qlogTrace qlogwriter.Trace,
	logger utils.Logger,
	v protocol.Version,
	ceiling packetCeiling,
) *wrappedConn {
	s := &Conn{
		conn:                conn,
		config:              conf,
		packetCeiling:       ceiling,
		origDestConnID:      destConnID,
		initialSrcConnID:    srcConnID,
		handshakeDestConnID: destConnID,
		srcConnIDLen:        srcConnID.Len(),
		perspective:         protocol.PerspectiveClient,
		logID:               destConnID.String(),
		logger:              logger,
		qlogTrace:           qlogTrace,
		versionNegotiated:   hasNegotiatedVersion,
		version:             v,
	}
	if qlogTrace != nil {
		s.qlogger = newConnRecorder(qlogTrace.AddProducer())
	}
	if s.qlogger != nil {
		var srcAddr, destAddr *net.UDPAddr
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			srcAddr = addr
		}
		if addr, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
			destAddr = addr
		}
		s.qlogger.RecordEvent(startedConnectionEvent(srcAddr, destAddr))
	}
	s.connIDManager = newConnIDManager(
		destConnID,
		func(token protocol.StatelessResetToken) { runner.AddResetToken(token, s) },
		runner.RemoveResetToken,
		s.onActiveConnIDChange,
	)
	s.connIDGenerator = newConnIDGenerator(
		runner,
		srcConnID,
		nil,
		statelessResetter,
		connectionRunnerCallbacks(runner, s),
		s.queueControlFrame,
		connIDGenerator,
	)
	s.ctx, s.ctxCancel = context.WithCancelCause(ctx)
	s.preSetup()
	s.sentPacketHandler = ackhandler.NewSentPacketHandler(
		initialPacketNumber,
		s.config.initialPacketSize(),
		s.rttStats,
		&s.connStats,
		false, // has no effect
		s.conn.capabilities().ECN,
		s.receivedPacketHandler.IgnorePacketsBelowOnPath,
		s.perspective,
		s.qlogger,
		s.logger,
	)
	if s.packetCeiling.size() > protocol.MaxPacketBufferSize {
		ackhandler.ObservePacketSize(s.sentPacketHandler, s.confirmPacketSizeFallback, s.notePacketSizeLoss)
	}
	s.pathZeroDestConnIDLen = destConnID.Len()
	s.publishPathZeroDatagramLimit(s.maxPacketSize(), s.pathZeroDestConnIDLen)
	s.pathMTUSettled = newPathMTUSettled()
	if initialPacketSizeLowered {
		// The connection that Version Negotiation replaced had lowered its unset size.
		// This follows the estimate above, which the lowering replaces.
		s.lowerUnsetInitialPacketSize()
	}
	params := &wire.TransportParameters{
		InitialMaxStreamDataBidiRemote: protocol.ByteCount(s.config.InitialStreamReceiveWindow),
		InitialMaxStreamDataBidiLocal:  protocol.ByteCount(s.config.InitialStreamReceiveWindow),
		InitialMaxStreamDataUni:        protocol.ByteCount(s.config.InitialStreamReceiveWindow),
		InitialMaxData:                 protocol.ByteCount(s.config.InitialConnectionReceiveWindow),
		MaxIdleTimeout:                 s.config.MaxIdleTimeout,
		MaxBidiStreamNum:               protocol.StreamNum(s.config.MaxIncomingStreams),
		MaxUniStreamNum:                protocol.StreamNum(s.config.MaxIncomingUniStreams),
		MaxAckDelay:                    protocol.MaxAckDelayInclGranularity,
		MaxUDPPayloadSize:              ceiling.size(),
		AckDelayExponent:               protocol.AckDelayExponent,
		// For interoperability with quic-go versions before May 2023, this value must be set to a value
		// different from protocol.DefaultActiveConnectionIDLimit.
		// If set to the default value, it will be omitted from the transport parameters, which will make
		// old quic-go versions interpret it as 0, instead of the default value of 2.
		// See https://github.com/quic-go/quic-go/pull/3806.
		ActiveConnectionIDLimit:   protocol.MaxActiveConnectionIDs,
		InitialSourceConnectionID: srcConnID,
		EnableResetStreamAt:       conf.EnableStreamResetPartialDelivery,
		VersionInformation: wire.VersionInformation{
			ChosenVersion: s.version,
			// without compatible version negotiation (RFC 9368, Section 2.3), only our own version is compatible
			AvailableVersions: []protocol.Version{s.version},
		},
	}
	s.advertiseMultipath(params)
	s.advertiseAckFrequency(params)
	if s.config.EnableDatagrams {
		params.MaxDatagramFrameSize = wire.MaxDatagramSize
	} else {
		params.MaxDatagramFrameSize = protocol.InvalidByteCount
	}
	if s.qlogger != nil {
		s.qlogTransportParameters(params, protocol.PerspectiveClient)
	}
	cs := handshake.NewCryptoSetupClient(
		destConnID,
		params,
		tlsConf,
		enable0RTT,
		s.rttStats,
		s.qlogger,
		logger,
		s.version,
	)
	s.cryptoStreamHandler = cs
	s.unpacker = newPacketUnpacker(cs, s.srcConnIDLen)
	packer := newPacketPacker(srcConnID, s.connIDManager, s.cryptoStreamManager, s.sentPacketHandler, s.retransmissionQueue, cs, s.framer, &s.receivedPacketHandler, s.datagramQueue, s.perspective)
	s.initPacketEmission(packer)
	if len(tlsConf.ServerName) > 0 {
		s.tokenStoreKey = tlsConf.ServerName
	} else {
		s.tokenStoreKey = conn.RemoteAddr().String()
	}
	if s.config.TokenStore != nil {
		if token := s.config.TokenStore.Pop(s.tokenStoreKey); token != nil {
			s.emission.setToken(token.data)
			s.rttStats.SetInitialRTT(token.rtt)
		}
	}
	return &wrappedConn{Conn: s}
}

func (c *Conn) preSetup() {
	c.effectiveInitialPacketSize = c.config.initialPacketSize()
	c.handshakeSendFeedback.wakeup = make(chan struct{}, 1)
	if c.packetCeiling.size() > protocol.MaxPacketBufferSize {
		c.packetSizeFeedback.wakeup = make(chan struct{}, 1)
		c.mtuFallback.dropped = make(chan struct{})
	}
	c.largestRcvdAppData = protocol.InvalidPacketNumber
	c.largestRcvdNonProbingAppData = protocol.InvalidPacketNumber
	c.cryptoStreamManager = newCryptoStreamManager(c.perspective)
	c.retransmissionQueue = newRetransmissionQueue()
	c.frameParser = *wire.NewFrameParser(
		c.config.EnableDatagrams,
		c.config.EnableStreamResetPartialDelivery,
		c.config.ackFrequency.enabled,
	)
	c.frameParser.SetMaxStreamDataLen(c.packetCeiling.size())
	c.rttStats = utils.NewRTTStats()
	c.rttObservation = newRTTObservation(c.rttStats)
	c.connFlowController = newConnectionFlowController(
		protocol.ByteCount(c.config.InitialConnectionReceiveWindow),
		protocol.ByteCount(c.config.MaxConnectionReceiveWindow),
		func(size protocol.ByteCount) bool {
			if c.config.AllowConnectionWindowIncrease == nil {
				return true
			}
			return c.config.AllowConnectionWindowIncrease(c, uint64(size))
		},
		c.flowControlRTT(),
		c.logger,
	)
	c.earlyConnReadyChan = make(chan struct{})
	c.streamsMap = newStreamsMap(
		c.ctx,
		c,
		func(r *blockedReport) {
			r.framer = c.framer
			c.framer.queueBlocked(r)
			c.scheduleSending()
		},
		c.queueMaxStreams,
		c.newFlowController,
		uint64(c.config.MaxIncomingStreams),
		uint64(c.config.MaxIncomingUniStreams),
		c.perspective,
	)
	c.framer = newFramer(c.connFlowController, c.connIDManager)
	c.receivedPackets.Init(8)
	c.notifyReceivedPacket = make(chan struct{}, 1)
	c.closeChan = make(chan struct{}, 1)
	c.sendingScheduled = make(chan struct{}, 1)
	c.handshakeCompleteChan = make(chan struct{})

	now := monotime.Now()
	c.lastPacketReceivedTime = now
	c.creationTime = now

	c.receivedPacketHandler = *ackhandler.NewReceivedPacketHandler(c.logger)

	c.datagramQueue = newDatagramQueue(c.scheduleSending, c.logger)
	c.connState.Version = c.version
}

// run the connection main loop
func (c *Conn) run() (err error) {
	defer func() {
		if c.rttObservation != nil {
			c.rttObservation.freeze()
		}
	}()
	var timeoutCleanupDone chan struct{}
	defer func() {
		if timeoutCleanupDone != nil {
			close(timeoutCleanupDone)
		} else {
			c.publishClose(err)
		}
	}()
	defer c.authority.release()
	// Setup capacity returns only after the connection's workers have ended. A
	// connection closed for recreation hands its reservation to the dial.
	defer func() {
		if c.isRecreateError(err) {
			c.setup.detach()
			return
		}
		c.setup.teardown()
	}()

	defer func() {
		if h, ok := c.sentPacketHandler.(interface{ Close() }); ok {
			h.Close()
		} else if h, ok := c.sentPacketHandler.(deliveryLifecycle); ok {
			h.CloseDelivery()
		}
		c.framer.Close()
		c.closePacketAdmission()
		releaseUndecryptablePackets(c.undecryptablePackets)
		c.undecryptablePackets = nil
		releaseUndecryptablePackets(c.undecryptablePacketsToProcess)
		c.undecryptablePacketsToProcess = nil
	}()

	if c.emission.local != nil {
		defer c.emission.local.Close()
	}

	c.timer = time.NewTimer(monotime.Until(c.idleTimeoutStartTime().Add(c.config.HandshakeIdleTimeout)))
	if c.emission.bbr != nil {
		c.pacingKick = newPacingKick()
		defer c.pacingKick.close()
	}

	startupErr := c.cryptoStreamHandler.StartHandshake(c.ctx)
	if startupErr == nil {
		startupErr = c.handleHandshakeEvents(monotime.Now())
	}
	if startupErr != nil {
		c.timer.Stop()
		c.cryptoStreamHandler.Close()
		closeErr := &closeError{err: startupErr, immediate: true}
		c.handleCloseError(closeErr)
		c.closePacketAdmission()
		if c.emission.local != nil {
			c.emission.local.Close()
		}
		if c.qlogger != nil {
			c.qlogger.Close()
		}
		return closeErr.err
	}
	if c.emission.local == nil {
		go func() {
			if err := c.emission.run(); err != nil {
				c.destroyImpl(err)
			}
		}()
	}

	if c.perspective == protocol.PerspectiveClient {
		c.scheduleSending() // so the ClientHello actually gets sent
	}

	var sendQueueAvailable <-chan struct{}

runLoop:
	for {
		if err := c.emission.consumeLocal(); err != nil {
			c.destroyImpl(err)
			break runLoop
		}
		if c.framer.QueuedTooManyControlFrames() {
			c.setCloseError(&closeError{err: &qerr.TransportError{ErrorCode: InternalError}})
			break runLoop
		}
		// Close immediately if requested
		select {
		case <-c.closeChan:
			break runLoop
		default:
		}
		select {
		case <-c.receivePhase.requests():
			c.openReceivePhase()
		default:
		}

		// no need to set a timer if we can send packets immediately
		if c.pacingDeadline != deadlineSendImmediately {
			c.maybeResetTimer()
		}

		// 1st: handle undecryptable packets, if any.
		// This can only occur before completion of the handshake.
		if len(c.undecryptablePacketsToProcess) > 0 {
			var processedUndecryptablePacket bool
			queue := c.undecryptablePacketsToProcess
			c.undecryptablePacketsToProcess = nil
			for i, p := range queue {
				processed, err := c.handleOnePacket(p.receivedPacket, p.checksum)
				if err != nil {
					releaseUndecryptablePackets(queue[i+1:])
					c.setCloseError(&closeError{err: err})
					break runLoop
				}
				if processed {
					processedUndecryptablePacket = true
				}
			}
			if processedUndecryptablePacket {
				if c.connIDManager != nil && c.connIDManager.HasRetireConnectionIDFrame() {
					c.scheduleSending()
				}
				// if we processed any undecryptable packets, jump to the resetting of the timers directly
				continue
			}
		}

		// 2nd: receive packets.
		prevBlocked := c.blocked
		processed, err := c.handlePackets() // don't check receivedPackets.Len() in the run loop to avoid locking the mutex
		if err != nil {
			c.setCloseError(&closeError{err: err})
			break runLoop
		}
		if c.closeErr.Load() != nil {
			break runLoop
		}

		// We don't need to wait for new events if:
		// * we processed packets: we probably need to send an ACK, and potentially more data
		// * the pacer allows us to send more packets immediately
		shouldProceedImmediately := sendQueueAvailable == nil && (processed || c.pacingDeadline.Equal(deadlineSendImmediately))
		if !shouldProceedImmediately {
			if processed {
				if sendQueueAvailable != nil {
					c.blocked = prevBlocked
				}
				c.maybeResetTimer()
			}
			// 3rd: wait for something to happen:
			// * closing of the connection
			// * timer firing
			// * sending scheduled
			// * send queue available
			// * received packets
			select {
			case <-c.closeChan:
				break runLoop
			case <-c.timer.C:
			case <-c.sendingScheduled:
			case <-c.handshakeSendFeedback.wakeup:
			case <-c.packetSizeFeedback.wakeup:
			case <-c.emission.localWakeup():
			case <-c.emission.localFault():
			case <-sendQueueAvailable:
			case <-c.receivePhase.requests():
				c.openReceivePhase()
			case <-c.notifyReceivedPacket:
				wasProcessed, err := c.handlePackets()
				if err != nil {
					c.setCloseError(&closeError{err: err})
					break runLoop
				}
				if c.closeErr.Load() != nil {
					break runLoop
				}
				// if we processed any undecryptable packets, jump to the resetting of the timers directly
				if !wasProcessed {
					continue
				}
			}
		}

		// Check for loss detection timeout.
		// This could cause packets to be declared lost, and retransmissions to be enqueued.
		now := monotime.Now()
		if err := c.emission.consumeLocal(); err != nil {
			c.destroyImpl(err)
			break runLoop
		}
		ackhandler.SettleRevokedSubmissions(c.sentPacketHandler, now)
		c.applyPacketSizeFallback(now)
		c.advancePacketSizeRecovery(now)
		c.advancePacketSizeRetry(now)
		c.advancePacketSizeWatch(now)
		if h, ok := c.sentPacketHandler.(deliveryLifecycle); ok {
			h.ExpireDelivery(now)
		}
		if h, ok := c.sentPacketHandler.(pathProbeLifecycle); ok {
			if t := h.PathProbeExpiry(); !t.IsZero() && !t.After(now) {
				h.ExpirePathProbes(now)
			}
		}
		if timeout := c.sentPacketHandler.GetLossDetectionTimeout(); !timeout.IsZero() && !timeout.After(now) {
			outcome, err := c.sentPacketHandler.OnLossDetectionTimeout(now)
			if err != nil {
				c.setCloseError(&closeError{err: err})
				break runLoop
			}
			c.countHandshakeTimeout(outcome)
			c.notePacketSizePTO(outcome)
			if c.pathCredit != nil {
				c.pathCredit.notePTO(outcome, now)
			}
		}

		if !c.maybeQueueKeepAlive(now) {
			if !c.handshakeComplete && now.Sub(c.creationTime) >= c.config.handshakeTimeout() {
				c.expireDeadline(qerr.ErrHandshakeTimeout)
				break runLoop
			}
			idleTimeoutStartTime := c.idleTimeoutStartTime()
			if (!c.handshakeComplete && now.Sub(idleTimeoutStartTime) >= c.config.HandshakeIdleTimeout) ||
				(c.handshakeComplete && !now.Before(c.nextIdleTimeoutTime())) {
				c.expireDeadline(qerr.ErrIdleTimeout)
				break runLoop
			}
			if c.checkActiveCIDUnavailableExpiry(now) {
				break runLoop
			}
		}

		if c.pathCredit != nil {
			if err := c.pathCredit.expire(now); err != nil {
				c.setCloseError(&closeError{err: err})
				break runLoop
			}
		}
		c.connIDGenerator.RemoveRetiredConnIDs(now)
		if c.pathManager != nil {
			c.pathManager.Expire(now)
		}

		if c.perspective == protocol.PerspectiveClient {
			pm := c.pathManagerOutgoing.Load()
			if pm != nil {
				pm.ValidatePendingPaths()
				if c.emission.local == nil {
					if pm.HasPendingSwitch() {
						// Borrowed invariant: once pathToSwitchTo is set, only Conn.run clears it
						// via ShouldSwitchPath, so while draining != nil the loop always continues
						// here and never calls triggerSending (or e.queue.Send) on the draining queue.
						draining := c.emission.beginPathDrain()
						if c.closeErr.Load() != nil {
							break runLoop
						}
						if draining != nil {
							sendQueueAvailable = draining
							c.pacingDeadline = 0
							c.blocked = blockModeHardBlocked
							continue
						}
						if tr, ok := pm.ShouldSwitchPath(); ok {
							c.switchToNewPath(tr, now)
						}
					}
				} else if tr, ok := pm.ShouldSwitchPath(); ok {
					c.switchToNewPath(tr, now)
				}
			}
		}

		if available := c.emission.capacity(); available != nil {
			// The send queue is still busy sending out packets. Wait until there's space to enqueue new packets.
			sendQueueAvailable = available
			// Cancel the pacing timer, as we can't send any more packets until the send queue is available again.
			c.pacingDeadline = 0
			c.blocked = blockModeHardBlocked
			continue
		}

		if c.closeErr.Load() != nil {
			break runLoop
		}

		c.blocked = blockModeNone // sending might set it back to true if we're congestion limited
		result := c.triggerSending(now)
		if result.err != nil {
			c.setCloseError(&closeError{err: result.err})
			break runLoop
		}
		sendQueueAvailable = result.available
		if result.available != nil {
			// Preserve emission's distinction between a full queue and an
			// ordinary-only credit wait: ACK/PTO timers remain eligible in the latter.
			c.pacingDeadline = 0
		} else {
			sendQueueAvailable = nil
		}
	}

	closeErr := c.closeErr.Load()
	if c.pathManager != nil {
		c.pathManager.Close()
	}
	c.cryptoStreamHandler.Close()
	timeoutCleanupDone = closeErr.timeoutCleanupDone
	if timeoutCleanupDone != nil {
		c.closeApplicationWaiters(closeErr.err)
		c.publishClose(closeErr.err)
	}
	c.emission.drain() // close the send queue before sending the CONNECTION_CLOSE
	c.handleCloseError(closeErr)
	c.closePacketAdmission()
	if c.emission.local != nil {
		// Closing local recovery can record, so it precedes the recorder's Close.
		// The defer covers only the exits before the run loop.
		c.emission.local.Close()
	}
	if c.qlogger != nil && !c.isRecreateError(closeErr.err) {
		c.qlogger.Close()
	}
	c.logger.Infof("Connection %s closed.", c.logID)
	c.timer.Stop()
	return closeErr.err
}

// blocks until the early connection can be used
func (c *Conn) earlyConnReady() <-chan struct{} {
	return c.earlyConnReadyChan
}

// Context returns a context that is cancelled when the connection is closed.
// On connection timeout, cancellation can precede completion of an in-flight socket write.
// The cancellation cause is set to the error that caused the connection to close.
func (c *Conn) Context() context.Context {
	return c.ctx
}

// ConnectionState returns basic details about the QUIC connection.
func (c *Conn) ConnectionState() ConnectionState {
	// Read TLS and socket state before acquiring connStateMutex so connStateMutex
	// remains a strict leaf lock (cannot deadlock with tls.Conn.handshakeMutex
	// or emission.connMutex when callbacks call peerTransportParameters).
	cs := c.cryptoStreamHandler.ConnectionState()
	gso := c.emission.activeConn().capabilities().GSO

	c.connStateMutex.Lock()
	state := c.connState
	// Sample the lock-free effective peer DATAGRAM limit while holding
	// connStateMutex (which remains a leaf lock) so a concurrent parameter
	// replacement cannot install a new limit before we read it alongside peerParams.
	state.SupportsDatagrams.Remote = c.peerDatagramLimit() > 0
	if c.peerParams != nil {
		state.SupportsStreamResetPartialDelivery.Remote = c.peerParams.EnableResetStreamAt
	}
	c.connStateMutex.Unlock()

	state.TLS = cs.ConnectionState
	state.Used0RTT = cs.Used0RTT
	state.SupportsDatagrams.Local = c.config.EnableDatagrams
	state.SupportsStreamResetPartialDelivery.Local = c.config.EnableStreamResetPartialDelivery
	state.GSO = gso
	return state
}

// ConnectionStats contains statistics about the QUIC connection
type ConnectionStats struct {
	// MinRTT is the estimate of the minimum RTT observed on the active network
	// path.
	MinRTT time.Duration
	// LatestRTT is the last RTT sample observed on the active network path.
	LatestRTT time.Duration
	// SmoothedRTT is an exponentially weighted moving average of an endpoint's
	// RTT samples. See https://www.rfc-editor.org/rfc/rfc9002#section-5.3
	SmoothedRTT time.Duration
	// MeanDeviation estimates the variation in the RTT samples using a mean
	// variation. See https://www.rfc-editor.org/rfc/rfc9002#section-5.3
	MeanDeviation time.Duration

	// BytesSent is the number of bytes sent on the underlying connection,
	// including retransmissions. Does not include UDP or any other outer
	// framing.
	BytesSent uint64
	// PacketsSent is the number of packets sent on the underlying connection,
	// including those that are determined to have been lost.
	PacketsSent uint64
	// BytesReceived is the number of total bytes received on the underlying
	// connection, including duplicate data for streams. Does not include UDP or
	// any other outer framing.
	BytesReceived uint64
	// PacketsReceived is the number of total packets received on the underlying
	// connection, including packets that were not processable.
	PacketsReceived uint64
	// BytesLost sums the original QUIC lengths of packets counted by
	// PacketsLost, including QUIC headers and padding but excluding UDP and
	// other outer framing. It can decrease after a late acknowledgment.
	BytesLost uint64
	// PacketsLost counts ordinary ACK-eliciting packets declared lost by
	// recovery across all paths and packet number spaces. It excludes path
	// validation and MTU probes, ECN signals alone, administrative retirement
	// and known local non-submission. Pending writes count only once resolved
	// as submitted or possibly submitted.
	//
	// Both loss counters decrease if the original packet is acknowledged
	// while recovery still retains unexpired evidence. Acknowledging the
	// same data in another packet does not correct the original loss.
	PacketsLost uint64
}

func (c *Conn) ConnectionStats() ConnectionStats {
	return ConnectionStats{
		MinRTT:        c.observedRTT().MinRTT(),
		LatestRTT:     c.observedRTT().LatestRTT(),
		SmoothedRTT:   c.observedRTT().SmoothedRTT(),
		MeanDeviation: c.observedRTT().MeanDeviation(),

		BytesSent:       c.connStats.BytesSent.Load(),
		PacketsSent:     c.connStats.PacketsSent.Load(),
		BytesReceived:   c.connStats.BytesReceived.Load(),
		PacketsReceived: c.connStats.PacketsReceived.Load(),
		BytesLost:       c.connStats.BytesLost.Load(),
		PacketsLost:     c.connStats.PacketsLost.Load(),
	}
}

func (c *Conn) effectiveIdleTimeout() time.Duration {
	return max(c.idleTimeout, c.observedRTT().PTO(true)*3)
}

// Time when the connection should time out
func (c *Conn) nextIdleTimeoutTime() monotime.Time {
	return pathDeadline(c.idleTimeoutStartTime(), c.effectiveIdleTimeout())
}

// syncActiveCIDUnavailableDeadline arms a fixed deadline when peer retirement
// leaves an ordinary connection without a usable nonzero active destination CID
// and clears it as soon as a usable active destination CID is restored.
// Both the start instant and the effective idle-timeout duration are sampled
// when retirement processing leaves the active route unavailable.
func (c *Conn) syncActiveCIDUnavailableDeadline() {
	if c.pathCredit != nil || c.hasActiveDestConnID() {
		c.activeCIDUnavailableDeadline = 0
		return
	}
	if !c.activeCIDUnavailableDeadline.IsZero() {
		return
	}
	c.activeCIDUnavailableDeadline = pathDeadline(monotime.Now(), c.effectiveIdleTimeout())
}

func (c *Conn) activeCIDUnavailableTime() monotime.Time {
	if c.pathCredit != nil || c.activeCIDUnavailableDeadline.IsZero() || c.hasActiveDestConnID() {
		return 0
	}
	return c.activeCIDUnavailableDeadline
}

// checkActiveCIDUnavailableExpiry enforces the fixed withdrawal deadline while
// honoring any already-recorded explicit close or earlier ordinary timeout.
// It returns true when the connection has terminated and must not process
// further packets or install a late recovered active destination CID.
func (c *Conn) checkActiveCIDUnavailableExpiry(now monotime.Time) bool {
	deadline := c.activeCIDUnavailableTime()
	if deadline.IsZero() {
		return false
	}
	if c.closeErr.Load() != nil {
		return true
	}
	if now.Before(deadline) {
		return false
	}
	if !c.handshakeComplete && now.Sub(c.creationTime) >= c.config.handshakeTimeout() {
		c.expireDeadline(qerr.ErrHandshakeTimeout)
		return true
	}
	idleTimeoutStartTime := c.idleTimeoutStartTime()
	if (!c.handshakeComplete && now.Sub(idleTimeoutStartTime) >= c.config.HandshakeIdleTimeout) ||
		(c.handshakeComplete && !now.Before(c.nextIdleTimeoutTime())) {
		c.expireDeadline(qerr.ErrIdleTimeout)
		return true
	}
	c.expireDeadline(qerr.ErrIdleTimeout)
	return true
}

// Time when the next keep-alive packet should be sent.
// It returns a zero time if no keep-alive should be sent.
func (c *Conn) nextKeepAliveTime() monotime.Time {
	if c.config.KeepAlivePeriod == 0 || c.keepAlivePingSent || !c.activeCIDUnavailableTime().IsZero() {
		return 0
	}
	keepAliveInterval := max(c.keepAliveInterval, c.observedRTT().PTO(true)*3/2)
	return c.lastPacketReceivedTime.Add(keepAliveInterval)
}

func (c *Conn) maybeQueueKeepAlive(now monotime.Time) bool {
	keepAliveTime := c.nextKeepAliveTime()
	if keepAliveTime.IsZero() || now.Before(keepAliveTime) || (c.keepAliveRearmed && c.handshakeComplete && !now.Before(c.nextIdleTimeoutTime())) {
		return false
	}
	// send a PING frame since there is no activity in the connection
	c.logger.Debugf("Sending a keep-alive PING to keep the connection alive.")
	c.framer.QueueControlFrame(&wire.PingFrame{})
	c.keepAlivePingSent = true
	c.keepAlivePending = true
	c.keepAliveGeneration++
	return true
}

func (c *Conn) claimKeepAliveGeneration() uint64 { //nolint:unused,nolintlint // Ordinary native callers are limited to darwin, linux and freebsd.
	if !c.keepAlivePending {
		return 0
	}
	c.keepAlivePending = false
	return c.keepAliveGeneration
}

func (c *Conn) rearmUnsubmittedKeepAlive(gen uint64) { //nolint:unused,nolintlint // Ordinary native callers are limited to darwin, linux and freebsd.
	if gen != 0 && c.keepAlivePingSent && c.keepAliveGeneration == gen {
		c.keepAlivePingSent = false
		c.keepAlivePending = false
		c.keepAliveRearmed = true
	}
}

func (c *Conn) maybeResetTimer() {
	var deadline monotime.Time
	if !c.handshakeComplete {
		deadline = c.creationTime.Add(c.config.handshakeTimeout())
		if t := c.idleTimeoutStartTime().Add(c.config.HandshakeIdleTimeout); t.Before(deadline) {
			deadline = t
		}
	} else {
		// A keep-alive packet is ack-eliciting, so it can only be sent if the connection is
		// neither congestion limited nor hard-blocked.
		if c.blocked != blockModeNone {
			deadline = c.nextIdleTimeoutTime()
		} else {
			if keepAliveTime := c.nextKeepAliveTime(); !keepAliveTime.IsZero() {
				deadline = keepAliveTime
			} else {
				deadline = c.nextIdleTimeoutTime()
			}
		}
	}
	if c.pathCredit != nil {
		if t := c.pathCredit.nextExpiry(); t != 0 && t.Before(deadline) {
			deadline = t
		}
	}
	// Staged local requests expire even while endpoint capacity blocks sending.
	if t := c.emission.localDeadline(); t != 0 && t.Before(deadline) {
		deadline = t
	}
	// Path attempts expire even while local capacity blocks all sending.
	if c.pathManager != nil {
		if t := c.pathManager.NextExpiry(); !t.IsZero() && t.Before(deadline) {
			deadline = t
		}
	}
	// Delivery evidence expires even while local capacity blocks all sending.
	if h, ok := c.sentPacketHandler.(deliveryLifecycle); ok {
		if t := h.DeliveryExpiry(); !t.IsZero() && t.Before(deadline) {
			deadline = t
		}
	}
	if t := c.packetSizeRecoveryTime(); c.hasActiveDestConnID() && !t.IsZero() && t.Before(deadline) {
		deadline = t
	}
	if !c.hasActiveDestConnID() && !c.sentPacketHandler.CanSendPathProbe() && c.emission.hasReadyOldTuplePathResponse() {
		if h, ok := c.sentPacketHandler.(pathProbeLifecycle); ok {
			if t := h.PathProbeExpiry(); !t.IsZero() && t.Before(deadline) {
				deadline = t
			}
		}
	}
	if t := c.activeCIDUnavailableTime(); !t.IsZero() && t.Before(deadline) {
		deadline = t
	}
	// If the connection is hard-blocked, we can't even send acknowledgments,
	// nor can we send PTO probe packets.
	if c.blocked == blockModeHardBlocked {
		c.timer.Reset(monotime.Until(deadline))
		return
	}

	if t := c.receivedPacketHandler.GetAlarmTimeout(); !t.IsZero() && t.Before(deadline) {
		deadline = t
	}
	if t := c.sentPacketHandler.GetLossDetectionTimeout(); !t.IsZero() && t.Before(deadline) {
		deadline = t
	}
	if c.blocked == blockModeCongestionLimited {
		c.timer.Reset(monotime.Until(deadline))
		return
	}

	if !c.pacingDeadline.IsZero() && c.pacingDeadline.Before(deadline) {
		deadline = c.pacingDeadline
		c.pacingKick.arm(deadline)
	}
	// An idle connection still needs to advance path MTU discovery. Respect
	// pacing here; blocked connections returned above and must not busy-wake.
	if next := c.mtuProbeTime(); !next.IsZero() {
		if !c.pacingDeadline.IsZero() && c.pacingDeadline.After(next) {
			next = c.pacingDeadline
		}
		if next.Before(deadline) {
			deadline = next
		}
	}
	c.timer.Reset(monotime.Until(deadline))
}

// mtuProbeTime follows the selected path's finder. An idle path's stays suspended,
// so an overdue deadline can't busy-wake the loop.
func (c *Conn) mtuProbeTime() monotime.Time {
	finder := c.selectedMTUFinder()
	if !c.handshakeConfirmed || finder == nil {
		return 0
	}
	return finder.NextProbeTime()
}

func (c *Conn) selectedMTUFinder() *mtuFinder {
	if route := c.emission.route; route != nil {
		return route.mtu
	}
	return c.mtuDiscoverer
}

func (c *Conn) recordReceiveActivity(rcvTime monotime.Time) {
	c.lastPacketReceivedTime = rcvTime
	c.firstAckElicitingPacketAfterIdleSentTime = 0
	c.keepAlivePingSent = false
	c.keepAlivePending = false
	c.keepAliveRearmed = false
}

func (c *Conn) idleTimeoutStartTime() monotime.Time {
	startTime := c.lastPacketReceivedTime
	if t := c.firstAckElicitingPacketAfterIdleSentTime; !t.IsZero() && t.After(startTime) {
		startTime = t
	}
	return startTime
}

func (c *Conn) switchToNewPath(tr *Transport, now monotime.Time) {
	c.pathGeneration++
	c.emission.resetLocalPath(c.pathGeneration, now)
	// Retain the destination fact even before the first fallback; only later
	// post-fallback searches change their ceiling policy.
	c.mtuRetry.pathCeiling = tr.packetCeiling.size()
	c.resetPathPacketSize(now, now)
	c.sentPacketHandler.SetPathECN(ackhandler.PathECN{Capable: tr.conn.capabilities().ECN})
	conn := newSendConn(tr.conn, c.conn.RemoteAddr(), packetInfo{}, utils.DefaultLogger) // TODO: find a better way
	var queue sender
	if c.emission.local != nil {
		queue = c.emission.replaceLocalPath(tr, conn)
	} else {
		queue = c.emission.replacePath(conn, &c.handshakeSendFeedback)
	}
	// replacePath published the new socket, so DF is checked on the new path.
	c.startMTUDiscovery(now)
	go func() {
		if err := queue.Run(); err != nil {
			c.destroyImpl(err)
		}
	}()
}

// resetPathPacketSize starts a new path at the connection's effective initial size:
// 1200 after the unset handshake fallback, otherwise the configured or default size.
// Datagram admission follows, so SendDatagram refuses payloads that no longer fit.
// now is recovery event time; cutover is the run-loop time for a newly armed
// retry cooldown. The caller starts discovery once the new path is in place.
func (c *Conn) resetPathPacketSize(now, cutover monotime.Time) {
	previous := c.maxPacketSize()
	size := c.effectiveInitialPacketSize
	c.mtuRetry.running = false
	c.mtuRetry.awaitingStandard = c.mtuFallback.started != 0
	if c.mtuFallback.started != 0 {
		c.schedulePacketSizeRetry(cutover)
	}
	c.mtuFallback.active, c.mtuFallback.probe = false, nil
	c.mtuWatch = packetSizeWatch{}
	c.mtuDiscoverer.Reset(size, c.discoveryPacketCeiling())
	c.sentPacketHandler.MigratedPath(now, size)
	c.publishCurrentPathZeroDatagramLimit(size)
	if size < previous {
		c.pruneSinglePathDatagrams(size)
	}
	// The first path's search is over. Settle after the reset, so the limit read
	// afterwards is the initial size. Reset invalidates old probe callbacks before
	// MigratedPath retires their recovery state.
	c.pathMTUSettled.settle()
}

// Non-zero multipath paths retain the standard packet ceiling.
func (c *Conn) peerMaxPacketSize() protocol.ByteCount {
	return min(c.effectivePacketCeiling(), protocol.MaxPacketBufferSize)
}

// discoveryPacketCeiling preserves the negotiated observation while a fallback
// defers jumbo discovery until the retained cooldown permits a retry.
func (c *Conn) discoveryPacketCeiling() protocol.ByteCount {
	ceiling := c.currentPathPacketCeiling()
	if c.mtuFallback.started != 0 {
		return min(ceiling, protocol.MaxPacketBufferSize)
	}
	return ceiling
}

func (c *Conn) effectivePacketCeiling() protocol.ByteCount {
	maxPacketSize := c.packetCeiling.size()
	if c.peerParams.MaxUDPPayloadSize > 0 && c.peerParams.MaxUDPPayloadSize < maxPacketSize {
		maxPacketSize = c.peerParams.MaxUDPPayloadSize
	}
	return maxPacketSize
}

func (c *Conn) handleHandshakeComplete(now monotime.Time) (err error) {
	defer func() {
		if err == nil {
			close(c.handshakeCompleteChan)
		}
	}()
	c.setup.handshakeFinished()
	// Once the handshake completes, we have derived 1-RTT keys.
	// There's no point in queueing undecryptable packets for later decryption anymore.
	releaseUndecryptablePackets(c.undecryptablePackets)
	c.undecryptablePackets = nil

	c.connIDManager.SetHandshakeComplete()
	c.connIDGenerator.SetHandshakeComplete(now.Add(3 * c.observedRTT().PTO(false)))

	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.ALPNInformation{
			ChosenALPN: c.cryptoStreamHandler.ConnectionState().NegotiatedProtocol,
		})
	}

	// The server applies transport parameters right away, but the client side has to wait for handshake completion.
	// During a 0-RTT connection, the client is only allowed to use the new transport parameters for 1-RTT packets.
	if c.perspective == protocol.PerspectiveClient {
		if err := c.applyTransportParameters(); err != nil {
			return err
		}
		return c.activateMultipath()
	}

	// All these only apply to the server side.
	if err := c.handleHandshakeConfirmed(now); err != nil {
		return err
	}
	if err := c.activateMultipath(); err != nil {
		return err
	}

	ticket, err := c.cryptoStreamHandler.GetSessionTicket()
	if err != nil {
		return err
	}
	if ticket != nil { // may be nil if session tickets are disabled via tls.Config.SessionTicketsDisabled
		if err := c.cryptoStreamManager.Write(protocol.Encryption1RTT, ticket); err != nil {
			return err
		}
	}
	token, err := c.tokenGenerator.NewToken(c.conn.RemoteAddr(), c.observedRTT().SmoothedRTT())
	if err != nil {
		return err
	}
	c.queueControlFrame(&wire.NewTokenFrame{Token: token})
	c.queueControlFrame(&wire.HandshakeDoneFrame{})
	return nil
}

func (c *Conn) handleHandshakeConfirmed(now monotime.Time) error {
	// Drop initial keys.
	// On the client side, this should have happened when sending the first Handshake packet,
	// but this is not guaranteed if the server misbehaves.
	// See CVE-2025-59530 for more details.
	c.dropEncryptionLevel(protocol.EncryptionInitial, now)
	c.dropEncryptionLevel(protocol.EncryptionHandshake, now)

	c.handshakeConfirmed = true
	c.receivedPacketMx.Lock()
	c.receivedPacketsConfirmed = true
	c.receivedPacketMx.Unlock()
	c.cryptoStreamHandler.SetHandshakeConfirmed()
	if cap := c.config.ackFrequency.maxPacketsPerAck; cap > 0 {
		c.enableAckFrequencySender(cap)
	}

	c.startMTUDiscovery(now)
	return nil
}

// startMTUDiscovery is the only place probing starts: at handshake confirmation,
// after each path change, and after initial-size recovery confirmation. Without DF,
// a probe could be fragmented instead of testing the path. When discovery will not
// run, or has nothing to search, the first path is settled at confirmation; after a
// path change it is already settled.
func (c *Conn) startMTUDiscovery(now monotime.Time) {
	if c.config.DisablePathMTUDiscovery || !c.conn.capabilities().DF {
		c.pathMTUSettled.settle()
		return
	}
	c.mtuDiscoverer.Start(now)
	if c.mtuDiscoverer.done() {
		c.pathMTUSettled.settle()
	}
}

const maxPacketsToProcess = 32

func (c *Conn) handlePackets() (wasProcessed bool, _ error) {
	// Process packets from the receivedPackets queue.
	// Limit the number of packets to process to maxPacketsToProcess,
	// so we eventually get a chance to send out an ACK when receiving a lot of packets.
	c.receivedPacketMx.Lock()

	if c.receivedPackets.Empty() {
		c.receivedPacketMx.Unlock()
		return false, nil
	}

	var hasMorePackets bool
	for range maxPacketsToProcess {
		if !c.activeCIDUnavailableDeadline.IsZero() && c.checkActiveCIDUnavailableExpiry(monotime.Now()) {
			c.receivedPacketMx.Unlock()
			return false, nil
		}
		p := c.receivedPackets.PopFront()
		c.receivedPacketMx.Unlock()

		var datagramPayloadChecksum qlog.DatagramPayloadChecksum
		if c.qlogger != nil && wire.IsLongHeaderPacket(p.data[0]) {
			datagramPayloadChecksum = qlog.CalculateDatagramPayloadChecksum(p.data)
		}
		processed, err := c.handleOnePacket(p, datagramPayloadChecksum)
		if err != nil {
			return false, err
		}
		if processed {
			wasProcessed = true
		}
		c.receivedPacketMx.Lock()
		hasMorePackets = !c.receivedPackets.Empty()
		if !hasMorePackets {
			break
		}
		// Prioritize sending of new CRYPTO data.
		// This is especially relevant when processing 0-RTT packets.
		if !c.handshakeComplete && (c.cryptoStreamManager.HasData(protocol.EncryptionInitial) || c.cryptoStreamManager.HasData(protocol.EncryptionHandshake)) {
			break
		}
	}
	c.receivedPacketMx.Unlock()

	if hasMorePackets {
		select {
		case c.notifyReceivedPacket <- struct{}{}:
		default:
		}
	}
	return wasProcessed, nil
}

func (c *Conn) handleOnePacket(rp receivedPacket, datagramPayloadChecksum qlog.DatagramPayloadChecksum) (wasProcessed bool, _ error) {
	// Keep the input reference while parsing coalesced views. A handler may
	// synchronously dispose retained views that share this datagram's storage.
	defer func() {
		rp.buffer.Decrement()
		rp.buffer.MaybeRelease()
	}()
	// Input queued while this candidate was live is rechecked before unpacking.
	if !c.authority.permitsWork() {
		return false, nil
	}
	c.sentPacketHandler.ReceivedBytes(rp.Size(), rp.rcvTime)

	if wire.IsVersionNegotiationPacket(rp.data) {
		return false, c.handleVersionNegotiationPacket(rp)
	}

	var counter uint8
	var lastConnID protocol.ConnectionID
	data := rp.data
	p := rp
	for len(data) > 0 {
		if counter > 0 {
			p = *p.Clone()
			p.data = data

			destConnID, err := wire.ParseConnectionID(p.data, c.srcConnIDLen)
			if err != nil {
				if c.qlogger != nil {
					c.qlogger.RecordEvent(qlog.PacketDropped{
						Raw:                     qlog.RawInfo{Length: len(data)},
						DatagramPayloadChecksum: datagramPayloadChecksum,
						Trigger:                 qlog.PacketDropHeaderParseError,
					})
				}
				c.logger.Debugf("error parsing packet, couldn't parse connection ID: %s", err)
				break
			}
			if destConnID != lastConnID {
				if c.qlogger != nil {
					c.qlogger.RecordEvent(qlog.PacketDropped{
						Header:                  qlog.PacketHeader{DestConnectionID: destConnID},
						Raw:                     qlog.RawInfo{Length: len(data)},
						DatagramPayloadChecksum: datagramPayloadChecksum,
						Trigger:                 qlog.PacketDropUnknownConnectionID,
					})
				}
				c.logger.Debugf("coalesced packet has different destination connection ID: %s, expected %s", destConnID, lastConnID)
				break
			}
		}

		if wire.IsLongHeaderPacket(p.data[0]) {
			hdr, packetData, rest, err := wire.ParsePacket(p.data)
			if err != nil {
				if c.qlogger != nil {
					if err == wire.ErrUnsupportedVersion {
						c.qlogger.RecordEvent(qlog.PacketDropped{
							Header:                  qlog.PacketHeader{Version: hdr.Version},
							Raw:                     qlog.RawInfo{Length: len(data)},
							DatagramPayloadChecksum: datagramPayloadChecksum,
							Trigger:                 qlog.PacketDropUnsupportedVersion,
						})
					} else {
						c.qlogger.RecordEvent(qlog.PacketDropped{
							Raw:                     qlog.RawInfo{Length: len(data)},
							DatagramPayloadChecksum: datagramPayloadChecksum,
							Trigger:                 qlog.PacketDropHeaderParseError,
						})
					}
				}
				c.logger.Debugf("error parsing packet: %s", err)
				break
			}
			lastConnID = hdr.DestConnectionID

			if hdr.Version != c.version {
				if c.qlogger != nil {
					c.qlogger.RecordEvent(qlog.PacketDropped{
						Raw:                     qlog.RawInfo{Length: len(data)},
						DatagramPayloadChecksum: datagramPayloadChecksum,
						Trigger:                 qlog.PacketDropUnexpectedVersion,
					})
				}
				c.logger.Debugf("Dropping packet with version %x. Expected %x.", hdr.Version, c.version)
				break
			}

			p.buffer.Split()
			counter++

			// only log if this actually a coalesced packet
			if c.logger.Debug() && (counter > 1 || len(rest) > 0) {
				c.logger.Debugf("Parsed a coalesced packet. Part %d: %d bytes. Remaining: %d bytes.", counter, len(packetData), len(rest))
			}

			p.data = packetData

			processed, err := c.handleLongHeaderPacket(p, hdr, datagramPayloadChecksum)
			if err != nil {
				return false, err
			}
			if processed {
				wasProcessed = true
			}
			data = rest
		} else {
			p.buffer.Split()
			processed, err := c.handleShortHeaderPacket(p, counter > 0, datagramPayloadChecksum)
			if err != nil {
				return false, err
			}
			if processed {
				wasProcessed = true
			}
			break
		}
	}

	c.blocked = blockModeNone
	return wasProcessed, nil
}

func (c *Conn) handleShortHeaderPacket(
	p receivedPacket,
	isCoalesced bool,
	datagramPayloadChecksum qlog.DatagramPayloadChecksum, // only for logging
) (wasProcessed bool, _ error) {
	var wasQueued bool

	defer func() {
		// Put back the packet buffer if the packet wasn't queued for later decryption.
		if !wasQueued {
			p.buffer.Decrement()
		}
	}()

	destConnID, err := wire.ParseConnectionID(p.data, c.srcConnIDLen)
	if err != nil {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:   qlog.PacketType1RTT,
					PacketNumber: protocol.InvalidPacketNumber,
				},
				Raw:                     qlog.RawInfo{Length: len(p.data)},
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Trigger:                 qlog.PacketDropHeaderParseError,
			})
		}
		return false, nil
	}
	pn, pnLen, keyPhase, data, err := c.unpacker.UnpackShortHeader(p.pathID, p.rcvTime, p.data)
	if err != nil {
		// Stateless reset packets (see RFC 9000, section 10.3):
		// * fill the entire UDP datagram (i.e. they cannot be part of a coalesced packet)
		// * are short header packets (first bit is 0)
		// * have the QUIC bit set (second bit is 1)
		// * are at least 21 bytes long
		if !isCoalesced && len(p.data) >= protocol.MinReceivedStatelessResetSize && p.data[0]&0b11000000 == 0b01000000 {
			token := protocol.StatelessResetToken(p.data[len(p.data)-16:])
			if c.connIDManager.IsActiveStatelessResetToken(token) {
				return false, &StatelessResetError{}
			}
		}
		wasQueued, err = c.handleUnpackError(err, p, qlog.PacketType1RTT, datagramPayloadChecksum)
		return false, err
	}
	if p.pathID == 0 {
		c.largestRcvdAppData = max(c.largestRcvdAppData, pn)
	}
	if c.pathCredit != nil && p.pathID != 0 {
		// Only an authenticated packet can reach this admission.
		c.pathCredit.admitIngress(p.pathID, p.rcvTime)
	}

	if c.logger.Debug() {
		c.logger.Debugf("<- Reading packet %d (%d bytes) for connection %s, 1-RTT", pn, p.Size(), destConnID)
		wire.LogShortHeader(c.logger, destConnID, pn, pnLen, keyPhase)
	}

	if c.receivedPacketHandler.IsPotentiallyDuplicateOnPath(p.pathID, pn) {
		c.logger.Debugf("Dropping (potentially) duplicate packet.")
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:   qlog.PacketType1RTT,
					PacketNumber: pn,
				},
				Raw:                     qlog.RawInfo{Length: int(p.Size())},
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Trigger:                 qlog.PacketDropDuplicate,
			})
		}
		return false, nil
	}

	if admission, err := c.admitReceivedPacket(data, protocol.Encryption1RTT, p.pathID, pn, p.rcvTime); err != nil {
		return false, err
	} else if admission != packetAdmitted {
		var ackCarrier *qlog.PacketHeader
		if admission == packetRefusedAfterACK && c.qlogger != nil {
			ackCarrier = &qlog.PacketHeader{
				PacketType:       qlog.PacketType1RTT,
				PacketNumber:     pn,
				DestConnectionID: destConnID,
			}
		}
		c.recordUnprocessedPacketDrop(p.Size(), datagramPayloadChecksum, ackCarrier)
		return false, nil
	}

	var log func([]qlog.Frame)
	if c.qlogger != nil {
		log = func(frames []qlog.Frame) {
			c.qlogger.RecordEvent(qlog.PacketReceived{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketType1RTT,
					DestConnectionID: destConnID,
					PacketNumber:     pn,
					KeyPhaseBit:      keyPhase,
				},
				Raw: qlog.RawInfo{
					Length:        int(p.Size()),
					PayloadLength: int(p.Size() - wire.ShortHeaderLen(destConnID, pnLen)),
				},
				Path:                    c.pathCredit.qlogIngress(p.pathID),
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Frames:                  frames,
				ECN:                     toQlogECN(p.ecn),
			})
		}
	}
	c.ingressPath = p.pathID
	isNonProbing, pathChallenge, err := c.handleUnpackedShortHeaderPacket(destConnID, pn, data, p.ecn, p.rcvTime, log)
	c.ingressPath = 0
	if err != nil {
		return false, err
	}
	if !c.activeCIDUnavailableDeadline.IsZero() && c.closeErr.Load() != nil {
		return false, nil
	}

	if c.pathCredit != nil && c.pathCredit.hasAdmission() {
		c.pathCredit.receivedTuple(p.pathID, pn, p.transport, p.remoteAddr, p.info, p.Size(), pathChallenge, isNonProbing, monotime.Now())
		return true, nil
	}

	// In RFC 9000, only the client can migrate between paths.
	if c.perspective == protocol.PerspectiveClient {
		return true, nil
	}
	if isNonProbing && (c.largestRcvdNonProbingAppData == protocol.InvalidPacketNumber || pn > c.largestRcvdNonProbingAppData) {
		c.largestRcvdNonProbingAppData = pn
	}
	if c.isActivePathTuple(p.remoteAddr, p.info) {
		if pathChallenge != nil {
			info := p.info
			if !info.addr.IsValid() {
				info = c.activeLocalInfo()
			}
			c.emission.queuePathResponse(pathChallenge.Data, p.remoteAddr, info)
		}
		return true, nil
	}

	var shouldSwitchPath bool
	if c.pathManager == nil {
		c.pathManager = newPathManager(
			c.connIDManager.GetConnIDForPath,
			c.connIDManager.RetireConnIDForPath,
			func() time.Duration { return c.rttStats.PTO(true) },
			c.logger,
		)
	}
	now := monotime.Now()
	destConnID, frames, shouldSwitchPath := c.pathManager.HandlePacket(p.remoteAddr, p.info, now, pn, p.Size(), pathChallenge, isNonProbing)
	candidate := c.pathManager.getPath(p.remoteAddr, p.info)
	// We only switch paths when the validated candidate still owns the
	// highest-numbered admitted non-probing packet, see section 9.3 of RFC 9000.
	if shouldSwitchPath && candidate != nil && candidate.largestNonProbingPN == c.largestRcvdNonProbingAppData {
		if !c.activeCIDUnavailableDeadline.IsZero() && c.checkActiveCIDUnavailableExpiry(monotime.Now()) {
			return false, nil
		}
		hasActiveResponses := c.emission.hasActivePendingPathResponses()
		if displacedLease, ok := c.connIDManager.PromoteConnIDForPath(candidate.id, hasActiveResponses); ok {
			c.syncActiveCIDUnavailableDeadline()
			if hasActiveResponses {
				c.emission.bindActivePendingPathResponses(displacedLease)
			}
			c.pathManager.SwitchToPath(p.remoteAddr, p.info)
			c.resetPathPacketSize(p.rcvTime, monotime.Now())
			c.startMTUDiscovery(p.rcvTime)
			c.pathGeneration++
			c.emission.resetLocalPath(c.pathGeneration, p.rcvTime)
			c.emission.rebindPath(p.remoteAddr, p.info)
			c.emission.reconcileActivePendingPathResponses()
			if pathChallenge != nil {
				c.emission.queuePathResponse(pathChallenge.Data, p.remoteAddr, p.info)
			}
			return true, nil
		}
	}
	if candidate != nil && candidate.validated && pathChallenge != nil {
		// Once a candidate is validated (anti-amplification lifted), route its
		// PATH_RESPONSE through the bounded pinned queue so promoting its tuple
		// in the same batch cannot revoke it via probeEpoch or sender generation reset.
		c.emission.queueCandidatePathResponse(pathChallenge.Data, p.remoteAddr, p.info, candidate.id)
		frames = slices.DeleteFunc(frames, func(f ackhandler.Frame) bool {
			_, ok := f.Frame.(*wire.PathResponseFrame)
			return ok
		})
	}
	if len(frames) > 0 {
		if err := c.emission.serverProbe(destConnID, frames, candidate, p.remoteAddr, p.info, datagramPayloadChecksum, p.rcvTime); err != nil {
			return true, err
		}
	}
	return true, nil
}

func (c *Conn) activeLocalInfo() packetInfo {
	if infoConn, ok := c.conn.(interface{ localPacketInfo() packetInfo }); ok {
		return infoConn.localPacketInfo()
	}
	return packetInfo{}
}

// isActivePathTuple reports whether (remoteAddr, info) matches the connection's
// active path tuple, incorporating receiving local endpoint identity when available.
func (c *Conn) isActivePathTuple(remoteAddr net.Addr, info packetInfo) bool {
	if !addrsEqual(remoteAddr, c.RemoteAddr()) {
		return false
	}
	if !info.addr.IsValid() {
		return true
	}
	if activeInfo := c.activeLocalInfo(); activeInfo.addr.IsValid() {
		return packetInfoEqual(activeInfo, info)
	}
	if localUDP, ok := c.LocalAddr().(*net.UDPAddr); ok && localUDP != nil {
		if localIP, ok := netip.AddrFromSlice(localUDP.IP); ok && !localIP.IsUnspecified() {
			return localIP.Unmap() == info.addr.Unmap()
		}
	}
	return false
}

func (c *Conn) hasActiveDestConnID() bool {
	_, ok := c.activeDestConnID()
	return ok
}

func (c *Conn) checkOldTuplePathResponseCID(resp pinnedPathResponse) pathResponseCIDStatus {
	if c.connIDManager == nil {
		return pathResponseCIDReady
	}
	switch resp.kind {
	case pathResponseCandidate:
		if c.pathManager == nil {
			return pathResponseCIDOmit
		}
		cand := c.pathManager.getPath(resp.addr, resp.info)
		if cand == nil || cand.id != resp.candidateID {
			return pathResponseCIDOmit
		}
		if c.connIDManager.HasConnIDForPath(resp.candidateID) {
			return pathResponseCIDReady
		}
		return pathResponseCIDWithhold
	case pathResponseActive, pathResponseDisplaced:
		if resp.displacedLease != 0 {
			if c.connIDManager.HasDisplacedConnID(resp.displacedLease) {
				return pathResponseCIDReady
			}
			return pathResponseCIDOmit
		}
		if c.connIDManager.usesZeroLengthConnID() {
			return pathResponseCIDReady
		}
		return pathResponseCIDOmit
	default:
		return pathResponseCIDOmit
	}
}

func (c *Conn) acquireOldTuplePathResponseCID(resp pinnedPathResponse) (protocol.ConnectionID, connIDPermit, bool) {
	if c.connIDManager == nil {
		return protocol.ConnectionID{}, connIDPermit{}, true
	}
	switch resp.kind {
	case pathResponseCandidate:
		if c.pathManager == nil {
			return protocol.ConnectionID{}, connIDPermit{}, false
		}
		cand := c.pathManager.getPath(resp.addr, resp.info)
		if cand == nil || cand.id != resp.candidateID {
			return protocol.ConnectionID{}, connIDPermit{}, false
		}
		connID, ok := c.connIDManager.GetConnIDForPath(resp.candidateID)
		return connID, c.connIDManager.permitForPath(resp.candidateID), ok
	case pathResponseActive, pathResponseDisplaced:
		if resp.displacedLease != 0 {
			connID, ok := c.connIDManager.GetDisplacedConnID(resp.displacedLease)
			return connID, c.connIDManager.permitForDisplaced(resp.displacedLease), ok
		}
		return protocol.ConnectionID{}, connIDPermit{}, c.connIDManager.usesZeroLengthConnID()
	default:
		return protocol.ConnectionID{}, connIDPermit{}, false
	}
}

func (c *Conn) releaseDisplacedPathResponseCID(lease displacedCIDID) {
	if c.connIDManager == nil || lease == 0 {
		return
	}
	c.connIDManager.RetireDisplacedConnID(lease)
}

func (c *Conn) handleLongHeaderPacket(p receivedPacket, hdr *wire.Header, datagramPayloadChecksum qlog.DatagramPayloadChecksum) (wasProcessed bool, _ error) {
	var wasQueued bool

	defer func() {
		// Put back the packet buffer if the packet wasn't queued for later decryption.
		if !wasQueued {
			p.buffer.Decrement()
		}
	}()

	if hdr.Type == protocol.PacketTypeRetry {
		return c.handleRetryPacket(hdr, p.data, p.rcvTime), nil
	}

	// The server can change the source connection ID with the first Handshake packet.
	// After this, all packets with a different source connection have to be ignored.
	if c.receivedFirstPacket && hdr.Type == protocol.PacketTypeInitial && hdr.SrcConnectionID != c.handshakeDestConnID {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:   qlog.PacketTypeInitial,
					PacketNumber: protocol.InvalidPacketNumber,
				},
				Raw:                     qlog.RawInfo{Length: int(p.Size())},
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Trigger:                 qlog.PacketDropUnknownConnectionID,
			})
		}
		c.logger.Debugf("Dropping Initial packet (%d bytes) with unexpected source connection ID: %s (expected %s)", p.Size(), hdr.SrcConnectionID, c.handshakeDestConnID)
		return false, nil
	}
	// 0-RTT belongs to path zero and can only be received by a server.
	if hdr.Type == protocol.PacketType0RTT && (c.perspective == protocol.PerspectiveClient || p.pathID != 0) {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:   qlog.PacketType0RTT,
					PacketNumber: protocol.InvalidPacketNumber,
				},
				Raw:                     qlog.RawInfo{Length: int(p.Size())},
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Trigger:                 qlog.PacketDropUnexpectedPacket,
			})
		}
		return false, nil
	}

	packet, err := c.unpacker.UnpackLongHeader(hdr, p.data)
	if err != nil {
		wasQueued, err = c.handleUnpackError(err, p, toQlogPacketType(hdr.Type), datagramPayloadChecksum)
		return false, err
	}

	if c.logger.Debug() {
		c.logger.Debugf("<- Reading packet %d (%d bytes) for connection %s, %s", packet.hdr.PacketNumber, p.Size(), hdr.DestConnectionID, packet.encryptionLevel)
		packet.hdr.Log(c.logger)
	}

	if pn := packet.hdr.PacketNumber; c.receivedPacketHandler.IsPotentiallyDuplicate(pn, packet.encryptionLevel) {
		c.logger.Debugf("Dropping (potentially) duplicate packet.")
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:       toQlogPacketType(packet.hdr.Type),
					DestConnectionID: hdr.DestConnectionID,
					SrcConnectionID:  hdr.SrcConnectionID,
					PacketNumber:     pn,
					Version:          packet.hdr.Version,
				},
				Raw:                     qlog.RawInfo{Length: int(p.Size()), PayloadLength: int(packet.hdr.Length)},
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Trigger:                 qlog.PacketDropDuplicate,
			})
		}
		return false, nil
	}

	if admission, err := c.admitReceivedPacket(packet.data, packet.encryptionLevel, p.pathID, packet.hdr.PacketNumber, p.rcvTime); err != nil {
		return false, err
	} else if admission != packetAdmitted {
		c.recordUnprocessedPacketDrop(p.Size(), datagramPayloadChecksum, nil)
		return false, nil
	}

	if err := c.handleUnpackedLongHeaderPacket(packet, p.ecn, p.rcvTime, datagramPayloadChecksum, p.Size()); err != nil {
		return false, err
	}
	return true, nil
}

func (c *Conn) handleUnpackError(err error, p receivedPacket, pt qlog.PacketType, datagramPayloadChecksum qlog.DatagramPayloadChecksum) (wasQueued bool, _ error) {
	switch err {
	case handshake.ErrKeysDropped:
		if c.qlogger != nil {
			connID, _ := wire.ParseConnectionID(p.data, c.srcConnIDLen)
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:       pt,
					DestConnectionID: connID,
					PacketNumber:     protocol.InvalidPacketNumber,
				},
				Raw:                     qlog.RawInfo{Length: int(p.Size())},
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Trigger:                 qlog.PacketDropKeyUnavailable,
			})
		}
		c.logger.Debugf("Dropping %s packet (%d bytes) because we already dropped the keys.", pt, p.Size())
		return false, nil
	case handshake.ErrKeysNotYetAvailable:
		// Sealer for this encryption level not yet available.
		// Try again later.
		return c.tryQueueingUndecryptablePacket(p, pt, datagramPayloadChecksum), nil
	case wire.ErrInvalidReservedBits:
		return false, &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: err.Error(),
		}
	case handshake.ErrDecryptionFailed:
		// This might be a packet injected by an attacker. Drop it.
		if c.qlogger != nil {
			connID, _ := wire.ParseConnectionID(p.data, c.srcConnIDLen)
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:       pt,
					DestConnectionID: connID,
					PacketNumber:     protocol.InvalidPacketNumber,
				},
				Raw:                     qlog.RawInfo{Length: int(p.Size())},
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Trigger:                 qlog.PacketDropPayloadDecryptError,
			})
		}
		c.logger.Debugf("Dropping %s packet (%d bytes) that could not be unpacked. Error: %s", pt, p.Size(), err)
		return false, nil
	default:
		if _, ok := errors.AsType[*headerParseError](err); ok {
			// This might be a packet injected by an attacker. Drop it.
			if c.qlogger != nil {
				connID, _ := wire.ParseConnectionID(p.data, c.srcConnIDLen)
				c.qlogger.RecordEvent(qlog.PacketDropped{
					Header: qlog.PacketHeader{
						PacketType:       pt,
						DestConnectionID: connID,
						PacketNumber:     protocol.InvalidPacketNumber,
					},
					Raw:                     qlog.RawInfo{Length: int(p.Size())},
					DatagramPayloadChecksum: datagramPayloadChecksum,
					Trigger:                 qlog.PacketDropHeaderParseError,
				})
			}
			c.logger.Debugf("Dropping %s packet (%d bytes) for which we couldn't unpack the header. Error: %s", pt, p.Size(), err)
			return false, nil
		}
		// This is an error returned by the AEAD (other than ErrDecryptionFailed).
		// For example, a PROTOCOL_VIOLATION due to key updates.
		return false, err
	}
}

func (c *Conn) handleRetryPacket(hdr *wire.Header, data []byte, rcvTime monotime.Time) bool /* was this a valid Retry */ {
	if c.perspective == protocol.PerspectiveServer {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketTypeRetry,
					SrcConnectionID:  hdr.SrcConnectionID,
					DestConnectionID: hdr.DestConnectionID,
					Version:          hdr.Version,
				},
				Raw:     qlog.RawInfo{Length: len(data)},
				Trigger: qlog.PacketDropUnexpectedPacket,
			})
		}
		c.logger.Debugf("Ignoring Retry.")
		return false
	}
	if c.receivedFirstPacket {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketTypeRetry,
					SrcConnectionID:  hdr.SrcConnectionID,
					DestConnectionID: hdr.DestConnectionID,
					Version:          hdr.Version,
				},
				Raw:     qlog.RawInfo{Length: len(data)},
				Trigger: qlog.PacketDropUnexpectedPacket,
			})
		}
		c.logger.Debugf("Ignoring Retry, since we already received a packet.")
		return false
	}
	destConnID := c.connIDManager.Get()
	if hdr.SrcConnectionID == destConnID {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketTypeRetry,
					SrcConnectionID:  hdr.SrcConnectionID,
					DestConnectionID: hdr.DestConnectionID,
					Version:          hdr.Version,
				},
				Raw:     qlog.RawInfo{Length: len(data)},
				Trigger: qlog.PacketDropUnexpectedPacket,
			})
		}
		c.logger.Debugf("Ignoring Retry, since the server didn't change the Source Connection ID.")
		return false
	}
	// If a token is already set, this means that we already received a Retry from the server.
	// Ignore this Retry packet.
	if c.receivedRetry {
		c.logger.Debugf("Ignoring Retry, since a Retry was already received.")
		return false
	}

	tag := handshake.GetRetryIntegrityTag(data[:len(data)-16], destConnID, hdr.Version)
	if !bytes.Equal(data[len(data)-16:], tag[:]) {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketTypeRetry,
					SrcConnectionID:  hdr.SrcConnectionID,
					DestConnectionID: hdr.DestConnectionID,
					Version:          hdr.Version,
				},
				Raw:     qlog.RawInfo{Length: len(data)},
				Trigger: qlog.PacketDropPayloadDecryptError,
			})
		}
		c.logger.Debugf("Ignoring spoofed Retry. Integrity Tag doesn't match.")
		return false
	}

	newDestConnID := hdr.SrcConnectionID
	c.receivedRetry = true
	c.emission.resetLocal()
	c.sentPacketHandler.ResetForRetry(rcvTime)
	c.handshakeTimeouts = 0 // a new handshake attempt
	c.handshakeDestConnID = newDestConnID
	c.retrySrcConnID = &newDestConnID
	c.cryptoStreamHandler.ChangeConnectionID(newDestConnID)
	c.emission.setToken(hdr.Token)
	c.connIDManager.ChangeInitialConnID(newDestConnID)

	if c.logger.Debug() {
		c.logger.Debugf("<- Received Retry:")
		(&wire.ExtendedHeader{Header: *hdr}).Log(c.logger)
		c.logger.Debugf("Switching destination connection ID to: %s", hdr.SrcConnectionID)
	}
	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.PacketReceived{
			Header: qlog.PacketHeader{
				PacketType:       qlog.PacketTypeRetry,
				DestConnectionID: hdr.DestConnectionID,
				SrcConnectionID:  newDestConnID,
				Version:          hdr.Version,
				Token:            &qlog.Token{Raw: hdr.Token},
			},
			Raw: qlog.RawInfo{Length: len(data)},
		})
	}

	c.scheduleSending()
	return true
}

func (c *Conn) handleVersionNegotiationPacket(p receivedPacket) error {
	if c.perspective == protocol.PerspectiveServer || // servers never receive version negotiation packets
		c.receivedFirstPacket || c.versionNegotiated || // ignore delayed / duplicated version negotiation packets
		// RFC 9000, section 6.2: a successfully processed Retry also ends version negotiation.
		// receivedRetry is set only for a valid Retry; receivedFirstPacket is not set by it.
		c.receivedRetry {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header:  qlog.PacketHeader{PacketType: qlog.PacketTypeVersionNegotiation},
				Raw:     qlog.RawInfo{Length: int(p.Size())},
				Trigger: qlog.PacketDropUnexpectedPacket,
			})
		}
		return nil
	}

	dest, src, supportedVersions, err := wire.ParseVersionNegotiationPacket(p.data)
	if err != nil {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header:  qlog.PacketHeader{PacketType: qlog.PacketTypeVersionNegotiation},
				Raw:     qlog.RawInfo{Length: int(p.Size())},
				Trigger: qlog.PacketDropHeaderParseError,
			})
		}
		c.logger.Debugf("Error parsing Version Negotiation packet: %s", err)
		return nil
	}

	// RFC 9000, section 17.2.1: Version Negotiation must echo both connection IDs
	// from the client's Initial before its unauthenticated version list is used.
	if !bytes.Equal(src, c.origDestConnID.Bytes()) || !bytes.Equal(dest, c.initialSrcConnID.Bytes()) {
		if c.qlogger != nil {
			trigger := qlog.PacketDropUnexpectedSourceConnectionID
			if bytes.Equal(src, c.origDestConnID.Bytes()) {
				trigger = qlog.PacketDropUnknownConnectionID
			}
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header:  qlog.PacketHeader{PacketType: qlog.PacketTypeVersionNegotiation},
				Raw:     qlog.RawInfo{Length: int(p.Size())},
				Trigger: trigger,
			})
		}
		return nil
	}

	if slices.Contains(supportedVersions, c.version) {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header:  qlog.PacketHeader{PacketType: qlog.PacketTypeVersionNegotiation},
				Raw:     qlog.RawInfo{Length: int(p.Size())},
				Trigger: qlog.PacketDropUnexpectedVersion,
			})
		}
		// The Version Negotiation packet contains the version that we offered.
		// This might be a packet sent by an attacker, or it was corrupted.
		return nil
	}

	c.logger.Infof("Received a Version Negotiation packet. Supported Versions: %s", supportedVersions)
	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.VersionNegotiationReceived{
			Header: qlog.PacketHeaderVersionNegotiation{
				DestConnectionID: dest,
				SrcConnectionID:  src,
			},
			SupportedVersions: supportedVersions,
		})
	}
	newVersion, ok := protocol.ChooseSupportedVersion(c.config.Versions, supportedVersions)
	if !ok {
		c.destroyImpl(&VersionNegotiationError{
			Ours:   c.config.Versions,
			Theirs: supportedVersions,
		})
		c.logger.Infof("No compatible QUIC version found.")
		return nil
	}
	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.VersionInformation{
			ChosenVersion:  newVersion,
			ClientVersions: c.config.Versions,
			ServerVersions: supportedVersions,
		})
	}

	c.logger.Infof("Switching to QUIC version %s.", newVersion)
	nextPN, _ := c.sentPacketHandler.PeekPacketNumber(protocol.EncryptionInitial)
	recreateErr := &errCloseForRecreating{
		nextPacketNumber: nextPN,
		nextVersion:      newVersion,
		// Only lowerUnsetInitialPacketSize takes the size below its configured start.
		initialPacketSizeLowered: c.effectiveInitialPacketSize < c.config.initialPacketSize(),
	}
	c.recreateErr = recreateErr
	return recreateErr
}

func (c *Conn) handleUnpackedLongHeaderPacket(
	packet *unpackedPacket,
	ecn protocol.ECN,
	rcvTime monotime.Time,
	datagramPayloadChecksum qlog.DatagramPayloadChecksum, // only for logging
	packetSize protocol.ByteCount, // only for logging
) error {
	if !c.receivedFirstPacket {
		c.receivedFirstPacket = true
		if !c.versionNegotiated && c.qlogger != nil {
			var clientVersions, serverVersions []Version
			switch c.perspective {
			case protocol.PerspectiveClient:
				clientVersions = c.config.Versions
			case protocol.PerspectiveServer:
				serverVersions = c.config.Versions
			}
			c.qlogger.RecordEvent(qlog.VersionInformation{
				ChosenVersion:  c.version,
				ClientVersions: clientVersions,
				ServerVersions: serverVersions,
			})
		}
		// The server can change the source connection ID with the first Handshake packet.
		if c.perspective == protocol.PerspectiveClient && packet.hdr.SrcConnectionID != c.handshakeDestConnID {
			cid := packet.hdr.SrcConnectionID
			c.logger.Debugf("Received first packet. Switching destination connection ID to: %s", cid)
			c.handshakeDestConnID = cid
			c.connIDManager.ChangeInitialConnID(cid)
		}
		// We create the connection as soon as we receive the first packet from the client.
		// We do that before authenticating the packet.
		// That means that if the source connection ID was corrupted,
		// we might have created a connection with an incorrect source connection ID.
		// Once we authenticate the first packet, we need to update it.
		if c.perspective == protocol.PerspectiveServer {
			if packet.hdr.SrcConnectionID != c.handshakeDestConnID {
				c.handshakeDestConnID = packet.hdr.SrcConnectionID
				c.connIDManager.ChangeInitialConnID(packet.hdr.SrcConnectionID)
			}
			if c.qlogger != nil {
				var srcAddr, destAddr *net.UDPAddr
				if addr, ok := c.conn.LocalAddr().(*net.UDPAddr); ok {
					srcAddr = addr
				}
				if addr, ok := c.conn.RemoteAddr().(*net.UDPAddr); ok {
					destAddr = addr
				}
				c.qlogger.RecordEvent(startedConnectionEvent(srcAddr, destAddr))
			}
		}
	}

	if c.perspective == protocol.PerspectiveServer && packet.encryptionLevel == protocol.EncryptionHandshake &&
		!c.droppedInitialKeys {
		// On the server side, Initial keys are dropped as soon as the first Handshake packet is received.
		// See Section 4.9.1 of RFC 9001.
		c.dropEncryptionLevel(protocol.EncryptionInitial, rcvTime)
	}

	c.recordReceiveActivity(rcvTime)

	if packet.hdr.Type == protocol.PacketType0RTT {
		c.largestRcvdAppData = max(c.largestRcvdAppData, packet.hdr.PacketNumber)
	}

	var log func([]qlog.Frame)
	if c.qlogger != nil {
		log = func(frames []qlog.Frame) {
			var token *qlog.Token
			if len(packet.hdr.Token) > 0 {
				token = &qlog.Token{Raw: packet.hdr.Token}
			}
			c.qlogger.RecordEvent(qlog.PacketReceived{
				Header: qlog.PacketHeader{
					PacketType:       toQlogPacketType(packet.hdr.Type),
					DestConnectionID: packet.hdr.DestConnectionID,
					SrcConnectionID:  packet.hdr.SrcConnectionID,
					PacketNumber:     packet.hdr.PacketNumber,
					Version:          packet.hdr.Version,
					Token:            token,
				},
				Raw: qlog.RawInfo{
					Length:        int(packetSize),
					PayloadLength: int(packet.hdr.Length),
				},
				Path:                    c.pathCredit.qlogIngress(0),
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Frames:                  frames,
				ECN:                     toQlogECN(ecn),
			})
		}
	}
	isAckEliciting, _, _, err := c.handleFrames(packet.data, packet.hdr.DestConnectionID, packet.encryptionLevel, log, rcvTime)
	if err != nil {
		return err
	}
	c.sentPacketHandler.ReceivedPacket(packet.encryptionLevel, rcvTime)
	return c.receivedPacketHandler.ReceivedPacket(packet.hdr.PacketNumber, ecn, packet.encryptionLevel, rcvTime, isAckEliciting)
}

func (c *Conn) handleUnpackedShortHeaderPacket(
	destConnID protocol.ConnectionID,
	pn protocol.PacketNumber,
	data []byte,
	ecn protocol.ECN,
	rcvTime monotime.Time,
	log func([]qlog.Frame),
) (isNonProbing bool, pathChallenge *wire.PathChallengeFrame, _ error) {
	c.recordReceiveActivity(rcvTime)

	isAckEliciting, isNonProbing, pathChallenge, err := c.handleFrames(data, destConnID, protocol.Encryption1RTT, log, rcvTime)
	if err != nil {
		return false, nil, err
	}
	if !c.activeCIDUnavailableDeadline.IsZero() && c.closeErr.Load() != nil {
		return false, nil, nil
	}
	c.sentPacketHandler.ReceivedPacket(protocol.Encryption1RTT, rcvTime)
	if err := c.receivedPacketHandler.ReceivedPacketOnPath(c.ingressPath, pn, ecn, rcvTime, isAckEliciting); err != nil {
		return false, nil, err
	}
	return isNonProbing, pathChallenge, nil
}

// handleFrames parses the frames, one after the other, and handles them.
// It returns the last PATH_CHALLENGE frame contained in the packet, if any.
func (c *Conn) handleFrames(
	data []byte,
	destConnID protocol.ConnectionID,
	encLevel protocol.EncryptionLevel,
	log func([]qlog.Frame),
	rcvTime monotime.Time,
) (isAckEliciting, isNonProbing bool, pathChallenge *wire.PathChallengeFrame, _ error) {
	// Only used for tracing.
	// If we're not tracing, this slice will always remain empty.
	var frames []qlog.Frame
	if log != nil {
		frames = make([]qlog.Frame, 0, 4)
	}
	handshakeWasComplete := c.handshakeComplete
	var handleErr error
	var skipHandling bool

	for len(data) > 0 {
		frameType, l, err := c.frameParser.ParseType(data, encLevel)
		if err != nil {
			// The frame parser skips over PADDING frames, and returns an io.EOF if the PADDING
			// frames were the last frames in this packet.
			if err == io.EOF || isRunnerShutdownError(handleErr) {
				break
			}
			return false, false, nil, err
		}
		data = data[l:]

		if ackhandler.IsFrameTypeAckEliciting(frameType) {
			isAckEliciting = true
		}
		if !wire.IsProbingFrameType(frameType) {
			isNonProbing = true
		}

		// We're inlining common cases, to avoid using interfaces
		// Fast path: STREAM, DATAGRAM and ACK
		if frameType.IsStreamFrameType() {
			streamFrame, l, err := c.frameParser.ParseStreamFrame(frameType, data, c.version)
			if err != nil {
				if isRunnerShutdownError(handleErr) {
					break
				}
				return false, false, nil, err
			}
			data = data[l:]

			if log != nil {
				frames = append(frames, toQlogFrame(streamFrame))
			}
			// an error occurred handling a previous frame, don't handle the current frame
			if skipHandling {
				streamFrame.PutBack()
				continue
			}
			wire.LogFrame(c.logger, streamFrame, false)
			handleErr = c.streamsMap.HandleStreamFrame(streamFrame, rcvTime)
		} else if frameType.IsAckFrameType() {
			ackFrame, l, err := c.frameParser.ParseAckFrame(frameType, data, encLevel, c.version)
			if err != nil {
				if isRunnerShutdownError(handleErr) {
					break
				}
				return false, false, nil, err
			}
			data = data[l:]
			if log != nil {
				frames = append(frames, toQlogFrame(ackFrame))
			}
			// an error occurred handling a previous frame, don't handle the current frame
			if skipHandling {
				continue
			}
			wire.LogFrame(c.logger, ackFrame, false)
			handleErr = c.handleAckFrame(ackFrame, encLevel, rcvTime)
		} else if frameType.IsDatagramFrameType() {
			datagramFrame, l, err := c.frameParser.ParseDatagramFrame(frameType, data, c.version)
			if err != nil {
				if isRunnerShutdownError(handleErr) {
					break
				}
				return false, false, nil, err
			}
			data = data[l:]

			if log != nil {
				frames = append(frames, toQlogFrame(datagramFrame))
			}
			// an error occurred handling a previous frame, don't handle the current frame
			if skipHandling {
				continue
			}
			wire.LogFrame(c.logger, datagramFrame, false)
			handleErr = c.handleDatagramFrame(datagramFrame)
		} else {
			frame, l, err := c.frameParser.ParseLessCommonFrame(frameType, data, c.version)
			if err != nil {
				if isRunnerShutdownError(handleErr) {
					break
				}
				return false, false, nil, err
			}
			data = data[l:]

			if log != nil {
				frames = append(frames, toQlogFrame(frame))
			}
			// an error occurred handling a previous frame, don't handle the current frame
			if skipHandling {
				continue
			}
			pc, err := c.handleFrame(frame, encLevel, destConnID, rcvTime)
			if pc != nil {
				pathChallenge = pc
			}
			handleErr = err
			if handleErr == nil && !c.activeCIDUnavailableDeadline.IsZero() && c.closeErr.Load() != nil {
				skipHandling = true
				if log == nil {
					return false, false, nil, nil
				}
			}
		}

		if handleErr != nil {
			// if we're logging, we need to keep parsing (but not handling) all frames
			skipHandling = true
			if log == nil {
				return false, false, nil, handleErr
			}
		}
	}

	if log != nil {
		log(frames)
		if handleErr != nil {
			return false, false, nil, handleErr
		}
	}

	// Handle completion of the handshake after processing all the frames.
	// This ensures that we correctly handle the following case on the server side:
	// We receive a Handshake packet that contains the CRYPTO frame that allows us to complete the handshake,
	// and an ACK serialized after that CRYPTO frame. In this case, we still want to process the ACK frame.
	if !handshakeWasComplete && c.handshakeComplete {
		if err := c.handleHandshakeComplete(rcvTime); err != nil {
			return false, false, nil, err
		}
	}
	return
}

func (c *Conn) handleFrame(
	f wire.Frame,
	encLevel protocol.EncryptionLevel,
	destConnID protocol.ConnectionID,
	rcvTime monotime.Time,
) (pathChallenge *wire.PathChallengeFrame, _ error) {
	var err error
	wire.LogFrame(c.logger, f, false)
	switch frame := f.(type) {
	case *wire.CryptoFrame:
		err = c.handleCryptoFrame(frame, encLevel, rcvTime)
	case *wire.ConnectionCloseFrame:
		err = c.handleConnectionCloseFrame(frame)
	case *wire.ResetStreamFrame:
		err = c.streamsMap.HandleResetStreamFrame(frame, rcvTime)
	case *wire.MaxDataFrame:
		c.connFlowController.UpdateSendWindow(frame.MaximumData)
	case *wire.MaxStreamDataFrame:
		err = c.streamsMap.HandleMaxStreamDataFrame(frame)
	case *wire.MaxStreamsFrame:
		c.streamsMap.HandleMaxStreamsFrame(frame)
	case *wire.DataBlockedFrame:
	case *wire.StreamDataBlockedFrame:
		err = c.streamsMap.HandleStreamDataBlockedFrame(frame)
	case *wire.StreamsBlockedFrame:
	case *wire.StopSendingFrame:
		err = c.streamsMap.HandleStopSendingFrame(frame)
	case *wire.PingFrame:
	case *wire.AckFrequencyFrame:
		err = c.receivedPacketHandler.HandleAckFrequency(frame)
	case *wire.ImmediateAckFrame:
		c.receivedPacketHandler.QueueImmediateAck()
	case *wire.PathChallengeFrame:
		c.handlePathChallengeFrame(frame)
		pathChallenge = frame
	case *wire.PathResponseFrame:
		err = c.handlePathResponseFrame(frame)
	case *wire.NewTokenFrame:
		err = c.handleNewTokenFrame(frame)
	case *wire.NewConnectionIDFrame:
		if c.pathCredit == nil {
			if !c.activeCIDUnavailableDeadline.IsZero() && c.checkActiveCIDUnavailableExpiry(monotime.Now()) {
				return nil, nil
			}
			err = c.connIDManager.Add(frame)
			if err == nil {
				c.syncActiveCIDUnavailableDeadline()
			}
		} else {
			err = c.pathCredit.receiveCID(&wire.PathNewConnectionIDFrame{PathID: 0, SequenceNumber: frame.SequenceNumber, RetirePriorTo: frame.RetirePriorTo, ConnectionID: frame.ConnectionID, StatelessResetToken: frame.StatelessResetToken}, rcvTime)
		}
	case *wire.RetireConnectionIDFrame:
		if c.pathCredit == nil {
			err = c.connIDGenerator.Retire(frame.SequenceNumber, destConnID, rcvTime.Add(3*c.observedRTT().PTO(false)))
		} else {
			err = c.pathCredit.retireCID(&wire.PathRetireConnectionIDFrame{PathID: 0, SequenceNumber: frame.SequenceNumber}, destConnID, rcvTime)
		}
	case *wire.PathRetireConnectionIDFrame:
		if c.pathCredit != nil {
			err = c.pathCredit.retireCID(frame, destConnID, rcvTime)
		}
	case *wire.PathAbandonFrame:
		if c.pathCredit != nil {
			err = c.pathCredit.abandon(frame.PathID, rcvTime)
		}
	case *wire.PathCIDsBlockedFrame:
		if c.pathCredit != nil {
			err = c.pathCredit.cidsBlocked(frame)
		}
	case *wire.PathNewConnectionIDFrame:
		if c.pathCredit != nil {
			err = c.pathCredit.receiveCID(frame, rcvTime)
		}
	case *wire.PathStatusFrame:
		if c.pathCredit != nil {
			err = c.pathCredit.peerStatus(frame)
		}
	case *wire.MaxPathIDFrame:
		if c.pathCredit != nil {
			c.pathCredit.peerMax = max(c.pathCredit.peerMax, frame.MaximumPathID)
			err = c.pathCredit.issueWindow()
		}
	case *wire.PathsBlockedFrame:
		if c.pathCredit != nil {
			err = c.pathCredit.issueWindow()
		}
	case *wire.HandshakeDoneFrame:
		err = c.handleHandshakeDoneFrame(rcvTime)
	default:
		err = fmt.Errorf("unexpected frame type: %s", reflect.ValueOf(&frame).Elem().Type().Name())
	}
	return pathChallenge, err
}

// handlePacket is called by the server with a new packet
func (c *Conn) handlePacket(p receivedPacket) {
	c.receivedPacketMx.Lock()
	if c.receivedPacketsClosed {
		c.receivedPacketMx.Unlock()
		p.buffer.Release()
		return
	}
	// Discard packets once the queue is full: protocol.MaxConnUnprocessedPackets
	// until the handshake is confirmed, protocol.MaxConnUnprocessedPacketsConfirmed
	// after. The entries beyond protocol.MaxConnUnprocessedPackets take only
	// packets that fit a buffer selected by the endpoint ceiling, bounding queued memory
	// whatever buffer the reader delivered in. With DATAGRAM support, every
	// admission also requires room for the backlog plus the payloads still
	// awaiting ReceiveDatagram in the received-DATAGRAM queue: the run
	// loop acknowledges the backlog as it processes it, so a payload that
	// queue then discards is a loss the peer never sees (#855).
	queued := c.receivedPackets.Len()
	extended := queued >= protocol.MaxConnUnprocessedPackets
	if (extended && (!c.receivedPacketsConfirmed ||
		queued >= protocol.MaxConnUnprocessedPacketsConfirmed ||
		protocol.ByteCount(len(p.data)) > c.packetCeiling.size())) ||
		(c.config.EnableDatagrams && queued+c.datagramQueue.receiveQueueLen() >= maxDatagramRcvQueueLen) {
		c.unprocessedPacketDropped(p)
		c.receivedPacketMx.Unlock()
		p.buffer.Release()
		return
	}
	if extended {
		p = inPacketSizedBuffer(p, c.packetCeiling)
	}
	c.receivedPackets.PushBack(p)
	c.receivedPacketMx.Unlock()

	select {
	case c.notifyReceivedPacket <- struct{}{}:
	default:
	}
}

// inPacketSizedBuffer returns p held in a buffer selected by the endpoint
// ceiling, copying it out of a larger one, such as the 64 KiB buffer a managed
// reader without coalescing delivers each datagram in. A read slot, one byte
// larger, is kept as delivered: copying it would add a per-datagram copy to
// the opted-in read path (#857). The caller has checked that p fits.
func inPacketSizedBuffer(p receivedPacket, ceiling packetCeiling) receivedPacket {
	old := p.buffer
	if cap(old.Data) == protocol.MaxPacketBufferSize || cap(old.Data) == readSlotBufferSize ||
		(ceiling.size() > protocol.MaxPacketBufferSize && (cap(old.Data) == jumboPacketBufferSize || cap(old.Data) == jumboReadSlotBufferSize)) {
		return p
	}
	buf := getPacketBufferForCeiling(ceiling)
	buf.Data = append(buf.Data, p.data...)
	p.buffer = buf
	p.data = buf.Data
	old.Decrement()
	old.MaybeRelease()
	return p
}

// unprocessedPacketDropped counts and records the drop of a packet that could
// not enter the unprocessed-packet queue. The caller holds receivedPacketMx.
func (c *Conn) unprocessedPacketDropped(p receivedPacket) {
	var checksum qlog.DatagramPayloadChecksum
	if c.qlogger != nil && wire.IsLongHeaderPacket(p.data[0]) {
		checksum = qlog.CalculateDatagramPayloadChecksum(p.data)
	}
	c.recordUnprocessedPacketDrop(p.Size(), checksum, nil)
}

// recordUnprocessedPacketDrop also serves authenticated admission. Its checksum
// must be captured before unpacking changes or slices the UDP datagram buffer.
func (c *Conn) recordUnprocessedPacketDrop(size protocol.ByteCount, datagramPayloadChecksum qlog.DatagramPayloadChecksum, ackCarrier *qlog.PacketHeader) {
	c.unprocessedPacketDrops.Add(1)
	if c.qlogger == nil {
		return
	}
	event := qlog.PacketDropped{
		Raw:                     qlog.RawInfo{Length: int(size)},
		DatagramPayloadChecksum: datagramPayloadChecksum,
		Trigger:                 qlog.PacketDropDOSPrevention,
	}
	if ackCarrier != nil {
		event.Header = *ackCarrier
		event.RecoveryACKProcessed = true
	}
	c.qlogger.RecordEvent(event)
}

// closePacketAdmission seals and drains ordinary input. Only the run goroutine,
// or the exclusive owner of a connection that has never run, may call it.
// It does not perform socket, routing or protocol teardown.
func (c *Conn) closePacketAdmission() {
	c.receivedPacketMx.Lock()
	defer c.receivedPacketMx.Unlock()
	c.receivedPacketsClosed = true
	for !c.receivedPackets.Empty() {
		p := c.receivedPackets.PopFront()
		p.buffer.Decrement()
		p.buffer.MaybeRelease()
	}
}

// releaseUndecryptablePackets disposes counted views, including distinct views
// sharing storage with each other or with an active parsing hold.
func releaseUndecryptablePackets(packets []receivedPacketWithChecksum) {
	for _, p := range packets {
		p.buffer.Decrement()
		p.buffer.MaybeRelease()
	}
}

func (c *Conn) handleConnectionCloseFrame(frame *wire.ConnectionCloseFrame) error {
	if frame.IsApplicationError {
		return &qerr.ApplicationError{
			Remote:       true,
			ErrorCode:    qerr.ApplicationErrorCode(frame.ErrorCode),
			ErrorMessage: frame.ReasonPhrase,
		}
	}
	return &qerr.TransportError{
		Remote:       true,
		ErrorCode:    qerr.TransportErrorCode(frame.ErrorCode),
		FrameType:    frame.FrameType,
		ErrorMessage: frame.ReasonPhrase,
	}
}

func (c *Conn) handleCryptoFrame(frame *wire.CryptoFrame, encLevel protocol.EncryptionLevel, rcvTime monotime.Time) error {
	if err := c.cryptoStreamManager.HandleCryptoFrame(frame, encLevel); err != nil {
		return err
	}
	for {
		data := c.cryptoStreamManager.GetCryptoData(encLevel)
		if data == nil {
			break
		}
		if err := c.cryptoStreamHandler.HandleMessage(data, encLevel); err != nil {
			return err
		}
	}
	return c.handleHandshakeEvents(rcvTime)
}

func (c *Conn) handleHandshakeEvents(now monotime.Time) error {
	for {
		ev := c.cryptoStreamHandler.NextEvent()
		var err error
		switch ev.Kind {
		case handshake.EventNoEvent:
			return nil
		case handshake.EventHandshakeComplete:
			// Don't call handleHandshakeComplete yet.
			// It's advantageous to process ACK frames that might be serialized after the CRYPTO frame first.
			c.handshakeComplete = true
		case handshake.EventReceivedTransportParameters:
			err = c.handleTransportParameters(ev.TransportParameters)
		case handshake.EventRestoredTransportParameters:
			c.restoreTransportParameters(ev.TransportParameters)
			close(c.earlyConnReadyChan)
		case handshake.EventReceived0RTTReadKeys,
			handshake.EventReceivedHandshakeReadKeys,
			handshake.EventReceived1RTTReadKeys:
			//nolint:exhaustive // only Handshake and 1-RTT require finishing the previous CRYPTO stream
			switch ev.Kind {
			case handshake.EventReceivedHandshakeReadKeys:
				err = c.cryptoStreamManager.Finish(protocol.EncryptionInitial)
			case handshake.EventReceived1RTTReadKeys:
				err = c.cryptoStreamManager.Finish(protocol.EncryptionHandshake)
			}
			// queue all previously undecryptable packets
			c.undecryptablePacketsToProcess = append(c.undecryptablePacketsToProcess, c.undecryptablePackets...)
			c.undecryptablePackets = nil
		case handshake.EventDiscard0RTTKeys:
			c.dropEncryptionLevel(protocol.Encryption0RTT, now)
		case handshake.EventWriteInitialData:
			err = c.cryptoStreamManager.Write(protocol.EncryptionInitial, ev.Data)
		case handshake.EventWriteHandshakeData:
			err = c.cryptoStreamManager.Write(protocol.EncryptionHandshake, ev.Data)
		}
		if err != nil {
			return err
		}
	}
}

func (c *Conn) handlePathChallengeFrame(f *wire.PathChallengeFrame) {
	// The registry answers on the challenge's own path and tuple.
	if c.perspective == protocol.PerspectiveClient && (c.pathCredit == nil || !c.pathCredit.hasAdmission()) {
		c.queueControlFrame(&wire.PathResponseFrame{Data: f.Data})
	}
}

func (c *Conn) handlePathResponseFrame(f *wire.PathResponseFrame) error {
	if c.pathCredit != nil && c.pathCredit.hasAdmission() {
		c.pathCredit.pathResponse(f, c.ingressPath, monotime.Now())
		return nil
	}
	switch c.perspective {
	case protocol.PerspectiveClient:
		return c.handlePathResponseFrameClient(f)
	case protocol.PerspectiveServer:
		return c.handlePathResponseFrameServer(f)
	default:
		panic("unreachable")
	}
}

func (c *Conn) handlePathResponseFrameClient(f *wire.PathResponseFrame) error {
	pm := c.pathManagerOutgoing.Load()
	if pm == nil {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "unexpected PATH_RESPONSE frame",
		}
	}
	pm.HandlePathResponseFrame(f)
	return nil
}

func (c *Conn) handlePathResponseFrameServer(f *wire.PathResponseFrame) error {
	if c.pathManager == nil {
		// since we didn't send PATH_CHALLENGEs yet, we don't expect PATH_RESPONSEs
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "unexpected PATH_RESPONSE frame",
		}
	}
	c.pathManager.HandlePathResponseFrame(f, monotime.Now())
	return nil
}

func (c *Conn) handleNewTokenFrame(frame *wire.NewTokenFrame) error {
	if c.perspective == protocol.PerspectiveServer {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "received NEW_TOKEN frame from the client",
		}
	}
	if c.config.TokenStore != nil {
		c.config.TokenStore.Put(c.tokenStoreKey, &ClientToken{data: frame.Token, rtt: c.observedRTT().SmoothedRTT()})
	}
	return nil
}

func (c *Conn) handleHandshakeDoneFrame(rcvTime monotime.Time) error {
	if c.perspective == protocol.PerspectiveServer {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "received a HANDSHAKE_DONE frame",
		}
	}
	if !c.handshakeConfirmed {
		return c.handleHandshakeConfirmed(rcvTime)
	}
	return nil
}

// pathAckReceiver takes the carrier path, which only a multipath connection knows.
type pathAckReceiver interface {
	ReceivedPathAck(*wire.AckFrame, protocol.EncryptionLevel, monotime.Time, protocol.PathID) (protocol.ApplicationKeyReceipt, error)
}

func (c *Conn) handleAckFrame(frame *wire.AckFrame, encLevel protocol.EncryptionLevel, rcvTime monotime.Time) error {
	_, err := c.processAckFrame(frame, encLevel, rcvTime)
	return err
}

// processAckFrame reports whether the ACK newly acknowledges a tracked 1-RTT
// packet or supplies the first peer confirmation of an ACK report.
func (c *Conn) processAckFrame(frame *wire.AckFrame, encLevel protocol.EncryptionLevel, rcvTime monotime.Time) (bool, error) {
	var acked1RTTPacket protocol.ApplicationKeyReceipt
	var err error
	finder := c.mtuDiscoverer
	var previousMTU protocol.ByteCount
	if finder != nil {
		previousMTU = finder.CurrentSize()
	}
	if h, ok := c.sentPacketHandler.(pathAckReceiver); ok && c.pathCredit != nil {
		// A BBR path context trains its RTT and delivery rate only from an ACK
		// its own path carried.
		acked1RTTPacket, err = h.ReceivedPathAck(frame, encLevel, rcvTime, c.ingressPath)
	} else {
		acked1RTTPacket, err = c.sentPacketHandler.ReceivedAck(frame, encLevel, rcvTime)
	}
	if err != nil {
		return false, err
	}
	var confirmedReport bool
	if c.config.ackFrequency.enabled && encLevel == protocol.Encryption1RTT && !frame.HasPathID {
		confirmedReport = c.receivedPacketHandler.AcknowledgeAckSubmission(frame, rcvTime)
	}
	if c.pathCredit != nil {
		c.pathCredit.notePMTU()
		c.pathCredit.noteAck(frame, rcvTime)
	}
	if !acked1RTTPacket.Valid {
		return confirmedReport, nil
	}
	// On the client side: If the packet acknowledged a 1-RTT packet, this confirms the handshake.
	// This is only possible if the ACK was sent in a 1-RTT packet.
	// This is an optimization over simply waiting for a HANDSHAKE_DONE frame, see section 4.1.2 of RFC 9001.
	if c.perspective == protocol.PerspectiveClient && !c.handshakeConfirmed {
		if err := c.handleHandshakeConfirmed(rcvTime); err != nil {
			return false, err
		}
	}
	// If one of the acknowledged packets was a Path MTU probe packet, this might have increased the Path MTU estimate.
	if c.mtuDiscoverer != nil {
		mtu := c.mtuDiscoverer.CurrentSize()
		maxPayloadSize := datagramPayloadLimitForLen(mtu, c.pathZeroDestConnIDLen)
		if maxPayloadSize > protocol.ByteCount(c.maxPayloadSizeEstimate.Load()) && c.pathZeroOwnsSharedDatagramLimit() {
			c.maxPayloadSizeEstimate.Store(uint32(maxPayloadSize))
		}
		// Aggregate admission can already reflect a larger surviving path. Observe
		// this finder's ACK transition independently of that shared estimate.
		if finder != nil && c.mtuDiscoverer == finder && mtu > previousMTU {
			// Handshake fallback lowers packetization, not congestion accounting.
			c.sentPacketHandler.SetMaxDatagramSize(max(mtu, c.config.initialPacketSize()))
			// An acknowledged probe concludes the search only by raising the size, so
			// this branch sees every conclusion on an acknowledgement, after the
			// estimate is final. The finder settles conclusions on a loss itself.
			if c.mtuDiscoverer.done() {
				c.pathMTUSettled.settle()
			}
		}
	}
	return true, c.cryptoStreamHandler.Set1RTTAcked(acked1RTTPacket, rcvTime)
}

func (c *Conn) handleDatagramFrame(f *wire.DatagramFrame) error {
	if f.Length(c.version) > wire.MaxDatagramSize {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "DATAGRAM frame too large",
		}
	}
	if !c.receivePhase.admitsApplication() {
		// The packet is still acknowledged; only the payload is withheld.
		if c.logger.Debug() {
			c.logger.Debugf("Discarding DATAGRAM frame received before the receive phase opened (%d bytes payload)", len(f.Data))
		}
		return nil
	}
	c.datagramQueue.HandleDatagramFrame(f)
	return nil
}

func isRunnerShutdownError(err error) bool {
	_, ok := err.(*runnerShutdownError)
	return ok
}

func (c *Conn) isRecreateError(err error) bool {
	recreateErr, ok := err.(*errCloseForRecreating)
	return ok && recreateErr != nil && recreateErr == c.recreateErr
}

func (c *Conn) setCloseError(e *closeError) {
	// Promote runner-reported transport shutdown to immediate teardown so
	// handleCloseError removes routes without sending CONNECTION_CLOSE; do not
	// match user-supplied ErrTransportClosed values (such as a custom
	// ConnectionIDGenerator or TLS callback cause).
	if shutdownErr, ok := e.err.(*runnerShutdownError); ok {
		e = &closeError{err: shutdownErr.err, immediate: true}
	}
	c.closeErr.CompareAndSwap(nil, e)
	select {
	case c.closeChan <- struct{}{}:
	default:
	}
}

// closeLocal closes the connection and send a CONNECTION_CLOSE containing the error
func (c *Conn) closeLocal(e error) {
	c.setCloseError(&closeError{err: e, immediate: false})
}

// transportFailed takes a transport's read failure as a fact in place of destroy. Only
// a client on the admission route, which hasn't ended, accepts: a server's paths share
// the one transport. It never waits, and the registry decides on the next pass.
func (c *Conn) transportFailed(cause error) bool {
	p := c.failureOwner.Load()
	if p == nil || !p.failures.note(cause) {
		return false
	}
	c.scheduleSending()
	return true
}

// destroy closes the connection without sending the error on the wire
func (c *Conn) destroy(e error) {
	c.destroyImpl(e)
	c.waitForClose()
}

func (c *Conn) destroyImpl(e error) {
	c.setCloseError(&closeError{err: e, immediate: true})
}

// expireDeadline records the connection owner's timeout. A socket error can
// itself report a timeout and must retain ordinary I/O failure ordering.
func (c *Conn) expireDeadline(err error) {
	e := &closeError{err: err, immediate: true}
	if c.emission.local == nil {
		e.timeoutCleanupDone = make(chan struct{})
	}
	c.setCloseError(e)
}

func init() {
	connstate.TimeoutCleanupDone = func(conn connstate.Connection) <-chan struct{} {
		return conn.(*Conn).compatibilityTimeoutDone()
	}
}

// compatibilityTimeoutDone identifies a winning connection-owned deadline and
// closes after its writer drains and teardown finishes. A detached setup
// reservation or an unpublished test connection may have no Conn.
func (c *Conn) compatibilityTimeoutDone() <-chan struct{} {
	if c != nil {
		if e := c.closeErr.Load(); e != nil {
			return e.timeoutCleanupDone
		}
	}
	return nil
}

func (c *Conn) waitForClose() {
	<-c.ctx.Done()
	c.waitForTimeoutCleanup()
}

func (c *Conn) waitForTimeoutCleanup() {
	if done := c.compatibilityTimeoutDone(); done != nil {
		<-done
	}
}

// CloseWithError closes the connection with an error.
// The error string will be sent to the peer.
func (c *Conn) CloseWithError(code ApplicationErrorCode, desc string) error {
	c.closeLocal(&qerr.ApplicationError{
		ErrorCode:    code,
		ErrorMessage: desc,
	})
	c.waitForClose()
	return nil
}

// abortUnstarted releases an unpublished connection. The constructor
// owner may call this only when the connection has never been registered or run.
// Ordinary teardown would wait for unstarted workers and remove routing entries
// that may belong to the connection that won registration.
func (c *Conn) abortUnstarted(err error) {
	if c.emission.local != nil {
		c.emission.local.Close() // no run loop will return its participant slot
	}
	c.authority.release()
	c.closePacketAdmission()
	c.cryptoStreamHandler.Close()
	c.ctxCancel(err)
	if c.qlogger != nil {
		c.qlogger.Close()
	}
	c.setup.teardown()
}

func (c *Conn) closeWithTransportError(code TransportErrorCode) {
	c.closeLocal(&qerr.TransportError{ErrorCode: code})
	c.waitForClose()
}

// These public signals are terminal by the time Context reports the close.
func (c *Conn) publishClose(err error) {
	c.pathMTUSettled.settle()
	c.receivePhase.stop(err)
	c.ctxCancel(err)
}

func (c *Conn) closeApplicationWaiters(err error) {
	c.streamsMap.CloseWithError(err)
	if q := c.datagramQueue; q != nil {
		q.CloseWithError(err)
	}
}

func (c *Conn) handleCloseError(closeErr *closeError) {
	if shutdownErr, ok := closeErr.err.(*runnerShutdownError); ok {
		closeErr.err = shutdownErr.err
		closeErr.immediate = true
	}
	if c.pathCredit != nil {
		c.pathCredit.seal()
	}
	if closeErr.immediate {
		if nerr, ok := closeErr.err.(net.Error); ok && nerr.Timeout() {
			c.logger.Errorf("Destroying connection: %s", closeErr.err)
		} else {
			c.logger.Errorf("Destroying connection with error: %s", closeErr.err)
		}
	} else {
		if closeErr.err == nil {
			c.logger.Infof("Closing connection.")
		} else {
			c.logger.Errorf("Closing connection with error: %s", closeErr.err)
		}
	}

	// A group transition awaits this outcome: nil means no close was owed or
	// the close reached the socket; it never waits for delivery.
	var closeOutcome error
	defer func() { c.authority.finish(closeOutcome) }()

	e := closeErr.err
	if e == nil {
		e = &qerr.ApplicationError{}
	} else {
		defer func() { closeErr.err = e }()
	}

	var (
		statelessResetErr     *StatelessResetError
		versionNegotiationErr *VersionNegotiationError
		recreateErr           *errCloseForRecreating
		applicationErr        *ApplicationError
		transportErr          *TransportError
	)
	var isRemoteClose bool
	var trigger qlog.ConnectionCloseTrigger
	var reason string
	var transportErrorCode *qlog.TransportErrorCode
	var applicationErrorCode *qlog.ApplicationErrorCode
	switch direct := e.(type) {
	case *errTransportClosed:
		if !closeErr.immediate {
			// A bare ErrTransportClosed from a non-immediate path (e.g. a custom
			// ConnectionIDGenerator on an open transport) is not runner shutdown;
			// close locally with INTERNAL_ERROR like any other ordinary error.
			te := &qerr.TransportError{
				ErrorCode:    qerr.InternalError,
				ErrorMessage: e.Error(),
			}
			e = te
			reason = te.ErrorMessage
			code := te.ErrorCode
			transportErrorCode = &code
		}
		// Otherwise originating transport shutdown stays immediate and locally
		// attributed even if its wrapped PacketConn read cause contains a QUIC error.
	case *TransportError:
		// Prioritize an outer TransportError (such as a local TLS crypto alert)
		// over any QUIC error wrapped inside its cause chain.
		isRemoteClose = direct.Remote
		reason = direct.ErrorMessage
		transportErrorCode = &direct.ErrorCode
	case *ApplicationError:
		isRemoteClose = direct.Remote
		reason = direct.ErrorMessage
		applicationErrorCode = &direct.ErrorCode
	case *errCloseForRecreating:
		if !closeErr.immediate && c.isRecreateError(direct) {
			recreateErr = direct
		} else if !closeErr.immediate {
			// A foreign *errCloseForRecreating (e.g. relayed from another
			// connection into a custom ConnectionIDGenerator) is not a Version
			// Negotiation recreation for this connection; close locally with
			// INTERNAL_ERROR like any other ordinary error.
			te := &qerr.TransportError{
				ErrorCode:    qerr.InternalError,
				ErrorMessage: e.Error(),
			}
			e = te
			reason = te.ErrorMessage
			code := te.ErrorCode
			transportErrorCode = &code
		} else {
			// An immediate teardown carrying a foreign *errCloseForRecreating
			// must not surface a direct *errCloseForRecreating to Transport.doDial.
			e = fmt.Errorf("%w", direct)
		}
	default:
		switch {
		case errors.Is(e, qerr.ErrIdleTimeout),
			errors.Is(e, qerr.ErrHandshakeTimeout):
			trigger = qlog.ConnectionCloseTriggerIdleTimeout
		case errors.As(e, &statelessResetErr):
			trigger = qlog.ConnectionCloseTriggerStatelessReset
		case errors.As(e, &versionNegotiationErr):
			trigger = qlog.ConnectionCloseTriggerVersionMismatch
		case errors.As(e, &applicationErr):
			isRemoteClose = applicationErr.Remote
			reason = applicationErr.ErrorMessage
			applicationErrorCode = &applicationErr.ErrorCode
		case errors.As(e, &transportErr):
			isRemoteClose = transportErr.Remote
			reason = transportErr.ErrorMessage
			transportErrorCode = &transportErr.ErrorCode
		case closeErr.immediate:
			e = closeErr.err
		default:
			te := &qerr.TransportError{
				ErrorCode:    qerr.InternalError,
				ErrorMessage: e.Error(),
			}
			e = te
			reason = te.ErrorMessage
			code := te.ErrorCode
			transportErrorCode = &code
		}
	}

	if closeErr.timeoutCleanupDone == nil {
		c.closeApplicationWaiters(e)
	}
	if q := c.datagramQueue; q != nil {
		defer q.clearSendPayloadCache()
	}
	if c.pathCredit != nil {
		c.pathCredit.endOperation(e)
	}

	// In rare instances, the connection ID manager might switch to a new connection ID
	// when sending the CONNECTION_CLOSE frame.
	// The connection ID manager removes the active stateless reset token from the packet
	// handler map when it is closed, so we need to make sure that this happens last.
	defer c.connIDManager.Close()

	if c.qlogger != nil && recreateErr == nil {
		initiator := qlog.InitiatorLocal
		if isRemoteClose {
			initiator = qlog.InitiatorRemote
		}
		c.qlogger.RecordEvent(qlog.ConnectionClosed{
			Initiator:        initiator,
			ConnectionError:  transportErrorCode,
			ApplicationError: applicationErrorCode,
			Trigger:          trigger,
			Reason:           reason,
		})
	}

	admission := c.pathCredit != nil && c.pathCredit.hasAdmission()
	drainExpiry := 3 * c.observedRTT().PTO(false)
	if admission {
		drainExpiry = threePathPTO(c.pathCredit.largestPTO(true))
	}
	// If this is a remote close we're done here
	if isRemoteClose {
		c.connIDGenerator.ReplaceWithClosed(nil, drainExpiry)
		return
	}
	// Recreating for version negotiation never sends a close in the old version.
	if closeErr.immediate || recreateErr != nil {
		c.connIDGenerator.RemoveAll()
		return
	}
	// Don't send out any CONNECTION_CLOSE if this is an error that occurred
	// before we even sent out the first packet.
	if c.perspective == protocol.PerspectiveClient && !c.sentFirstPacket {
		c.connIDGenerator.RemoveAll()
		return
	}
	if admission {
		closed, err := c.emission.closePaths(e)
		if err != nil {
			c.logger.Debugf("Error sending CONNECTION_CLOSE: %s", err)
			closeOutcome = candidateCloseFailure(err)
		}
		c.connIDGenerator.ReplaceWithClosedPaths(closed, drainExpiry)
		return
	}
	connClosePacket, err := c.emission.close(e)
	if err != nil {
		c.logger.Debugf("Error sending CONNECTION_CLOSE: %s", err)
		closeOutcome = candidateCloseFailure(err)
	}
	c.connIDGenerator.ReplaceWithClosedTuple(connClosePacket, c.RemoteAddr(), c.activeLocalInfo(), drainExpiry)
}

func (c *Conn) dropEncryptionLevel(encLevel protocol.EncryptionLevel, now monotime.Time) {
	c.sentPacketHandler.DropPackets(encLevel, now)
	c.receivedPacketHandler.DropPackets(encLevel)
	//nolint:exhaustive // 1-RTT is never dropped
	switch encLevel {
	case protocol.EncryptionInitial:
		c.droppedInitialKeys = true
		c.cryptoStreamHandler.DiscardInitialKeys()
		c.cryptoStreamManager.Drop(encLevel)
		c.retransmissionQueue.DropPackets(encLevel)
	case protocol.EncryptionHandshake:
		c.cryptoStreamManager.Drop(encLevel)
		c.retransmissionQueue.DropPackets(encLevel)
	case protocol.Encryption0RTT:
		c.streamsMap.ResetFor0RTT()
		c.framer.Handle0RTTRejection()
		c.retransmissionQueue.Handle0RTTRejection()
		c.connFlowController.Reset()
	}
}

// is called for the client, when restoring transport parameters saved for 0-RTT
func (c *Conn) restoreTransportParameters(params *wire.TransportParameters) {
	if c.logger.Debug() {
		c.logger.Debugf("Restoring Transport Parameters: %s", params)
	}
	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.ParametersSet{
			Restore:                         true,
			Initiator:                       qlog.InitiatorRemote,
			SentBy:                          c.perspective,
			OriginalDestinationConnectionID: params.OriginalDestinationConnectionID,
			InitialSourceConnectionID:       params.InitialSourceConnectionID,
			RetrySourceConnectionID:         params.RetrySourceConnectionID,
			StatelessResetToken:             params.StatelessResetToken,
			DisableActiveMigration:          params.DisableActiveMigration,
			MaxIdleTimeout:                  params.MaxIdleTimeout,
			MaxUDPPayloadSize:               params.MaxUDPPayloadSize,
			AckDelayExponent:                params.AckDelayExponent,
			MaxAckDelay:                     params.MaxAckDelay,
			ActiveConnectionIDLimit:         params.ActiveConnectionIDLimit,
			InitialMaxData:                  params.InitialMaxData,
			InitialMaxStreamDataBidiLocal:   params.InitialMaxStreamDataBidiLocal,
			InitialMaxStreamDataBidiRemote:  params.InitialMaxStreamDataBidiRemote,
			InitialMaxStreamDataUni:         params.InitialMaxStreamDataUni,
			InitialMaxStreamsBidi:           int64(params.MaxBidiStreamNum),
			InitialMaxStreamsUni:            int64(params.MaxUniStreamNum),
			MaxDatagramFrameSize:            params.MaxDatagramFrameSize,
			EnableResetStreamAt:             params.EnableResetStreamAt,
		})
	}

	c.connStateMutex.Lock()
	c.peerParams = params
	c.connStateMutex.Unlock()
	c.zeroRTTParamsActive = true
	c.setPeerDatagramLimit(params.MaxDatagramFrameSize)
	// Connection IDs wait for the server's negotiated parameters (#1787). NEW_CONNECTION_ID
	// frames sent in 0-RTT are lost if the server rejects 0-RTT, and the server may lower
	// active_connection_id_limit when it does. Waiting delays the server's spares by about
	// a round trip; the client can't migrate before the handshake is confirmed anyway
	// (RFC 9000, Section 9). applyTransportParameters issues an ordinary peer's IDs, and
	// multipath activation issues path zero's.
	c.connFlowController.UpdateSendWindow(params.InitialMaxData)
	c.streamsMap.HandleTransportParameters(params)
}

func (c *Conn) handleTransportParameters(params *wire.TransportParameters) error {
	if c.qlogger != nil {
		c.qlogTransportParameters(params, c.perspective.Opposite())
	}
	if err := c.checkTransportParameters(params); err != nil {
		return &qerr.TransportError{
			ErrorCode:    qerr.TransportParameterError,
			ErrorMessage: err.Error(),
		}
	}
	if err := c.checkVersionInformation(params.VersionInformation); err != nil {
		return &qerr.TransportError{
			ErrorCode:    qerr.VersionNegotiationErrorErrorCode,
			ErrorMessage: err.Error(),
		}
	}

	if c.perspective == protocol.PerspectiveClient && c.peerParams != nil && c.ConnectionState().Used0RTT && !params.ValidForUpdate(c.peerParams) {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "server sent reduced limits after accepting 0-RTT data",
		}
	}

	prevDatagramLimit := c.peerDatagramLimit()
	c.connStateMutex.Lock()
	c.peerParams = params
	c.connStateMutex.Unlock()
	c.pathMTUEffectiveCeiling.Store(uint32(c.effectivePacketCeiling()))
	// On the client side we have to wait for handshake completion.
	// During a 0-RTT connection, we are only allowed to use the new transport parameters for 1-RTT packets.
	if c.perspective == protocol.PerspectiveServer {
		if err := c.applyTransportParameters(); err != nil {
			return err
		}
		// On the server side, the early connection is ready as soon as we processed
		// the client's transport parameters.
		close(c.earlyConnReadyChan)
	} else if !c.zeroRTTParamsActive || normalizePeerDatagramLimit(params.MaxDatagramFrameSize) < prevDatagramLimit {
		// Apply decreases immediately (e.g. on 0-RTT rejection) to prune queued frames
		// and enforce the tighter limit; defer increases while 0-RTT parameters are active
		// until applyTransportParameters runs once 1-RTT keys are ready (RFC 9000 §7.4.1).
		c.setPeerDatagramLimit(params.MaxDatagramFrameSize)
	}
	return nil
}

func (c *Conn) checkTransportParameters(params *wire.TransportParameters) error {
	if c.logger.Debug() {
		c.logger.Debugf("Processed Transport Parameters: %s", params)
	}

	// check the initial_source_connection_id
	if params.InitialSourceConnectionID != c.handshakeDestConnID {
		return fmt.Errorf("expected initial_source_connection_id to equal %s, is %s", c.handshakeDestConnID, params.InitialSourceConnectionID)
	}
	// Draft section 2.1: a peer can't offer multipath from a zero-length connection ID.
	if c.multipathSelected() && params.InitialMaxPathID != nil && params.InitialSourceConnectionID.Len() == 0 {
		return errors.New("initial_max_path_id with a zero-length connection ID")
	}

	if c.perspective == protocol.PerspectiveServer {
		return nil
	}
	// check the original_destination_connection_id
	if params.OriginalDestinationConnectionID != c.origDestConnID {
		return fmt.Errorf("expected original_destination_connection_id to equal %s, is %s", c.origDestConnID, params.OriginalDestinationConnectionID)
	}
	if c.retrySrcConnID != nil { // a Retry was performed
		if params.RetrySourceConnectionID == nil {
			return errors.New("missing retry_source_connection_id")
		}
		if *params.RetrySourceConnectionID != *c.retrySrcConnID {
			return fmt.Errorf("expected retry_source_connection_id to equal %s, is %s", c.retrySrcConnID, *params.RetrySourceConnectionID)
		}
	} else if params.RetrySourceConnectionID != nil {
		return errors.New("received retry_source_connection_id, although no Retry was performed")
	}
	return nil
}

// checkVersionInformation implements the downgrade prevention of RFC 9368, Section 4.
func (c *Conn) checkVersionInformation(vi wire.VersionInformation) error {
	if vi.ChosenVersion == 0 {
		// A client that reacted to a Version Negotiation packet must close the connection,
		// unless it negotiated QUIC v1 (RFC 9368, Sections 4 and 8).
		if c.perspective == protocol.PerspectiveClient && c.versionNegotiated && c.version != protocol.Version1 {
			// Deferred follow-up (#1862, matching upstream quic-go#6451): enforcing this would break
			// interoperability with deployed servers that do not yet send version_information.
			return nil
		}
		return nil
	}
	if vi.ChosenVersion != c.version {
		return fmt.Errorf("chosen version %s doesn't match the connection's version %s", vi.ChosenVersion, c.version)
	}
	// Only a client that reacted to a Version Negotiation packet validates the server's
	// Available Versions (RFC 9368, Section 4).
	if c.perspective == protocol.PerspectiveServer || !c.versionNegotiated {
		return nil
	}
	// The server's Available Versions must not be empty, and the client must have selected the same
	// version from a Version Negotiation packet listing them plus the Negotiated Version.
	if len(vi.AvailableVersions) == 0 {
		return errors.New("version downgrade detected: server sent no available versions")
	}
	v, _ := protocol.ChooseSupportedVersion(c.config.Versions, append(slices.Clip(vi.AvailableVersions), c.version))
	if v != c.version {
		return fmt.Errorf("version downgrade detected: negotiated %s, preferred %s", c.version, v)
	}
	return nil
}

func (c *Conn) applyTransportParameters() error {
	params := c.peerParams
	// Our local idle timeout will always be > 0.
	c.idleTimeout = c.config.MaxIdleTimeout
	// A peer that advertises a zero idle timeout leaves the local timeout unchanged (RFC 9000, Section 10.1).
	if params.MaxIdleTimeout > 0 {
		c.idleTimeout = min(c.idleTimeout, max(params.MaxIdleTimeout, protocol.MinRemoteIdleTimeout))
	}
	c.keepAliveInterval = min(c.config.KeepAlivePeriod, c.idleTimeout/2)
	c.streamsMap.HandleTransportParameters(params)
	c.frameParser.SetAckDelayExponent(params.AckDelayExponent)
	c.connFlowController.UpdateSendWindow(params.InitialMaxData)
	c.rttStats.SetMaxAckDelay(params.MaxAckDelay)
	if !c.negotiatesMultipath(params) { // activation issues path zero's CIDs
		if err := c.connIDGenerator.SetMaxActiveConnIDs(params.ActiveConnectionIDLimit); err != nil {
			return err
		}
	}
	if params.StatelessResetToken != nil {
		c.connIDManager.SetStatelessResetToken(*params.StatelessResetToken)
	}
	// We don't support connection migration yet, so we don't have any use for the preferred_address.
	if params.PreferredAddress != nil {
		if sc, ok := c.conn.(*sconn); ok {
			if pc, ok := sc.rawConn.(*packetPolicyConn); ok && pc.network != nil {
				c.logger.Debugf("Declining preferred address: network restricted profile retains its authorized path")
			}
		}
		// Preserve ordinary connection-ID rotation without adopting the address.
		c.connIDManager.AddFromPreferredAddress(params.PreferredAddress.ConnectionID, params.PreferredAddress.StatelessResetToken)
	}
	c.mtuDiscoverer = c.newPathMTUFinder(c.effectiveInitialPacketSize, c.effectivePacketCeiling())
	c.publishCurrentPathZeroDatagramLimit(c.maxPacketSize())
	c.zeroRTTParamsActive = false
	c.setPeerDatagramLimit(params.MaxDatagramFrameSize)
	return nil
}

// newPathMTUFinder attaches the connection's settled signal to every finder, so a
// finder replaced by the handshake fallback reports to the same signal.
func (c *Conn) newPathMTUFinder(start, max protocol.ByteCount) *mtuFinder {
	f := newTwoStageMTUDiscoverer(c.rttStats, start, max, c.qlogger)
	f.onComplete = func(result mtuSearchResult) {
		if c.mtuDiscoverer == f {
			c.completePacketSizeSearch(result)
		}
	}
	f.settled = &c.pathMTUSettled
	f.stageOneReport = &c.pathMTUStageOneSize
	c.pathMTUStageOneSize.Store(uint32(f.StageOneSize()))
	return f
}

// applyHandshakeMTUFallback consumes the send worker's message-size feedback for the current path.
func (c *Conn) applyHandshakeMTUFallback() {
	generation, pending := c.handshakeSendFeedback.take()
	if !pending || generation != c.pathGeneration {
		return
	}
	c.lowerUnsetInitialPacketSize()
}

// countHandshakeTimeout counts Initial and Handshake PTO expirations before handshake completion.
// The second in a handshake attempt and path epoch lowers an unset initial packet size, since the
// path might silently drop larger packets. It runs in the loss-timer call, before that expiration's
// probes are packed. Unlike recovery's PTO count, ACK progress and key discards don't reset it.
// A Retry or a path change starts a new count, which never restores the size.
func (c *Conn) countHandshakeTimeout(outcome ackhandler.TimeoutOutcome) {
	if !outcome.PTO || c.handshakeComplete ||
		(outcome.EncLevel != protocol.EncryptionInitial && outcome.EncLevel != protocol.EncryptionHandshake) {
		return
	}
	if c.handshakeTimeoutsPath != c.pathGeneration {
		c.handshakeTimeoutsPath = c.pathGeneration
		c.handshakeTimeouts = 0
	}
	c.handshakeTimeouts++
	if c.handshakeTimeouts == 2 {
		c.lowerUnsetInitialPacketSize()
	}
}

// lowerUnsetInitialPacketSize is the sole owner of the pre-confirmation size reduction,
// for every trigger. An explicit InitialPacketSize is a floor and is never lowered.
// Congestion accounting keeps its size.
func (c *Conn) lowerUnsetInitialPacketSize() {
	if !c.config.initialPacketSizeUnset() || c.handshakeConfirmed || c.effectiveInitialPacketSize <= protocol.MinInitialPacketSize {
		return
	}
	c.effectiveInitialPacketSize = protocol.MinInitialPacketSize
	if c.mtuDiscoverer != nil {
		// No probes exist before confirmation, so a fresh finder suffices; confirmation starts it.
		c.mtuDiscoverer = c.newPathMTUFinder(protocol.MinInitialPacketSize, c.mtuDiscoverer.ceiling)
	}
	c.publishCurrentPathZeroDatagramLimit(protocol.MinInitialPacketSize)
	c.pruneSinglePathDatagrams(protocol.MinInitialPacketSize)
}

func (c *Conn) triggerSending(now monotime.Time) emissionResult {
	result := c.emission.send(now, c.handshakeConfirmed)
	c.traceBBR(now)
	c.pacingDeadline = result.deadline
	c.blocked = result.blocked
	if result.retry {
		c.scheduleSending()
	}
	return result
}

// The connection produces path and control intent; emission selects packet shapes.
func (c *Conn) prepareEmission(now monotime.Time) emissionIntent {
	c.advancePacketSizeRetry(now)
	if c.perspective == protocol.PerspectiveClient && c.handshakeConfirmed {
		if pm := c.pathManagerOutgoing.Load(); pm != nil {
			connID, frame, tr, ok := pm.NextPathToProbe()
			if ok {
				return emissionIntent{transport: tr, connID: connID, frame: frame, addr: c.conn.RemoteAddr()}
			}
		}
	}
	if finder := c.selectedMTUFinder(); c.handshakeConfirmed && finder != nil && finder.ShouldSendProbe(now) {
		return emissionIntent{mtu: finder}
	}
	if c.connFlowController.GetWindowUpdate(now) > 0 {
		c.framer.QueueMaxData()
	}
	return emissionIntent{}
}

// initPacketEmission runs once before use, after producers, recovery, path and
// feedback exist. Recovery follows the live Conn slot; the packer retains its
// captured packet-number manager.
func (c *Conn) initPacketEmission(packer *packetPacker) {
	packer.pathZeroGeneration = &c.pathGeneration
	bbr := c.config.CongestionControlV1() == "bbrv3"
	queue := newSendQueue(c.conn, &c.handshakeSendFeedback)
	var refusals *packetSizeFeedback
	if c.packetSizeFeedback.wakeup != nil {
		refusals = &c.packetSizeFeedback
		queue.(*sendQueue).refusals = refusals
	}
	c.emission = packetEmission{
		packer:        packer,
		recovery:      &c.sentPacketHandler,
		queue:         queue,
		version:       c.version,
		policy:        c,
		conn:          &c.conn,
		shortSegments: shortGSOSegmentsEnabled(),
		refusals:      refusals,
	}
	ackhandler.ObserveRevokedSubmissions(c.sentPacketHandler, c.sendingScheduled)
	if c.config.ackFrequency.enabled {
		c.emission.ackReportSource = &c.receivedPacketHandler
		c.emission.ackReportWake = c.sendingScheduled
		packer.needsAckSubmissionPing = c.receivedPacketHandler.NeedsAckSubmissionPing
		packer.selectedAckNeedsPing = c.receivedPacketHandler.SelectedAckSubmissionNeedsPing
	}
	// Darwin has no wire GSO, so its confirmed ordinary primary Reno uses the
	// software constructor that Linux uses when GSO is unavailable (#1589).
	c.emission.softwareSegments = runtime.GOOS == "linux" || runtime.GOOS == "darwin"
	// Darwin's multipath Reno sends path zero through the same constructor while
	// no receipt is pending (#1592). Linux keeps its existing constructors there.
	c.emission.softwarePathZeroCredit = runtime.GOOS == "darwin"
	// BBR's bounded opportunity builds the same multi-packet member on Darwin
	// that wire GSO lets it build on Linux (#1590).
	c.emission.softwareBBRSegments = runtime.GOOS == "darwin"
	if bbr {
		c.emission.enableBBR(monotime.Now(), c.packetCeiling.size())
		c.emission.enableBBRECN()
	}
}

func (c *Conn) noteFirstEmission() { c.sentFirstPacket = true }

func (c *Conn) noteCoalescedActivity(ackEliciting bool, now monotime.Time) {
	if c.firstAckElicitingPacketAfterIdleSentTime.IsZero() && ackEliciting {
		c.firstAckElicitingPacketAfterIdleSentTime = now
	}
}

func (c *Conn) noteCoalescedRegistration(level protocol.EncryptionLevel, now monotime.Time) {
	if c.perspective == protocol.PerspectiveClient && level == protocol.EncryptionHandshake && !c.droppedInitialKeys {
		// Client Initial keys retire synchronously at Handshake registration (RFC 9001, 4.9.1).
		c.dropEncryptionLevel(protocol.EncryptionInitial, now)
	}
}

func (c *Conn) sendPathGeneration() uint64 { return c.pathGeneration }

func (c *Conn) coalescedSendMetadata(hasHandshakePacket bool) sendMetadata {
	handshake := !c.handshakeConfirmed && hasHandshakePacket && c.config.initialPacketSizeUnset()
	return sendMetadata{handshake: handshake, pathGeneration: c.pathGeneration}
}

func (c *Conn) noteEmissionRegistration() {
	c.connIDManager.SentPacket()
}

func (c *Conn) noteEmissionActivity(ackEliciting bool, now monotime.Time) {
	if c.firstAckElicitingPacketAfterIdleSentTime.IsZero() && ackEliciting {
		c.firstAckElicitingPacketAfterIdleSentTime = now
	}
}

func (c *Conn) notePreparedEmissionActivity(p ackhandler.PreparedPacketView, now monotime.Time) {
	if c.firstAckElicitingPacketAfterIdleSentTime.IsZero() && (len(p.StreamFrames()) > 0 || ackhandler.HasAckElicitingFrames(p.Frames())) {
		c.firstAckElicitingPacketAfterIdleSentTime = now
	}
}

func (c *Conn) emissionReceivePending() bool {
	c.receivedPacketMx.Lock()
	defer c.receivedPacketMx.Unlock()
	return !c.receivedPackets.Empty()
}

func (c *Conn) logPathProbe(p shortHeaderPacket, addr net.Addr, size protocol.ByteCount, checksum qlog.DatagramPayloadChecksum) {
	if addr == nil {
		c.logger.Debugf("sending path probe packet from %s", c.LocalAddr())
		c.logShortHeaderPacket(p, protocol.ECNNon, size)
		return
	}
	c.logger.Debugf("sending path probe packet to %s", addr)
	c.logShortHeaderPacketWithDatagramPayloadChecksum(p, protocol.ECNNon, size, false, checksum)
}

func (c *Conn) maxPacketSize() protocol.ByteCount {
	if c.mtuDiscoverer == nil {
		// Use the configured packet size on the client side.
		// If the server sends a max_udp_payload_size that's smaller than this size, we can ignore this:
		// Apparently the server still processed the (fully padded) Initial packet anyway.
		if c.perspective == protocol.PerspectiveClient {
			return c.effectiveInitialPacketSize
		}
		// On the server side, there's no downside to using 1200 bytes until we received the client's transport
		// parameters:
		// * If the first packet didn't contain the entire ClientHello, all we can do is ACK that packet. We don't
		//   need a lot of bytes for that.
		// * If it did, we will have processed the transport parameters and initialized the MTU discoverer.
		return protocol.MinInitialPacketSize
	}
	return c.mtuDiscoverer.CurrentSize()
}

// AcceptStream returns the next stream opened by the peer, blocking until one is available.
func (c *Conn) AcceptStream(ctx context.Context) (*Stream, error) {
	return c.streamsMap.AcceptStream(ctx)
}

// AcceptUniStream returns the next unidirectional stream opened by the peer, blocking until one is available.
func (c *Conn) AcceptUniStream(ctx context.Context) (*ReceiveStream, error) {
	return c.streamsMap.AcceptUniStream(ctx)
}

// OpenStream opens a new bidirectional QUIC stream.
// Opening a stream is local. The peer can accept it once it learns about the
// stream, for example from data, a FIN, a reset, or a STREAM_DATA_BLOCKED frame.
// When reaching the peer's stream limit, it is not possible to open a new stream until the
// peer raises the stream limit. In that case, a [StreamLimitReachedError] is returned.
func (c *Conn) OpenStream() (*Stream, error) {
	return c.streamsMap.OpenStream()
}

// OpenStreamSync opens a new bidirectional QUIC stream.
// It blocks until a new stream can be opened.
// Opening a stream is local. The peer can accept it once it learns about the
// stream, for example from data, a FIN, a reset, or a STREAM_DATA_BLOCKED frame.
func (c *Conn) OpenStreamSync(ctx context.Context) (*Stream, error) {
	return c.streamsMap.OpenStreamSync(ctx)
}

// OpenUniStream opens a new outgoing unidirectional QUIC stream.
// Opening a stream is local. The peer can accept it once it learns about the
// stream, for example from data, a FIN, a reset, or a STREAM_DATA_BLOCKED frame.
// When reaching the peer's stream limit, it is not possible to open a new stream until the
// peer raises the stream limit. In that case, a [StreamLimitReachedError] is returned.
func (c *Conn) OpenUniStream() (*SendStream, error) {
	return c.streamsMap.OpenUniStream()
}

// OpenUniStreamSync opens a new outgoing unidirectional QUIC stream.
// It blocks until a new stream can be opened.
// Opening a stream is local. The peer can accept it once it learns about the
// stream, for example from data, a FIN, a reset, or a STREAM_DATA_BLOCKED frame.
func (c *Conn) OpenUniStreamSync(ctx context.Context) (*SendStream, error) {
	return c.streamsMap.OpenUniStreamSync(ctx)
}

func (c *Conn) peerTransportParameters() *wire.TransportParameters {
	c.connStateMutex.Lock()
	params := c.peerParams
	c.connStateMutex.Unlock()
	return params
}

func (c *Conn) newFlowController(id protocol.StreamID) *streamFlowController {
	params := c.peerTransportParameters()
	initialSendWindow := params.InitialMaxStreamDataUni
	if protocol.StreamTypeOf(id) == protocol.StreamTypeBidi {
		if protocol.StreamInitiator(id) == c.perspective {
			initialSendWindow = params.InitialMaxStreamDataBidiRemote
		} else {
			initialSendWindow = params.InitialMaxStreamDataBidiLocal
		}
	}
	return newStreamFlowController(
		id,
		c.connFlowController,
		protocol.ByteCount(c.config.InitialStreamReceiveWindow),
		protocol.ByteCount(c.config.MaxStreamReceiveWindow),
		initialSendWindow,
		c.flowControlRTT(),
		c.logger,
	)
}

// scheduleSending signals that we have data for sending
func (c *Conn) scheduleSending() {
	select {
	case c.sendingScheduled <- struct{}{}:
	default:
	}
}

// tryQueueingUndecryptablePacket queues a packet for which we're missing the decryption keys.
// The qlogevents.PacketType is only used for logging purposes.
func (c *Conn) tryQueueingUndecryptablePacket(p receivedPacket, pt qlog.PacketType, datagramPayloadChecksum qlog.DatagramPayloadChecksum) bool {
	if c.handshakeComplete {
		panic("shouldn't queue undecryptable packets after handshake completion")
	}
	if len(c.undecryptablePackets)+1 > protocol.MaxUndecryptablePackets {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:   pt,
					PacketNumber: protocol.InvalidPacketNumber,
				},
				Raw:                     qlog.RawInfo{Length: int(p.Size())},
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Trigger:                 qlog.PacketDropDOSPrevention,
			})
		}
		c.logger.Infof("Dropping undecryptable packet (%d bytes). Undecryptable packet queue full.", p.Size())
		return false
	}
	c.logger.Infof("Queueing packet (%d bytes) for later decryption", p.Size())
	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.PacketBuffered{
			Header: qlog.PacketHeader{
				PacketType:   pt,
				PacketNumber: protocol.InvalidPacketNumber,
			},
			Raw:                     qlog.RawInfo{Length: int(p.Size())},
			DatagramPayloadChecksum: datagramPayloadChecksum,
		})
	}
	c.undecryptablePackets = append(c.undecryptablePackets, receivedPacketWithChecksum{receivedPacket: p, checksum: datagramPayloadChecksum})
	return true
}

func (c *Conn) queueControlFrame(f wire.Frame) {
	c.framer.QueueControlFrame(f)
	c.scheduleSending()
}

func (c *Conn) queueMaxStreams(t protocol.StreamType, num protocol.StreamNum) {
	c.framer.QueueMaxStreams(t, num)
	c.scheduleSending()
}

func (c *Conn) onHasConnectionData() { c.scheduleSending() }

func (c *Conn) onHasStreamData(id protocol.StreamID, str *SendStream) {
	c.framer.AddActiveStream(id, str)
	c.scheduleSending()
}

func (c *Conn) onHasStreamRetransmission(id protocol.StreamID, str *SendStream) {
	c.framer.AddStreamWithRetransmission(id, str)
	c.scheduleSending()
}

func (c *Conn) onHasStreamControlFrame(_ protocol.StreamID, str streamControlFrameGetter) {
	c.framer.AddStreamWithControlFrames(str)
	c.scheduleSending()
}

func (c *Conn) onStreamCompleted(id protocol.StreamID) {
	if err := c.streamsMap.DeleteStream(id); err != nil {
		c.closeLocal(err)
	}
	c.framer.RemoveActiveStream(id)
}

func (c *Conn) updateStreamPriority(id protocol.StreamID) {
	c.framer.UpdateStreamPriority(id)
	c.scheduleSending()
}

func (c *Conn) recordStreamPriorityUpdated(id protocol.StreamID, urgency int8, incremental bool) {
	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.StreamPriorityUpdated{
			StreamID:    id,
			Urgency:     urgency,
			Incremental: incremental,
		})
	}
}

// SendDatagram sends a message using a QUIC datagram, as specified in RFC 9221,
// if the peer enabled datagram support.
// There is no delivery guarantee for DATAGRAM frames, they are not retransmitted if lost.
// The payload of the datagram needs to fit into a single QUIC packet.
// In addition, a datagram may be dropped before being sent out if the available packet size suddenly decreases.
// If the payload is too large to be sent at the current time, a [DatagramTooLargeError] is returned.
// As an exception, if the peer advertised a max_datagram_frame_size of 1 byte
// (too small for length-prefixed framing), both empty and nonempty sends return
// a plain non-[DatagramTooLargeError] error even though ConnectionState().SupportsDatagrams.Remote is true.
func (c *Conn) SendDatagram(p []byte) error {
	return c.sendDatagram(context.Background(), p, true)
}

// SendDatagramContext sends a datagram with the same validation and delivery
// semantics as SendDatagram (including the plain error when the peer's
// max_datagram_frame_size is 1 byte), but permits cancellation while waiting for queue capacity.
// The context must not be nil. An already-canceled context returns ctx.Err()
// before payload validation; later cancellation can lose to validation or admission.
// A context error guarantees that the datagram was not admitted. Cancellation
// cannot revoke an admitted datagram, and does not close the connection.
// If closure and cancellation overlap, either error may be returned.
func (c *Conn) SendDatagramContext(ctx context.Context, p []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.sendDatagram(ctx, p, true)
}

// SendDatagramOwnedContextV1 admits an owned payload with the same validation
// (including the plain error when the peer's max_datagram_frame_size is 1 byte),
// cancellation and unreliable delivery contract as SendDatagramContext. On
// success the caller transfers p and must never access or reuse it again.
// On error the payload was not admitted and remains caller-owned. ctx is non-nil.
func (c *Conn) SendDatagramOwnedContextV1(ctx context.Context, p []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.sendDatagram(ctx, p, false)
}

// SealDatagramAdmissionV1 permanently seals send admission and wakes blocked Datagram
// operations without closing reliable streams. Enabled receives can drain queued
// or later incoming payloads; an empty receive returns the first terminal cause.
// An owner keeping the connection live must continue managing receive draining
// or proceed with teardown to avoid filling the existing shared packet bound.
// The seal is idempotent with itself and
// subsequent connection shutdown; the first close cause wins. An exclusive
// owner can use it to fence admission before tearing down the connection.
// Blocked operations observe reason; nil uses net.ErrClosed.
func (c *Conn) SealDatagramAdmissionV1(reason error) {
	if reason == nil {
		reason = net.ErrClosed
	}
	if q := c.datagramQueue; q != nil {
		q.sealAdmission(reason)
	}
}

// SealAndDiscardUnsentDatagramsV1 permanently seals send admission, discards
// every queued unsent best-effort DATAGRAM frame, and wakes blocked Datagram
// operations without closing reliable streams. It returns the number of queued
// unsent DATAGRAM frames discarded.
//
// Blocked and subsequent senders that reach the queue admission check observe
// reason; nil defaults to [ErrDatagramAdmissionSealedV1]. Existing
// pre-admission precedence still applies before the queue check: an
// already-canceled context returns ctx.Err(), disabled DATAGRAM support or a
// peer max_datagram_frame_size below 2 returns its validation error, and
// oversized payloads return [*DatagramTooLargeError]. Like
// [Conn.SealDatagramAdmissionV1], the first terminal cause wins: if connection
// shutdown or an earlier seal already closed the queue, that original cause is
// preserved while any remaining queued unsent frames are still discarded.
//
// Because sealing closes the shared queue channel, a ReceiveDatagram call
// parked on an empty queue with a live context wakes with the first terminal
// cause (subject to concurrent payload arrival or context cancellation).
// Enabled receives can still drain already-queued or later incoming payloads;
// once empty, ReceiveDatagram returns the first terminal cause. An owner
// keeping the connection live must continue draining incoming DATAGRAMs or
// proceed with teardown to avoid filling the shared receive and packet bound.
func (c *Conn) SealAndDiscardUnsentDatagramsV1(reason error) int {
	if reason == nil {
		reason = ErrDatagramAdmissionSealedV1
	}
	if q := c.datagramQueue; q != nil {
		return q.sealAndDiscardUnsent(reason)
	}
	return 0
}

func (c *Conn) sendDatagram(ctx context.Context, p []byte, copyPayload bool) error {
	maxFrameSize := c.peerDatagramLimit()
	if maxFrameSize <= 0 {
		return errDatagramSupportDisabled
	}
	if maxFrameSize < 2 {
		return errDatagramPeerFrameLimitSmall
	}

	f := &wire.DatagramFrame{DataLenPresent: true}
	// The payload size estimate is conservative.
	// Under many circumstances we could send a few more bytes.
	maxDataLen := min(
		f.MaxDataLen(maxFrameSize, c.version),
		protocol.ByteCount(c.maxPayloadSizeEstimate.Load()),
	)
	if limit := protocol.ByteCount(c.pathPayloadLimit.Load()); limit != 0 {
		maxDataLen = min(maxDataLen, limit)
	}
	if protocol.ByteCount(len(p)) > maxDataLen {
		return &DatagramTooLargeError{MaxDatagramPayloadSize: int64(maxDataLen)}
	}
	f.Data = p
	return c.datagramQueue.addContext(ctx, f, c.version, copyPayload)
}

// ReceiveDatagram gets a message received in a QUIC datagram, as specified in RFC 9221.
func (c *Conn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if !c.config.EnableDatagrams {
		return nil, errors.New("datagram support disabled")
	}
	return c.datagramQueue.Receive(ctx)
}

// DatagramReceiveDropsV1 returns how many received DATAGRAM payloads this
// connection discarded because its queue of 1,024 payloads awaiting
// ReceiveDatagram was full. The packets carrying them were still acknowledged,
// so the peer's congestion control does not see these losses. The count
// excludes payloads withheld before the receive phase opens, payloads
// discarded when it opens, and frames rejected as protocol violations. It
// never decreases, is safe to call concurrently, and keeps its value after
// the connection closes. It is zero for a connection without datagram support.
func (c *Conn) DatagramReceiveDropsV1() uint64 {
	return c.datagramQueue.receiveDrops()
}

// UnprocessedPacketDropsV1 returns how many received packets this connection
// dropped because its queue of packets awaiting processing could not take
// them. The queue holds 256 packets until the handshake is confirmed and
// 1,024 after. Its entries beyond 256 take only packets up to the endpoint
// ceiling (1,452 bytes by default), so larger packets are dropped and counted.
// On a connection with DATAGRAM support, every admission also requires the queued
// packets plus the DATAGRAM payloads still awaiting ReceiveDatagram to
// number fewer than 1,024. A packet refused by that condition is also dropped
// and counted. Configured jumbo receivers also count authenticated packets
// refused before frame handling because their DATAGRAMs exceed the remaining
// receive-queue capacity. With negotiated ACK frequency, it also counts
// authenticated packets refused to preserve unreported ACK ranges when the
// bounded receive history fills. Recovery still processes a standalone 1-RTT ACK
// while its own carrier is refused. The count excludes packets released because
// the connection has closed. Dropped packets receive no acknowledgment, so the
// peer's loss detection sees them. The count never decreases, is safe to call
// concurrently, and keeps its value after close.
func (c *Conn) UnprocessedPacketDropsV1() uint64 {
	return c.unprocessedPacketDrops.Load()
}

// LocalAddr returns the local address of the QUIC connection.
func (c *Conn) LocalAddr() net.Addr { return c.emission.activeConn().LocalAddr() }

// RemoteAddr returns the remote address of the QUIC connection.
func (c *Conn) RemoteAddr() net.Addr { return c.emission.activeConn().RemoteAddr() }

// getPathManager lazily initializes the Conn's pathManagerOutgoing.
// May create multiple pathManagerOutgoing objects if called concurrently.
func (c *Conn) getPathManager() *pathManagerOutgoing {
	old := c.pathManagerOutgoing.Load()
	if old != nil {
		// Path manager is already initialized
		return old
	}

	// Initialize the path manager
	new := newPathManagerOutgoing(
		c.connIDManager.HasConnIDForPath,
		c.connIDManager.GetConnIDForPath,
		c.connIDManager.RetireConnIDForPath,
		c.scheduleSending,
		c.Context(),
	)
	if c.pathManagerOutgoing.CompareAndSwap(old, new) {
		return new
	}

	// Swap failed. A concurrent writer wrote first, use their value.
	return c.pathManagerOutgoing.Load()
}

func (c *Conn) AddPath(t *Transport) (*Path, error) {
	if err := c.legacyPathsBlocked(); err != nil {
		return nil, err
	}
	if c.perspective == protocol.PerspectiveServer {
		return nil, errors.New("server cannot initiate connection migration")
	}
	if c.peerTransportParameters().DisableActiveMigration {
		return nil, errors.New("server disabled connection migration")
	}
	origin := c.emission.activeConn()
	if err := t.checkPathPolicy(origin); err != nil {
		return nil, err
	}
	if err := t.init(false); err != nil {
		return nil, err
	}
	path := c.getPathManager().NewPath(
		t,
		200*time.Millisecond, // initial RTT estimate
		func() error {
			runner := (*packetHandlerMap)(t)
			if err := c.connIDGenerator.AddConnRunner(runner, connectionRunnerCallbacks(runner, c)); err != nil {
				if !isLegacyTargetRejection(err) {
					c.closeLocal(&qerr.TransportError{ErrorCode: qerr.InternalError, ErrorMessage: err.Error()})
				}
				return err
			}
			return nil
		},
	)
	path.validatePath = func() error {
		return c.connIDGenerator.validateLegacyRunner((*packetHandlerMap)(t))
	}
	return path, nil
}

// HandshakeComplete returns a channel that is closed when the handshake completes successfully.
// If the connection closes before the handshake completes, this channel remains open and
// [Conn.Context] is canceled with the terminal error; callers waiting for either outcome
// should select on both HandshakeComplete and Context().Done().
// For the client, data sent before completion of the handshake is encrypted with 0-RTT keys.
// For the server, data sent before completion of the handshake is encrypted with 1-RTT keys,
// however the client's identity is only verified once the handshake completes.
func (c *Conn) HandshakeComplete() <-chan struct{} {
	return c.handshakeCompleteChan
}

// QlogTrace returns the qlog trace of the QUIC connection.
// It is nil if qlog is not enabled.
func (c *Conn) QlogTrace() qlogwriter.Trace {
	return c.qlogTrace
}

// NextConnection transitions a connection to be usable after a 0-RTT rejection.
// It waits for the handshake to complete and then enables the connection for normal use.
// This should be called when the server rejects 0-RTT and the application receives
// [Err0RTTRejected] errors.
//
// Note that 0-RTT rejection invalidates all data sent in 0-RTT packets. It is the
// application's responsibility to handle this (for example by resending the data).
func (c *Conn) NextConnection(ctx context.Context) (*Conn, error) {
	// The handshake might fail after the server rejected 0-RTT.
	// This could happen if the Finished message is malformed or never received.
	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-c.Context().Done():
		return nil, context.Cause(c.Context())
	case <-c.HandshakeComplete():
		c.streamsMap.UseResetMaps()
		return c, nil
	}
}

// estimateMaxPayloadSize estimates the maximum payload size for short header packets.
// It is not very sophisticated: it just subtracts the size of header (assuming the maximum
// connection ID length), and the size of the encryption tag.
func estimateMaxPayloadSize(mtu protocol.ByteCount) protocol.ByteCount {
	return mtu - 1 /* type byte */ - 20 /* maximum connection ID length */ - 16 /* tag size */
}

// datagramPayloadLimitForLen is the payload a path with the given MTU and
// destination CID length can always carry in a fresh 1-RTT packet with a 4-byte
// packet number and length-prefixed DATAGRAM frame header, never exceeding
// estimateMaxPayloadSize(mtu).
func datagramPayloadLimitForLen(mtu protocol.ByteCount, connIDLen int) protocol.ByteCount {
	const tag, frameHeader = 16, 1 + 2 // AEAD tag + frame type and 2-byte length varint
	shortHdrLen := 1 + protocol.ByteCount(connIDLen) + protocol.ByteCount(protocol.PacketNumberLen4)
	return min(estimateMaxPayloadSize(mtu), mtu-shortHdrLen-tag-frameHeader)
}

func (c *Conn) activeDestConnID() (protocol.ConnectionID, bool) {
	if c.connIDManager == nil {
		return protocol.ConnectionID{}, true
	}
	return c.connIDManager.currentDestConnID()
}

// activeConnIDSequenced reports whether the peer issued the active destination
// connection ID. Until the server's first packet, a client uses the ID it chose or
// the one from a Retry. Neither has a sequence number, so the server can't retire it
// (RFC 9000, section 5.1.1).
func (c *Conn) activeConnIDSequenced() bool {
	return c.connIDManager != nil && (c.perspective == protocol.PerspectiveServer || c.receivedFirstPacket)
}

// activeConnIDPermit is the permit for a packet just built with the active
// destination connection ID.
func (c *Conn) activeConnIDPermit() connIDPermit {
	if !c.activeConnIDSequenced() {
		return connIDPermit{}
	}
	return c.connIDManager.activePermit()
}

// pathConnIDPermit is the permit for a packet built with the connection ID reserved
// for a path that isn't active.
func (c *Conn) pathConnIDPermit(id pathID) connIDPermit {
	if c.connIDManager == nil {
		return connIDPermit{}
	}
	return c.connIDManager.permitForPath(id)
}

// onActiveConnIDChange updates path zero's cached DCID length and admission limit.
// connIDManager.Add invokes this callback while holding pathMx, so it must never
// call a connIDManager method that locks it. hasActiveDestConnID doesn't.
func (c *Conn) onActiveConnIDChange(connID protocol.ConnectionID) {
	c.activeCIDUnavailableDeadline = 0
	c.pathZeroDestConnIDLen = connID.Len()
	c.publishPathZeroDatagramLimit(c.maxPacketSize(), c.pathZeroDestConnIDLen)
}

// pathZeroOwnsSharedDatagramLimit reports whether path zero may write to
// maxPayloadSizeEstimate. Under multipath, path zero only writes when it is
// carrying and eligible for ordinary traffic; a suspect, retired, or
// non-carrying path zero must not cap sends on a surviving path.
func (c *Conn) pathZeroOwnsSharedDatagramLimit() bool {
	if c.pathCredit == nil || !c.pathCredit.hasAdmission() {
		return true
	}
	zero := c.pathCredit.members[0]
	// zeroCarries already checks live, not retired, not fencing, routeUsable, and a live CID.
	return zero != nil && !zero.suspect && c.pathCredit.zeroCarries()
}

func (c *Conn) publishPathZeroDatagramLimit(mtu protocol.ByteCount, connIDLen int) {
	if !c.pathZeroOwnsSharedDatagramLimit() {
		return
	}
	c.maxPayloadSizeEstimate.Store(uint32(datagramPayloadLimitForLen(mtu, connIDLen)))
}

func (c *Conn) publishCurrentPathZeroDatagramLimit(mtu protocol.ByteCount) {
	cid, ok := c.activeDestConnID()
	if !ok {
		return
	}
	c.pathZeroDestConnIDLen = cid.Len()
	c.publishPathZeroDatagramLimit(mtu, c.pathZeroDestConnIDLen)
}

func (c *Conn) setPeerDatagramLimit(limit protocol.ByteCount) {
	if q := c.datagramQueue; q != nil {
		q.setPeerFrameLimit(limit, c.version)
	}
}

func (c *Conn) peerDatagramLimit() protocol.ByteCount {
	if q := c.datagramQueue; q != nil {
		return q.effectivePeerFrameLimit()
	}
	return 0
}

func (c *Conn) pruneSinglePathDatagrams(size protocol.ByteCount) {
	if c.datagramQueue == nil || c.emission.packer == nil || c.emission.packer.holdDatagrams ||
		(c.pathCredit != nil && c.pathCredit.hasAdmission()) {
		return
	}
	if c.datagramQueue.Peek() == nil {
		return
	}
	cid, ok := c.activeDestConnID()
	if !ok {
		return
	}
	if room, ok := c.emission.packer.datagramRoomForConnID(cid, size); ok {
		c.datagramQueue.discardOversized(room, c.version)
	}
}
