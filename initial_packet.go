package quic

import (
	"net"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/handshake"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

// InitialPacketStatusV1 is what [CheckInitialPacketV1] finds in a datagram.
type InitialPacketStatusV1 uint8

const (
	// InitialPacketInvalidV1 reports that a server would not start a connection for the datagram.
	// This includes an Initial with a Retry token that is too old or names another address, which a server
	// answers with INVALID_TOKEN if at all. The datagram can still belong to a connection, for example as
	// a 0-RTT packet.
	InitialPacketInvalidV1 InitialPacketStatusV1 = iota
	// InitialPacketWithoutTokenV1 reports a valid first packet that doesn't prove the client's address.
	// It has no token, or one that a server ignores: a token that doesn't decode with the key, or one from
	// an earlier connection that is too old or names another address.
	InitialPacketWithoutTokenV1
	// InitialPacketWithTokenV1 reports a valid first packet with a token that a server would accept now.
	// The token proves the client's IP address, but not its port.
	InitialPacketWithTokenV1
)

// CheckInitialPacketV1 says what a server would find in a client's first packet.
// It is for programs that read datagrams from a socket of their own and have to decide about one
// before a [Transport] sees it, for example whether to open a connected socket for the client.
// It keeps no state, sends nothing and doesn't change the datagram.
//
// The key and maxTokenAge are the server's [Transport.TokenGeneratorKey] and [Transport.MaxTokenAge],
// and conf is the config that it listens with. A zero maxTokenAge and a nil conf mean the defaults.
//
// The datagram has to be whole, and remote is the address that it came from. Pass a [*net.UDPAddr] with
// the IP address in the form that the server's socket reports: to a token, an IPv4 address and the same
// address mapped to IPv6 are different. It must not be nil.
//
// The result covers the header of the first packet and its token. A server can still ask for a Retry or
// refuse the connection for other reasons, such as its setup limits or [Config.GetConfigForClient].
// A Transport may read only the first 1452 bytes of a datagram, and a server then drops a longer Initial.
func CheckInitialPacketV1(key TokenGeneratorKey, conf *Config, maxTokenAge time.Duration, datagram []byte, remote net.Addr) InitialPacketStatusV1 {
	kind, hdr, _ := classifyFirstPacket(datagram, conf.acceptedVersions())
	if kind != firstPacketInitial {
		return InitialPacketInvalidV1
	}
	token, refused := checkInitialToken(
		handshake.NewTokenGenerator(key),
		hdr.Token,
		remote,
		conf.maxRetryTokenAge(),
		maxTokenAgeOrDefault(maxTokenAge),
	)
	switch {
	case refused:
		return InitialPacketInvalidV1
	case token == nil:
		return InitialPacketWithoutTokenV1
	default:
		return InitialPacketWithTokenV1
	}
}

// A firstPacketKind says whether a datagram that belongs to no connection can start one, or why it can't.
type firstPacketKind uint8

const (
	firstPacketInitial firstPacketKind = iota + 1
	firstPacketVersionNegotiation
	firstPacketShortHeader
	firstPacketVersionCut
	firstPacketVersionUnsupported
	firstPacket0RTT
	firstPacketMalformed
	firstPacketInitialTooSmall
	firstPacketInitialConnIDTooShort
	firstPacketOtherType
)

// classifyFirstPacket holds the rules for the first packet of a connection.
// The server and [CheckInitialPacketV1] share them.
// The header is only set if it could be parsed, and its token is a part of data.
// The error is only set for [firstPacketMalformed].
func classifyFirstPacket(data []byte, versions []Version) (firstPacketKind, *wire.Header, error) {
	if len(data) == 0 || !wire.IsLongHeaderPacket(data[0]) {
		return firstPacketShortHeader, nil, nil
	}
	if wire.IsVersionNegotiationPacket(data) {
		return firstPacketVersionNegotiation, nil, nil
	}
	v, err := wire.ParseVersion(data)
	if err != nil {
		return firstPacketVersionCut, nil, nil
	}
	if !protocol.IsSupportedVersion(versions, v) {
		return firstPacketVersionUnsupported, nil, nil
	}
	if wire.Is0RTTPacket(data) {
		return firstPacket0RTT, nil, nil
	}
	hdr, _, _, err := wire.ParsePacketNoCopy(data)
	if err != nil {
		return firstPacketMalformed, nil, err
	}
	if hdr.Type != protocol.PacketTypeInitial {
		return firstPacketOtherType, hdr, nil
	}
	if len(data) < protocol.MinInitialPacketSize {
		return firstPacketInitialTooSmall, hdr, nil
	}
	if len(hdr.Token) == 0 && hdr.DestConnectionID.Len() < protocol.MinConnectionIDLenInitial {
		return firstPacketInitialConnIDTooShort, hdr, nil
	}
	return firstPacketInitial, hdr, nil
}

// checkInitialToken holds the rules for the token of an Initial.
// The server and [CheckInitialPacketV1] share them.
// It returns the token if it proves the remote address, and nil if the packet counts as one without a token.
// Only a Retry token is refused, if it is too old or names another address: the server starts no
// connection and may answer with INVALID_TOKEN. Other tokens that prove nothing are ignored.
func checkInitialToken(
	generator *handshake.TokenGenerator,
	encoded []byte,
	remote net.Addr,
	maxRetryTokenAge, maxTokenAge time.Duration,
) (_ *handshake.Token, refused bool) {
	token, err := generator.DecodeToken(encoded)
	if err != nil || token == nil {
		return nil, false
	}
	maxAge := maxTokenAge
	if token.IsRetryToken {
		maxAge = maxRetryTokenAge
	}
	if !token.ValidateRemoteAddr(remote) || time.Since(token.SentTime) > maxAge {
		return nil, token.IsRetryToken
	}
	return token, false
}
