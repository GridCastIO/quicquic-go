package quic

import (
	"errors"
	"fmt"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

type ackFrequencyConfig struct {
	enabled          bool
	maxPacketsPerAck int
}

// ConfigureAckFrequencyV1 opts connections using this Config into the QUIC
// Acknowledgment Frequency extension (draft-ietf-quic-ack-frequency-14).
// Configure it before Dial, Listen, or returning the Config from GetConfigForClient.
//
// When enabled, the connection advertises a 1 ms minimum ACK delay and starts
// with ordinary receiver behavior until the peer requests a change. A cap of
// zero only enables receipt of peer requests. A cap of 2, 4, 8 or 16 also lets
// the sender ask an advertising peer to acknowledge groups of up to that many
// ack-eliciting packets, according to the congestion window and measured RTT.
// The peer can acknowledge earlier. Disabling ignores the cap and restores the
// default. Invalid arguments leave the Config unchanged.
//
// Connections selecting this extension must use single-path QUIC and a Transport
// without ConfigureAckThresholdV1. Dial and Listen reject conflicting selections,
// and a conflicting per-client selection causes the server to refuse that connection.
func (c *Config) ConfigureAckFrequencyV1(enabled bool, maxPacketsPerAck int) error {
	if c == nil {
		return errors.New("quic: cannot configure ACK frequency on a nil Config")
	}
	if !enabled {
		c.ackFrequency = ackFrequencyConfig{}
		return nil
	}
	switch maxPacketsPerAck {
	case 0, 2, 4, 8, 16:
		c.ackFrequency = ackFrequencyConfig{enabled: true, maxPacketsPerAck: maxPacketsPerAck}
		return nil
	default:
		return fmt.Errorf("quic: invalid ACK frequency cap %d (want 0, 2, 4, 8 or 16)", maxPacketsPerAck)
	}
}

// admitConnectionConfig checks the effective per-connection selection before
// attaching it to the transport or advertising either extension.
func (t *Transport) admitConnectionConfig(conf *Config) error {
	if conf == nil || !conf.ackFrequency.enabled {
		return t.admitMultipath(conf)
	}
	if conf.multipath.enabled {
		return errors.New("quic: ACK frequency and multipath cannot be selected together")
	}
	t.packetIO.mutex.Lock()
	defer t.packetIO.mutex.Unlock()
	if t.ackThreshold != 0 {
		return errors.New("quic: ACK frequency conflicts with Transport.ConfigureAckThresholdV1")
	}
	// Seal a successful first admission under the same lock as the threshold
	// setter, so it cannot install a conflicting local rule before init.
	if !t.packetIO.started {
		return t.beginPacketIOLocked()
	}
	return nil
}

// Both endpoints authorize incoming requests by advertising the minimum delay
// their own tracker enforces. A peer advertisement only authorizes sending.
func (c *Conn) advertiseAckFrequency(params *wire.TransportParameters) {
	if c.config.ackFrequency.enabled {
		minDelay := protocol.TimerGranularity
		params.MinAckDelay = &minDelay
		c.receivedPacketHandler.EnableAckFrequency(minDelay, c.rttStats)
	}
}
