package quic

import (
	"fmt"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/quicvarint"
)

// Clone clones a Config.
func (c *Config) Clone() *Config {
	copy := *c
	return &copy
}

// acceptedVersions returns the versions that a server accepts. The config may be nil.
func (c *Config) acceptedVersions() []Version {
	if c == nil || len(c.Versions) == 0 {
		return protocol.SupportedVersions
	}
	return c.Versions
}

// handshakeIdleTimeout returns the effective HandshakeIdleTimeout. The config may be nil.
func (c *Config) handshakeIdleTimeout() time.Duration {
	if c == nil || c.HandshakeIdleTimeout == 0 {
		return protocol.DefaultHandshakeIdleTimeout
	}
	return c.HandshakeIdleTimeout
}

func (c *Config) handshakeTimeout() time.Duration {
	return 2 * c.handshakeIdleTimeout()
}

func (c *Config) maxRetryTokenAge() time.Duration {
	return c.handshakeTimeout()
}

// initialPacketSize returns the effective initial packet size.
func (c *Config) initialPacketSize() protocol.ByteCount {
	if c.initialPacketSizeUnset() {
		return protocol.InitialPacketSize
	}
	return protocol.ByteCount(c.InitialPacketSize)
}

// initialPacketSizeUnset reports whether the handshake MTU fallback may lower the
// initial packet size. An explicit size is a floor. This relies on preparation
// keeping InitialPacketSize at 0 when it is unset.
func (c *Config) initialPacketSizeUnset() bool {
	return c.InitialPacketSize == 0
}

func prepareConfig(config *Config) (*Config, error) {
	if config != nil {
		// Check that all QUIC versions are actually supported.
		for _, v := range config.Versions {
			if !protocol.IsValidVersion(v) {
				return nil, fmt.Errorf("invalid QUIC version: %s", v)
			}
		}
	}
	return populateConfig(clipConfig(config)), nil
}

func prepareConfigForClient(config *Config) *Config {
	return populateConfig(clipConfig(config))
}

func clipConfig(config *Config) *Config {
	if config == nil {
		config = &Config{}
	}
	clipped := config.Clone()
	const maxStreams = 1 << 60
	if clipped.MaxIncomingStreams > maxStreams {
		clipped.MaxIncomingStreams = maxStreams
	}
	if clipped.MaxIncomingUniStreams > maxStreams {
		clipped.MaxIncomingUniStreams = maxStreams
	}
	if clipped.InitialStreamReceiveWindow > quicvarint.Max {
		clipped.InitialStreamReceiveWindow = quicvarint.Max
	}
	if clipped.MaxStreamReceiveWindow > quicvarint.Max {
		clipped.MaxStreamReceiveWindow = quicvarint.Max
	}
	if clipped.InitialConnectionReceiveWindow > quicvarint.Max {
		clipped.InitialConnectionReceiveWindow = quicvarint.Max
	}
	if clipped.MaxConnectionReceiveWindow > quicvarint.Max {
		clipped.MaxConnectionReceiveWindow = quicvarint.Max
	}
	if clipped.InitialPacketSize > 0 && clipped.InitialPacketSize < protocol.MinInitialPacketSize {
		clipped.InitialPacketSize = protocol.MinInitialPacketSize
	}
	if clipped.InitialPacketSize > protocol.MaxPacketBufferSize {
		clipped.InitialPacketSize = protocol.MaxPacketBufferSize
	}
	return clipped
}

// populateConfig populates fields in the quic.Config with their default values, if none are set
// it may be called with nil
func populateConfig(config *Config) *Config {
	if config == nil {
		config = &Config{}
	}
	idleTimeout := protocol.DefaultIdleTimeout
	if config.MaxIdleTimeout != 0 {
		idleTimeout = config.MaxIdleTimeout
	}
	initialStreamReceiveWindow := config.InitialStreamReceiveWindow
	if initialStreamReceiveWindow == 0 {
		initialStreamReceiveWindow = protocol.DefaultInitialMaxStreamData
	}
	maxStreamReceiveWindow := config.MaxStreamReceiveWindow
	if maxStreamReceiveWindow == 0 {
		maxStreamReceiveWindow = protocol.DefaultMaxReceiveStreamFlowControlWindow
	}
	initialConnectionReceiveWindow := config.InitialConnectionReceiveWindow
	if initialConnectionReceiveWindow == 0 {
		initialConnectionReceiveWindow = protocol.DefaultInitialMaxData
	}
	maxConnectionReceiveWindow := config.MaxConnectionReceiveWindow
	if maxConnectionReceiveWindow == 0 {
		maxConnectionReceiveWindow = protocol.DefaultMaxReceiveConnectionFlowControlWindow
	}
	maxIncomingStreams := config.MaxIncomingStreams
	if maxIncomingStreams == 0 {
		maxIncomingStreams = protocol.DefaultMaxIncomingStreams
	} else if maxIncomingStreams < 0 {
		maxIncomingStreams = 0
	}
	maxIncomingUniStreams := config.MaxIncomingUniStreams
	if maxIncomingUniStreams == 0 {
		maxIncomingUniStreams = protocol.DefaultMaxIncomingUniStreams
	} else if maxIncomingUniStreams < 0 {
		maxIncomingUniStreams = 0
	}
	return &Config{
		congestionControl:                config.congestionControl,
		ackFrequency:                     config.ackFrequency,
		GetConfigForClient:               config.GetConfigForClient,
		Versions:                         config.acceptedVersions(),
		HandshakeIdleTimeout:             config.handshakeIdleTimeout(),
		MaxIdleTimeout:                   idleTimeout,
		KeepAlivePeriod:                  config.KeepAlivePeriod,
		InitialStreamReceiveWindow:       initialStreamReceiveWindow,
		MaxStreamReceiveWindow:           maxStreamReceiveWindow,
		InitialConnectionReceiveWindow:   initialConnectionReceiveWindow,
		MaxConnectionReceiveWindow:       maxConnectionReceiveWindow,
		AllowConnectionWindowIncrease:    config.AllowConnectionWindowIncrease,
		MaxIncomingStreams:               maxIncomingStreams,
		MaxIncomingUniStreams:            maxIncomingUniStreams,
		TokenStore:                       config.TokenStore,
		EnableDatagrams:                  config.EnableDatagrams,
		multipath:                        config.multipath,
		InitialPacketSize:                config.InitialPacketSize,
		DisablePathMTUDiscovery:          config.DisablePathMTUDiscovery,
		EnableStreamResetPartialDelivery: config.EnableStreamResetPartialDelivery,
		Allow0RTT:                        config.Allow0RTT,
		Tracer:                           config.Tracer,
	}
}
