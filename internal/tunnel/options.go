// Package tunnel orchestrates the host and client roles: negotiation, paths, sessions, control.
package tunnel

import (
	"time"

	"mtunnel-libp2p/internal/p2p"
)

const (
	// An upper bound, not a fixed wait.
	networkStabilizationDelay = 20 * time.Second
	// Bounds each negotiate phase so a stalled peer cannot hang startup or pin a host handler.
	negotiateTimeout = 10 * time.Second
	// Also covers the peer's ICE gathering.
	punchExchangeTimeout = 20 * time.Second
	// Covers a direct-first data stream's wait for a direct connection and then its relay fallback.
	floorStartTimeout     = time.Minute
	floorHandshakeTimeout = negotiateTimeout
	// MaxDirectTimeout caps -direct-timeout: a direct-first data stream waits that long and then up
	// to p2p's streamOpenTimeout (30s) for its relay fallback, and the sum must fit floorStartTimeout,
	// which the host's floor Listen bound also covers.
	MaxDirectTimeout = 25 * time.Second

	// The punched path crosses real networks: 1280 leaves room for tunnel and PPPoE headers below a
	// 1500-byte MTU. The floor's packets ride a reliable libp2p stream, so they take quicnet's largest.
	punchPacketSize = 1280
	floorPacketSize = 1452

	// A second attempt recovers probabilistic NAT failures; past that they are structural.
	DefaultPunchAttempts uint8 = 2
	// DefaultHandshakeTimeout bounds the QUIC handshake over the punched path.
	DefaultHandshakeTimeout = 6 * time.Second
	// MaxHandshakeTimeout bounds the handshake timeout a peer can ask for in its Hello, and so how
	// long it can hold a host handler on the punched path.
	MaxHandshakeTimeout = time.Minute
)

type Options struct {
	P2P p2p.Config

	STUNServers        []string
	PunchTimeout       time.Duration
	PunchGatherTimeout time.Duration
	PunchAttempts      uint8
	HandshakeTimeout   time.Duration
}
