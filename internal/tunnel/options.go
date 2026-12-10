// Package tunnel orchestrates the host and client roles: negotiation, cascade, sessions, control.
package tunnel

import (
	"time"

	"mtunnel-libp2p/internal/carrier"
	"mtunnel-libp2p/internal/p2p"
)

const (
	// An upper bound, not a fixed wait.
	networkStabilizationDelay = 20 * time.Second
	// Bounds each negotiate phase so a stalled peer cannot hang startup or pin a host handler.
	negotiateTimeout = 10 * time.Second
	// Also covers the peer's ICE gathering.
	punchExchangeTimeout = 20 * time.Second

	// A second attempt recovers probabilistic NAT failures; past that they are structural.
	DefaultPunchAttempts uint8 = 2
)

const DefaultHandshakeTimeout = carrier.DefaultHandshakeTimeout

type Options struct {
	P2P p2p.Config

	STUNServers        []string
	PunchTimeout       time.Duration
	PunchGatherTimeout time.Duration
	PunchAttempts      uint8
	HandshakeTimeout   time.Duration
}
