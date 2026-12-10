// Package carrier turns a punched substrate into a packet pipe; it never imports libp2p, nat, vnet or tunnel.
package carrier

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

type ID string

const (
	WireGuard ID = "wireguard"
	QUIC      ID = "quic"
	// Libp2p is the floor. It needs no substrate, so it has no Carrier.
	Libp2p ID = "libp2p"
)

// DefaultHandshakeTimeout covers one of wireguard-go's 5s handshake retransmits.
const DefaultHandshakeTimeout = 6 * time.Second

const closeGrace = time.Second

// ErrSubstrateAbandoned means a teardown closed the shared substrate, so no later carrier can run.
var ErrSubstrateAbandoned = errors.New("carrier: substrate abandoned")

// SessionMTU is the netstack MTU of every session, whatever pipe carries it: no larger than the
// smallest pipe's MTU, so a pipe could be swapped under a live netstack without renegotiating.
const SessionMTU = 1200

// Pipe carries whole IP packets between the two session netstacks. Delivery is unreliable: a
// packet may be dropped, never split or merged. Send does not retain its argument. An error
// from Send or Recv means the pipe is closed or dead; Close is idempotent.
type Pipe interface {
	Send(packet []byte) error
	Recv() ([]byte, error)
	// MTU is the largest packet Send accepts.
	MTU() int
	Close() error
}

// All rungs share one substrate: Pipe.Close must leave it usable, zero read deadline restored.
// Each carrier generates its own credential, nothing persisted; negotiation carries it to the
// peer over the Noise-authenticated stream and hands the peer's back as peerCredential, which
// may be empty or malformed and must be refused rather than used.
type Carrier interface {
	ID() ID
	Credential() []byte
	Dial(ctx context.Context, substrate net.Conn, peerCredential []byte) (Pipe, error)
	Serve(ctx context.Context, substrate net.Conn, peerCredential []byte) (Pipe, error)
}

type Config struct {
	HandshakeTimeout time.Duration // zero means DefaultHandshakeTimeout
	Diagnostic       bool
}

func (c Config) handshakeTimeout() time.Duration {
	if c.HandshakeTimeout <= 0 {
		return DefaultHandshakeTimeout
	}
	return c.HandshakeTimeout
}

// registry's order is the cascade order, a wire contract both sides walk independently.
var registry = []struct {
	id  ID
	new func(Config) (Carrier, error)
}{
	{WireGuard, newWireGuard},
	{QUIC, newQUIC},
}

// IDs is the cascade order, without building any carrier.
func IDs() []ID {
	ids := make([]ID, len(registry))
	for i, r := range registry {
		ids[i] = r.id
	}
	return ids
}

// All builds every carrier in cascade order, each with a fresh credential.
func All(cfg Config) ([]Carrier, error) {
	carriers := make([]Carrier, len(registry))
	for i, r := range registry {
		c, err := r.new(cfg)
		if err != nil {
			return nil, fmt.Errorf("build %s carrier: %w", r.id, err)
		}
		carriers[i] = c
	}
	return carriers, nil
}

func failed(release func() error, cause error) (Pipe, error) {
	if err := release(); errors.Is(err, ErrSubstrateAbandoned) {
		return nil, errors.Join(cause, err)
	}
	return nil, cause
}
