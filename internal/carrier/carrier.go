// Package carrier runs data planes over a punched substrate; it never imports libp2p, nat or tunnel.
package carrier

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"

	"mtunnel-libp2p/internal/endpoint"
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

// All rungs share one substrate: Link.Close must leave it usable, zero read deadline restored.
type Carrier interface {
	ID() ID
	Dial(ctx context.Context, substrate net.Conn, p Peer) (Link, error)
	Serve(ctx context.Context, substrate net.Conn, p Peer) (Link, error)
}

// Link is a live carrier. Dial sets Opener, Serve sets Acceptor, Close is never nil.
type Link struct {
	Opener   endpoint.Opener
	Acceptor endpoint.Acceptor
	Close    func() error
}

type Peer struct {
	Datagram        bool
	WireGuardKey    [32]byte
	QUICFingerprint [32]byte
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

// Identity is fresh per run. With no CA, peers pin the QUIC Fingerprint.
type Identity struct {
	WireGuardPrivate, WireGuardPublic [32]byte
	Fingerprint                       [32]byte
	cert                              tls.Certificate
}

func NewIdentity() (Identity, error) {
	var id Identity
	wg, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return id, fmt.Errorf("generate WireGuard keypair: %w", err)
	}
	copy(id.WireGuardPrivate[:], wg.Bytes())
	copy(id.WireGuardPublic[:], wg.PublicKey().Bytes())

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return id, fmt.Errorf("generate QUIC key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return id, fmt.Errorf("generate QUIC serial: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "mtunnel"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		return id, fmt.Errorf("create QUIC certificate: %w", err)
	}
	id.cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	id.Fingerprint = sha256.Sum256(der)
	return id, nil
}

// All's order is the cascade order, a wire contract both sides walk independently.
func All(id Identity, cfg Config) []Carrier {
	return []Carrier{wireGuard{id: id, cfg: cfg}, quicCarrier{id: id, cfg: cfg}}
}

// closeAll runs every step so a late ErrSubstrateAbandoned is never hidden.
func closeAll(fns ...func() error) func() error {
	return func() error {
		var errs []error
		for _, fn := range fns {
			errs = append(errs, fn())
		}
		return errors.Join(errs...)
	}
}

func failed(release func() error, cause error) (Link, error) {
	if err := release(); errors.Is(err, ErrSubstrateAbandoned) {
		return Link{}, errors.Join(cause, err)
	}
	return Link{}, cause
}
