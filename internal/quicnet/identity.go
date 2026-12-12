package quicnet

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"time"
)

const alpn = "mtunnel/4"

// Identity is one run's QUIC certificate, self-signed and never persisted. With no CA, the
// peer pins Fingerprint, the certificate's SHA-256, which it must learn over a channel that is
// already authenticated.
type Identity struct {
	cert        tls.Certificate
	Fingerprint [32]byte
}

// NewIdentity generates a fresh Ed25519 certificate.
func NewIdentity() (Identity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, fmt.Errorf("quicnet: generate key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return Identity{}, fmt.Errorf("quicnet: generate serial: %w", err)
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
		return Identity{}, fmt.Errorf("quicnet: create certificate: %w", err)
	}
	return Identity{
		cert:        tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv},
		Fingerprint: sha256.Sum256(der),
	}, nil
}

// tlsConfig offers and accepts only the hybrid post-quantum key exchange, so a peer that cannot
// do X25519MLKEM768 fails the handshake instead of downgrading to a classical one.
func (id Identity) tlsConfig(peer [32]byte, host bool) *tls.Config {
	cfg := &tls.Config{
		Certificates:          []tls.Certificate{id.cert},
		NextProtos:            []string{alpn},
		MinVersion:            tls.VersionTLS13,
		MaxVersion:            tls.VersionTLS13,
		CurvePreferences:      []tls.CurveID{tls.X25519MLKEM768},
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: pinnedTo(peer),
	}
	if host {
		cfg.ClientAuth = tls.RequireAnyClientCert
	}
	return cfg
}

// pinnedTo replaces the chain check InsecureSkipVerify disables; it must never be dropped.
func pinnedTo(want [32]byte) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("quicnet: peer presented no certificate")
		}
		got := sha256.Sum256(rawCerts[0])
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			return fmt.Errorf("quicnet: peer certificate fingerprint %x does not match the pinned %x", got[:8], want[:8])
		}
		return nil
	}
}
