package carrier

import (
	"context"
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
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	alpn          = "mtunnel/3"
	quicKeepAlive = 15 * time.Second
	quicMaxIdle   = 60 * time.Second
	closeCode     = 0
)

type quicCarrier struct {
	id  quicIdentity
	cfg Config
}

// With no CA, the peer pins fingerprint, the SHA-256 of the certificate.
type quicIdentity struct {
	cert        tls.Certificate
	fingerprint [32]byte
}

func newQUIC(cfg Config) (Carrier, error) {
	id, err := newQUICIdentity()
	if err != nil {
		return nil, err
	}
	return &quicCarrier{id: id, cfg: cfg}, nil
}

func newQUICIdentity() (quicIdentity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return quicIdentity{}, fmt.Errorf("generate QUIC key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return quicIdentity{}, fmt.Errorf("generate QUIC serial: %w", err)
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
		return quicIdentity{}, fmt.Errorf("create QUIC certificate: %w", err)
	}
	return quicIdentity{
		cert:        tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv},
		fingerprint: sha256.Sum256(der),
	}, nil
}

func (*quicCarrier) ID() ID { return QUIC }

func (q *quicCarrier) Credential() []byte { return q.id.fingerprint[:] }

func (q *quicCarrier) Dial(ctx context.Context, substrate net.Conn, peerCredential []byte) (Pipe, error) {
	return q.start(ctx, substrate, peerCredential, true)
}

func (q *quicCarrier) Serve(ctx context.Context, substrate net.Conn, peerCredential []byte) (Pipe, error) {
	return q.start(ctx, substrate, peerCredential, false)
}

var errNoPeerFingerprint = errors.New("quic: peer supplied no usable certificate fingerprint")

func (q *quicCarrier) start(ctx context.Context, substrate net.Conn, peerCredential []byte, dialing bool) (Pipe, error) {
	var peer [32]byte
	if len(peerCredential) != len(peer) {
		return nil, errNoPeerFingerprint
	}
	copy(peer[:], peerCredential)

	timeout := q.cfg.handshakeTimeout()
	qcfg := &quic.Config{
		EnableDatagrams:       true,
		HandshakeIdleTimeout:  timeout,
		KeepAlivePeriod:       quicKeepAlive,
		MaxIdleTimeout:        quicMaxIdle,
		MaxIncomingStreams:    -1,
		MaxIncomingUniStreams: -1,
		// No DF bit on the substrate: PMTU discovery could only blackhole. The packet size stays
		// at quic-go's 1280-byte initial size, which is what bounds SessionMTU.
		DisablePathMTUDiscovery: true,
	}
	p := &quicPipe{pc: newPacketConn(substrate)}
	p.tr = &quic.Transport{Conn: p.pc}
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var err error
	if dialing {
		p.conn, err = p.tr.Dial(hctx, p.pc.remote, q.id.clientTLS(peer), qcfg)
	} else if p.ln, err = p.tr.Listen(q.id.serverTLS(peer), qcfg); err == nil {
		p.conn, err = p.ln.Accept(hctx)
	}
	if err != nil {
		_ = p.Close()
		return nil, fmt.Errorf("quic: %w", err)
	}
	return p, nil
}

// quicPipe carries each packet in one DATAGRAM frame; the connection opens no streams.
type quicPipe struct {
	pc   *packetConn
	tr   *quic.Transport
	ln   *quic.Listener // accepting side only
	conn *quic.Conn

	closeOnce sync.Once
}

func (q *quicPipe) Send(packet []byte) error { return q.conn.SendDatagram(packet) }

func (q *quicPipe) Recv() ([]byte, error) { return q.conn.ReceiveDatagram(q.conn.Context()) }

// The substrate closes before the transport: Transport.Close wakes its read loop with a read
// deadline, which a substrate lease ignores, and then waits for that loop to exit.
func (q *quicPipe) Close() error {
	q.closeOnce.Do(func() {
		if q.conn != nil {
			_ = q.conn.CloseWithError(closeCode, "tunnel closed")
		}
		if q.ln != nil {
			_ = q.ln.Close()
		}
		_ = q.pc.Close()
		_ = q.tr.Close()
	})
	return nil
}

func (id quicIdentity) clientTLS(peer [32]byte) *tls.Config {
	return &tls.Config{
		Certificates:          []tls.Certificate{id.cert},
		NextProtos:            []string{alpn},
		MinVersion:            tls.VersionTLS13,
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: pinnedTo(peer),
	}
}

func (id quicIdentity) serverTLS(peer [32]byte) *tls.Config {
	cfg := id.clientTLS(peer)
	cfg.ClientAuth = tls.RequireAnyClientCert
	return cfg
}

// pinnedTo replaces the chain check InsecureSkipVerify disables; it must never be dropped.
func pinnedTo(want [32]byte) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("quic: peer presented no certificate")
		}
		got := sha256.Sum256(rawCerts[0])
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			return fmt.Errorf("quic: peer certificate fingerprint %x does not match the pinned %x", got[:8], want[:8])
		}
		return nil
	}
}
