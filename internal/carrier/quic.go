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
	cfg, err := q.config(peerCredential)
	if err != nil {
		return nil, err
	}
	return quicDial(ctx, substrate, cfg)
}

func (q *quicCarrier) Serve(ctx context.Context, substrate net.Conn, peerCredential []byte) (Pipe, error) {
	cfg, err := q.config(peerCredential)
	if err != nil {
		return nil, err
	}
	return quicAccept(ctx, substrate, cfg)
}

func (q *quicCarrier) config(peerCredential []byte) (quicConfig, error) {
	cfg := quicConfig{Identity: q.id, HandshakeTimeout: q.cfg.HandshakeTimeout}
	if len(peerCredential) != len(cfg.PeerFingerprint) {
		return quicConfig{}, errNoPeerFingerprint
	}
	copy(cfg.PeerFingerprint[:], peerCredential)
	return cfg, nil
}

var errNoPeerFingerprint = errors.New("quic: peer supplied no usable certificate fingerprint")

type quicConfig struct {
	Identity         quicIdentity
	PeerFingerprint  [32]byte
	HandshakeTimeout time.Duration
}

// quicPipe carries each packet in one DATAGRAM frame; the connection opens no streams.
type quicPipe struct {
	pc   *packetConn
	tr   *quic.Transport
	ln   *quic.Listener // accepting side only
	conn *quic.Conn

	closeOnce sync.Once
	closeErr  error
}

func quicDial(ctx context.Context, substrate net.Conn, cfg quicConfig) (*quicPipe, error) {
	return startQUIC(ctx, substrate, cfg, true)
}

func quicAccept(ctx context.Context, substrate net.Conn, cfg quicConfig) (*quicPipe, error) {
	return startQUIC(ctx, substrate, cfg, false)
}

func startQUIC(ctx context.Context, substrate net.Conn, cfg quicConfig, dialing bool) (*quicPipe, error) {
	if len(cfg.Identity.cert.Certificate) == 0 {
		return nil, errors.New("quic: no local identity")
	}
	if cfg.PeerFingerprint == ([32]byte{}) {
		return nil, errNoPeerFingerprint
	}
	timeout := Config{HandshakeTimeout: cfg.HandshakeTimeout}.handshakeTimeout()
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

	pc := newPacketConn(substrate)
	tr := &quic.Transport{Conn: pc}
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		ln   *quic.Listener
		conn *quic.Conn
		err  error
	)
	role := "accept"
	if dialing {
		role = "dial"
		conn, err = tr.Dial(hctx, pc.remote, cfg.Identity.clientTLS(cfg.PeerFingerprint), qcfg)
	} else if ln, err = tr.Listen(cfg.Identity.serverTLS(cfg.PeerFingerprint), qcfg); err == nil {
		conn, err = ln.Accept(hctx)
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("quic: %s: %w", role, err), releaseQUIC(ln, tr, pc))
	}
	if state := conn.ConnectionState(); !state.SupportsDatagrams.Local || !state.SupportsDatagrams.Remote {
		_ = conn.CloseWithError(closeCode, "datagrams unsupported")
		return nil, errors.Join(errors.New("quic: peer did not enable QUIC datagram support"), releaseQUIC(ln, tr, pc))
	}
	return &quicPipe{pc: pc, tr: tr, ln: ln, conn: conn}, nil
}

// releaseQUIC closes the transport first: its Close needs working read deadlines.
func releaseQUIC(ln *quic.Listener, tr *quic.Transport, pc *packetConn) error {
	if ln != nil {
		_ = ln.Close()
	}
	_ = tr.Close()
	return pc.Close()
}

func (q *quicPipe) Send(packet []byte) error { return q.conn.SendDatagram(packet) }

func (q *quicPipe) Recv() ([]byte, error) { return q.conn.ReceiveDatagram(q.conn.Context()) }

func (q *quicPipe) MTU() int { return SessionMTU }

func (q *quicPipe) Close() error {
	q.closeOnce.Do(func() {
		_ = q.conn.CloseWithError(closeCode, "tunnel closed")
		q.closeErr = releaseQUIC(q.ln, q.tr, q.pc)
	})
	return q.closeErr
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
