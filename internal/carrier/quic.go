package carrier

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"mtunnel-libp2p/internal/endpoint"
)

const (
	alpn               = "mtunnel/2"
	quicKeepAlive      = 15 * time.Second
	quicMaxIdle        = 60 * time.Second
	maxIncomingStreams = 1024
	closeCode          = 0
	muxDrainTimeout    = 2 * time.Second
)

type quicCarrier struct {
	id  Identity
	cfg Config
}

func (quicCarrier) ID() ID { return QUIC }

func (q quicCarrier) Dial(ctx context.Context, substrate net.Conn, p Peer) (Link, error) {
	t, err := quicDial(ctx, substrate, q.config(p))
	if err != nil {
		return Link{}, err
	}
	return Link{Opener: t, Close: t.Close}, nil
}

func (q quicCarrier) Serve(ctx context.Context, substrate net.Conn, p Peer) (Link, error) {
	t, err := quicAccept(ctx, substrate, q.config(p))
	if err != nil {
		return Link{}, err
	}
	return Link{Acceptor: t, Close: t.Close}, nil
}

func (q quicCarrier) config(p Peer) quicConfig {
	return quicConfig{
		Identity:         q.id,
		PeerFingerprint:  p.QUICFingerprint,
		Datagrams:        p.Datagram,
		HandshakeTimeout: q.cfg.HandshakeTimeout,
	}
}

type quicConfig struct {
	Identity         Identity
	PeerFingerprint  [32]byte
	Datagrams        bool
	HandshakeTimeout time.Duration
}

type quicTunnel struct {
	pc    *packetConn
	tr    *quic.Transport
	ln    *quic.Listener // accepting side only
	conn  *quic.Conn
	mux   *flowMux
	codec *datagramCodec

	closeOnce sync.Once
	closeErr  error
}

func quicDial(ctx context.Context, substrate net.Conn, cfg quicConfig) (*quicTunnel, error) {
	return startQUIC(ctx, substrate, cfg, true)
}

func quicAccept(ctx context.Context, substrate net.Conn, cfg quicConfig) (*quicTunnel, error) {
	return startQUIC(ctx, substrate, cfg, false)
}

func startQUIC(ctx context.Context, substrate net.Conn, cfg quicConfig, dialing bool) (*quicTunnel, error) {
	if len(cfg.Identity.cert.Certificate) == 0 {
		return nil, errors.New("quic: no local identity")
	}
	if cfg.PeerFingerprint == ([32]byte{}) {
		return nil, errors.New("quic: peer supplied no certificate fingerprint")
	}
	timeout := Config{HandshakeTimeout: cfg.HandshakeTimeout}.handshakeTimeout()
	qcfg := &quic.Config{
		EnableDatagrams:      cfg.Datagrams,
		HandshakeIdleTimeout: timeout,
		KeepAlivePeriod:      quicKeepAlive,
		MaxIdleTimeout:       quicMaxIdle,
		MaxIncomingStreams:   maxIncomingStreams,
		// No DF bit on the substrate: PMTU discovery could only blackhole.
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
	if state := conn.ConnectionState(); cfg.Datagrams && (!state.SupportsDatagrams.Local || !state.SupportsDatagrams.Remote) {
		_ = conn.CloseWithError(closeCode, "datagrams unsupported")
		_ = releaseQUIC(ln, tr, pc)
		return nil, errors.New("quic: peer did not enable QUIC datagram support")
	}

	t := &quicTunnel{pc: pc, tr: tr, ln: ln, conn: conn}
	if cfg.Datagrams {
		t.codec = newDatagramCodec(conn.SendDatagram, func() ([]byte, error) {
			return conn.ReceiveDatagram(conn.Context())
		})
		t.mux = newFlowMux(muxConfig{Send: t.codec.Send, Recv: t.codec.Recv, Dialing: dialing})
	}
	return t, nil
}

// releaseQUIC closes the transport first: its Close needs working read deadlines.
func releaseQUIC(ln *quic.Listener, tr *quic.Transport, pc *packetConn) error {
	if ln != nil {
		_ = ln.Close()
	}
	_ = tr.Close()
	return pc.Close()
}

func (t *quicTunnel) OpenStream(ctx context.Context) (endpoint.Stream, error) {
	if t.mux != nil {
		return t.mux.OpenStream(ctx)
	}
	s, err := t.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("quic: open stream: %w", err)
	}
	return quicStream{s}, nil
}

func (t *quicTunnel) AcceptStream(ctx context.Context) (endpoint.Stream, error) {
	if t.mux != nil {
		return t.mux.AcceptStream(ctx)
	}
	s, err := t.conn.AcceptStream(ctx)
	if err != nil {
		return nil, fmt.Errorf("quic: accept stream: %w", err)
	}
	return quicStream{s}, nil
}

func (t *quicTunnel) Close() error {
	t.closeOnce.Do(func() {
		_ = t.conn.CloseWithError(closeCode, "tunnel closed")
		if t.mux != nil {
			t.codec.Close()
			_ = t.mux.Close()
			timer := time.NewTimer(muxDrainTimeout)
			select {
			case <-t.mux.Done():
			case <-timer.C:
			}
			timer.Stop()
		}
		if t.ln != nil {
			_ = t.ln.Close()
		}
		t.closeErr = errors.Join(t.tr.Close(), t.pc.Close())
	})
	return t.closeErr
}

type quicStream struct{ *quic.Stream }

func (s quicStream) CloseWrite() error { return s.Stream.Close() }

// Close ends both halves, as libp2p's does, so a parked reader is released.
func (s quicStream) Close() error {
	s.Stream.CancelRead(closeCode)
	return s.Stream.Close()
}

func (s quicStream) Reset() error {
	s.Stream.CancelWrite(closeCode)
	s.Stream.CancelRead(closeCode)
	return nil
}

func (id Identity) clientTLS(peer [32]byte) *tls.Config {
	return &tls.Config{
		Certificates:          []tls.Certificate{id.cert},
		NextProtos:            []string{alpn},
		MinVersion:            tls.VersionTLS13,
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: pinnedTo(peer),
	}
}

func (id Identity) serverTLS(peer [32]byte) *tls.Config {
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
