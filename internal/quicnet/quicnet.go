// Package quicnet runs one session as one QUIC connection over a packet Pipe: each TCP conn is a
// bidirectional stream, and UDP flows ride DATAGRAM frames, fragmented when a payload exceeds one
// packet. The client always dials and the host always listens. Endpoints see only net.Conn.
package quicnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"mtunnel-libp2p/internal/endpoint"
)

const (
	quicMaxIdle       = 60 * time.Second
	quicKeepAlive     = 15 * time.Second
	hostMaxStreams    = 1024
	connCloseCode     = 0
	datagramProbeSize = 1 << 16

	// quic-go clamps InitialPacketSize to this range; refusing anything outside it keeps the
	// configured size the one actually used.
	minPacketSize = 1200
	maxPacketSize = 1452
	// quic-go's own conservative per-packet overhead: a type byte, the longest connection ID, and
	// the AEAD tag.
	packetOverhead = 1 + 20 + 16
)

// Config is one end's half of a session. PeerFingerprint must come from a channel already
// authenticated to the peer: it is the session's entire trust anchor.
type Config struct {
	Identity        Identity
	PeerFingerprint [32]byte
	// PacketSize is the size of every QUIC packet, 1200 to 1452; path MTU discovery is off, so
	// it never changes.
	PacketSize uint16
	// HandshakeTimeout bounds the handshake; zero leaves it to ctx and quic-go's default.
	HandshakeTimeout time.Duration
}

var (
	errNoIdentity    = errors.New("quicnet: config has no identity")
	errBadPacketSize = fmt.Errorf("quicnet: packet size must be %d to %d", minPacketSize, maxPacketSize)
)

func quicConfig(cfg Config, host bool) *quic.Config {
	incoming := int64(-1)
	if host {
		incoming = hostMaxStreams
	}
	return &quic.Config{
		HandshakeIdleTimeout:    cfg.HandshakeTimeout,
		MaxIdleTimeout:          quicMaxIdle,
		KeepAlivePeriod:         quicKeepAlive,
		MaxIncomingStreams:      incoming,
		MaxIncomingUniStreams:   -1,
		InitialPacketSize:       cfg.PacketSize,
		DisablePathMTUDiscovery: true,
		EnableDatagrams:         true,
	}
}

// session is the connection and everything under it, closed in one fixed order.
type session struct {
	pipe      Pipe
	tr        *quic.Transport
	conn      *quic.Conn
	sender    *datagramSender
	closeOnce sync.Once
}

// establish owns pipe: on failure, everything including pipe is closed.
func establish(ctx context.Context, pipe Pipe, cfg Config, host bool) (*session, error) {
	s := &session{pipe: pipe, tr: &quic.Transport{Conn: &pipePacketConn{pipe: pipe}}}
	if len(cfg.Identity.cert.Certificate) == 0 {
		s.close()
		return nil, errNoIdentity
	}
	if cfg.PacketSize < minPacketSize || cfg.PacketSize > maxPacketSize {
		s.close()
		return nil, errBadPacketSize
	}
	if cfg.HandshakeTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.HandshakeTimeout)
		defer cancel()
	}
	tlsConf, qcfg := cfg.Identity.tlsConfig(cfg.PeerFingerprint, host), quicConfig(cfg, host)

	var err error
	if host {
		var ln *quic.Listener
		if ln, err = s.tr.Listen(tlsConf, qcfg); err == nil {
			s.conn, err = ln.Accept(ctx)
			// A session is one connection, and an accepted one outlives its listener.
			_ = ln.Close()
		}
	} else {
		s.conn, err = s.tr.Dial(ctx, peerAddr, tlsConf, qcfg)
	}
	if err == nil {
		s.sender, err = newDatagramSender(s.conn, cfg.PacketSize)
	}
	if err != nil {
		s.close()
		return nil, fmt.Errorf("quicnet: %w", err)
	}
	return s, nil
}

// newDatagramSender probes the datagram limit once: with path MTU discovery off, the packet size
// and so the limit stay fixed for the connection's life. The probe is too large to be queued.
//
// The probe is capped at the payload estimate for packetSize. quic-go v0.59 replaces that
// estimate with the raw packet size once it handles an ACK for a 1-RTT packet, so a probe taken
// after that overstates the limit by the packet overhead, and frames that large are discarded
// silently when packed.
func newDatagramSender(conn *quic.Conn, packetSize uint16) (*datagramSender, error) {
	err := conn.SendDatagram(make([]byte, datagramProbeSize))
	var tooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &tooLarge) {
		return nil, fmt.Errorf("probe datagram limit: got %v, want a DatagramTooLargeError", err)
	}
	limit := min(int(tooLarge.MaxDatagramPayloadSize), int(packetSize)-packetOverhead)
	return &datagramSender{send: conn.SendDatagram, limit: limit}, nil
}

// Done is closed once the connection has ended, for whatever reason; the session carries
// nothing after it.
func (s *session) Done() <-chan struct{} { return s.conn.Context().Done() }

// close releases the pipe before the transport: Transport.Close waits for its read loop, which
// only a closed pipe releases.
func (s *session) close() {
	s.closeOnce.Do(func() {
		if s.conn != nil {
			_ = s.conn.CloseWithError(connCloseCode, "session closed")
		}
		_ = s.pipe.Close()
		_ = s.tr.Close()
	})
}

// Client is the client's end of a session: it dials conns to the host's forwarded service.
type Client struct {
	*session
	flows  *clientFlows
	reader sync.WaitGroup
}

// Dial runs the client's handshake over pipe and owns pipe from then on, failure included.
func Dial(ctx context.Context, pipe Pipe, cfg Config) (*Client, error) {
	s, err := establish(ctx, pipe, cfg, false)
	if err != nil {
		return nil, err
	}
	c := &Client{session: s, flows: newClientFlows(s.conn, s.sender)}
	c.reader.Go(c.flows.read)
	return c, nil
}

// Dial opens a conn to the host's service. A TCP conn is one stream; a UDP conn is one flow
// that keeps message boundaries.
func (c *Client) Dial(ctx context.Context, network endpoint.Network) (net.Conn, error) {
	switch network {
	case endpoint.TCP:
		return openStream(ctx, c.conn)
	case endpoint.UDP:
		return c.flows.dial()
	default:
		return nil, fmt.Errorf("quicnet: dial %s: %w", network, errors.ErrUnsupported)
	}
}

// Close ends the connection and every conn on it, then releases the pipe.
func (c *Client) Close() error {
	c.session.close()
	c.reader.Wait()
	return nil
}

// Host is the host's end of a session: it accepts conns to the forwarded service.
type Host struct {
	*session
	ln net.Listener
}

// Listen runs the host's handshake over pipe and owns pipe from then on, failure included.
func Listen(ctx context.Context, pipe Pipe, network endpoint.Network, cfg Config) (*Host, error) {
	if network != endpoint.TCP && network != endpoint.UDP {
		_ = pipe.Close()
		return nil, fmt.Errorf("quicnet: listen %s: %w", network, errors.ErrUnsupported)
	}
	s, err := establish(ctx, pipe, cfg, true)
	if err != nil {
		return nil, err
	}
	h := &Host{session: s}
	if network == endpoint.TCP {
		h.ln = newStreamListener(s.conn)
	} else {
		h.ln = endpoint.NewFlowListener(newHostDatagrams(s.conn, s.sender))
	}
	return h, nil
}

// Accept returns the next conn; a UDP one is one client flow.
func (h *Host) Accept() (net.Conn, error) { return h.ln.Accept() }

// Close stops accepting, ends the connection and every conn on it, then releases the pipe.
func (h *Host) Close() error {
	_ = h.ln.Close()
	h.session.close()
	return nil
}
