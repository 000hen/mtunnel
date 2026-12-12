package quicnet

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"mtunnel-libp2p/internal/endpoint"
)

func TestHandshakePinsHybridKEM(t *testing.T) {
	t.Parallel()
	clientPipe, hostPipe := memPipePair(linkOpts{})
	client, host := sessionPair(t, clientPipe, hostPipe, endpoint.TCP, 1280)
	for name, s := range map[string]*session{"client": client.session, "host": host.session} {
		state := s.conn.ConnectionState().TLS
		if state.CurveID != tls.X25519MLKEM768 {
			t.Errorf("%s key exchange = %v, want X25519MLKEM768", name, state.CurveID)
		}
		if state.Version != tls.VersionTLS13 {
			t.Errorf("%s TLS version = %#x, want TLS 1.3", name, state.Version)
		}
		if state.NegotiatedProtocol != alpn {
			t.Errorf("%s ALPN = %q, want %q", name, state.NegotiatedProtocol, alpn)
		}
	}
}

// rawEnd is one end of a handshake driven straight through quic-go, so a test can give it a TLS
// config the package itself would never build. It returns nil only if the connection is still up
// when ctx ends.
func rawEnd(ctx context.Context, t *testing.T, pipe Pipe, tlsConf *tls.Config, host bool) error {
	t.Helper()
	tr := &quic.Transport{Conn: &pipePacketConn{pipe: pipe}}
	defer func() {
		_ = pipe.Close()
		_ = tr.Close()
	}()
	qcfg := quicConfig(Config{PacketSize: 1280}, host)
	var conn *quic.Conn
	var err error
	if host {
		var ln *quic.Listener
		if ln, err = tr.Listen(tlsConf, qcfg); err == nil {
			defer ln.Close()
			conn, err = ln.Accept(ctx)
		}
	} else {
		conn, err = tr.Dial(ctx, peerAddr, tlsConf, qcfg)
	}
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	// In TLS 1.3 a client completes its handshake before the host has checked the client's
	// certificate, so a refused client learns of it only when the host closes the connection.
	select {
	case <-conn.Context().Done():
		return context.Cause(conn.Context())
	case <-ctx.Done():
		return nil
	}
}

// A refused handshake never completes, so the refusing end sees only its own timeout.
const refusedHandshakeTimeout = 1500 * time.Millisecond

// Every refusal below must fail on both ends: a peer that differs from a good one only in its
// key exchange, or that holds a certificate other than the pinned one.
func TestHandshakeRefusals(t *testing.T) {
	t.Parallel()
	classical := func(cfg *tls.Config) *tls.Config {
		cfg.CurvePreferences = []tls.CurveID{tls.X25519}
		return cfg
	}
	for _, tc := range []struct {
		name string
		// rawHost puts the odd peer on the host side; otherwise it is the client.
		rawHost bool
		odd     func(self Identity, peer [32]byte, host bool) *tls.Config
	}{
		{"classical-only client", false, func(self Identity, peer [32]byte, host bool) *tls.Config {
			return classical(self.tlsConfig(peer, host))
		}},
		{"classical-only host", true, func(self Identity, peer [32]byte, host bool) *tls.Config {
			return classical(self.tlsConfig(peer, host))
		}},
		{"client with an unpinned certificate", false, func(_ Identity, peer [32]byte, host bool) *tls.Config {
			return newTestIdentity(t).tlsConfig(peer, host)
		}},
		{"host with an unpinned certificate", true, func(_ Identity, peer [32]byte, host bool) *tls.Config {
			return newTestIdentity(t).tlsConfig(peer, host)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			oddID, goodID := newTestIdentity(t), newTestIdentity(t)
			oddPipe, goodPipe := memPipePair(linkOpts{})
			ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
			defer cancel()

			rawErr := make(chan error, 1)
			go func() {
				rawCtx, rawCancel := context.WithTimeout(ctx, refusedHandshakeTimeout)
				defer rawCancel()
				rawErr <- rawEnd(rawCtx, t, oddPipe, tc.odd(oddID, goodID.Fingerprint, tc.rawHost), tc.rawHost)
			}()

			cfg := Config{Identity: goodID, PeerFingerprint: oddID.Fingerprint, PacketSize: 1280, HandshakeTimeout: refusedHandshakeTimeout}
			var err error
			if tc.rawHost {
				var c *Client
				if c, err = Dial(ctx, goodPipe, cfg); err == nil {
					_ = c.Close()
				}
			} else {
				var h *Host
				if h, err = Listen(ctx, goodPipe, endpoint.TCP, cfg); err == nil {
					_ = h.Close()
				}
			}
			if err == nil {
				t.Error("the package's end completed the handshake")
			}
			if err := <-rawErr; err == nil {
				t.Error("the odd peer's connection survived")
			}
		})
	}
}

func TestEstablishRefusesBadConfig(t *testing.T) {
	t.Parallel()
	id := newTestIdentity(t)
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"no identity", Config{PacketSize: 1280}},
		{"packet size below quic-go's minimum", Config{Identity: id, PacketSize: 1199}},
		{"packet size above quic-go's maximum", Config{Identity: id, PacketSize: 1453}},
	} {
		pipe, _ := memPipePair(linkOpts{})
		if c, err := Dial(context.Background(), pipe, tc.cfg); err == nil {
			_ = c.Close()
			t.Errorf("%s: Dial succeeded", tc.name)
		}
		if !pipe.closed() {
			t.Errorf("%s: a failed Dial left the pipe open", tc.name)
		}
	}
}
