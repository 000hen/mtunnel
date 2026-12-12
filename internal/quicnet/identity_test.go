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
		if got := s.conn.ConnectionState().TLS.CurveID; got != tls.X25519MLKEM768 {
			t.Errorf("%s key exchange = %v, want X25519MLKEM768", name, got)
		}
	}
}

// rawEnd drives a handshake with a TLS config the package would never build; nil means it survived ctx.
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
	// In TLS 1.3 a refused client learns of it only when the host closes the connection.
	select {
	case <-conn.Context().Done():
		return context.Cause(conn.Context())
	case <-ctx.Done():
		return nil
	}
}

// A refused handshake never completes, so the refusing end sees only its own timeout.
const refusedHandshakeTimeout = 1500 * time.Millisecond

func TestHandshakeRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		rawHost  bool // the odd peer is the host; otherwise the client
		unpinned bool // the odd peer holds another certificate; otherwise it is classical-only
	}{
		{"classical-only client", false, false},
		{"classical-only host", true, false},
		{"client with an unpinned certificate", false, true},
		{"host with an unpinned certificate", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			oddID, goodID := newTestIdentity(t), newTestIdentity(t)
			oddConf := oddID.tlsConfig(goodID.Fingerprint, tc.rawHost)
			if tc.unpinned {
				oddConf = newTestIdentity(t).tlsConfig(goodID.Fingerprint, tc.rawHost)
			} else {
				oddConf.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			oddPipe, goodPipe := memPipePair(linkOpts{})
			ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
			defer cancel()
			rawErr := make(chan error, 1)
			go func() {
				rawCtx, rawCancel := context.WithTimeout(ctx, refusedHandshakeTimeout)
				defer rawCancel()
				rawErr <- rawEnd(rawCtx, t, oddPipe, oddConf, tc.rawHost)
			}()

			cfg := Config{Identity: goodID, PeerFingerprint: oddID.Fingerprint, PacketSize: 1280, HandshakeTimeout: refusedHandshakeTimeout}
			var err error
			if tc.rawHost {
				_, err = Dial(ctx, goodPipe, cfg)
			} else {
				_, err = Listen(ctx, goodPipe, endpoint.TCP, cfg)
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
