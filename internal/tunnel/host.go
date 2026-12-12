package tunnel

import (
	"context"
	"fmt"
	"log"
	"os"

	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/p2p"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
)

// RunHost takes ownership of h.
func RunHost(ctx context.Context, h host.Host, emitter *Emitter, ep endpoint.Endpoint, forwardPort int, opts Options) error {
	defer log.Println("Shutdown completed.")
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	idht, err := p2p.NewDHT(ctx, h, true, opts.P2P.DHTMode)
	if err != nil {
		_ = h.Close()
		return fmt.Errorf("create DHT: %w", err)
	}
	defer p2p.Close(idht, h)

	log.Println("Waiting for network stabilization...")
	p2p.WaitForNetworkReady(ctx, h, networkStabilizationDelay)
	if ctx.Err() != nil {
		return nil
	}
	p2p.LogAddrs(h)

	neg, err := newNegotiator(opts)
	if err != nil {
		return err
	}
	encodedToken, err := p2p.Token{Network: ep.Network(), ID: h.ID()}.Encode()
	if err != nil {
		return err
	}
	sessions := NewSessionManager(h.Network(), emitter)

	// Handlers exist before the token does, so no client can arrive to find none.
	setSessionHandlers(ctx, h, neg, sessions, ep, forwardPort)

	log.Println("Connection Token:")
	log.Println("-------------")
	log.Println(encodedToken)
	log.Println("-------------")
	emitter.Emit(Output{Action: TOKEN, Token: encodedToken})

	go handleControl(os.Stdin, emitter, sessions, cancel)

	<-ctx.Done()
	log.Println("Initiating graceful shutdown...")
	h.RemoveStreamHandler(p2p.DataProtocolID)
	h.RemoveStreamHandler(p2p.NegotiateProtocolID)
	h.RemoveStreamHandler(p2p.ControlProtocolID)
	sessions.Shutdown()
	return nil
}

// A punch-only host leaves the floor's data protocol unregistered, so a fallback fails loudly.
func setSessionHandlers(ctx context.Context, h host.Host, neg negotiator, sessions *SessionManager, ep endpoint.Endpoint, port int) {
	if neg.opts.P2P.TunnelMode != p2p.TunnelPunch {
		h.SetStreamHandler(p2p.DataProtocolID, func(s network.Stream) {
			sessions.adoptData(s.Conn().RemotePeer(), s)
		})
	}
	h.SetStreamHandler(p2p.NegotiateProtocolID, func(s network.Stream) {
		remote := s.Conn().RemotePeer()
		sess := sessions.begin(ctx, remote)
		if sess == nil {
			_ = s.Reset()
			return
		}
		defer sessions.end(remote, sess)

		// Watched from the start: negotiation waits on paths libp2p does not carry, which would
		// otherwise hold this handler until their timeouts after the peer has gone.
		gone, stopGone := peerGone(h.Network(), remote)
		defer stopGone()
		go func() {
			select {
			case <-gone:
				sess.stop()
			case <-sess.ctx.Done():
			}
		}()

		p, err := neg.negotiateHost(sess.ctx, s, sess.floor, ep.Network(), remote.String())
		if err != nil {
			log.Printf("Path negotiation with %s failed: %v", remote, err)
			_ = s.Reset()
			return
		}
		logTierSelected(p.path)
		// Protection isn't refcounted: a per-stream tag stops an unwinding session's Unprotect
		// stripping its successor's.
		tag := sessionTag + "/" + s.ID()
		h.ConnManager().Protect(remote, tag)
		defer h.ConnManager().Unprotect(remote, tag)
		sessions.servePeer(sess, s, p, ep, port)
	})
	h.SetStreamHandler(p2p.ControlProtocolID, func(s network.Stream) {
		sessions.adoptControl(s.Conn().RemotePeer(), s)
	})
}
