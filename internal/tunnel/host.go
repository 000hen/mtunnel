package tunnel

import (
	"context"
	"fmt"
	"log"
	"os"
	"sync"

	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/p2p"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// RunHost takes ownership of h.
func RunHost(ctx context.Context, h host.Host, emitter *Emitter, ep endpoint.Endpoint, forwardPort int, opts Options) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	requestShutdown := func(reason string) {
		log.Printf("Shutdown requested: %s", reason)
		cancel()
	}

	idht, err := p2p.NewDHT(ctx, h, true, opts.P2P.DHTMode)
	if err != nil {
		_ = h.Close()
		return fmt.Errorf("create DHT: %w", err)
	}

	log.Println("Waiting for network stabilization...")
	p2p.WaitForNetworkReady(ctx, h, networkStabilizationDelay)
	if ctx.Err() != nil {
		p2p.Close(idht, h)
		return nil
	}
	p2p.LogAddrs(h)

	env, err := newCascadeEnv(opts, ep.Network().Datagram())
	if err != nil {
		p2p.Close(idht, h)
		return err
	}
	encodedToken, err := p2p.Token{
		Network:         ep.Network(),
		ID:              h.ID(),
		WireGuardPubKey: env.ident.WireGuardPublic,
	}.Encode()
	if err != nil {
		p2p.Close(idht, h)
		return err
	}
	sessions := NewSessionManager(h.Network(), emitter)

	// Register before announcing the token; a forced tier leaves the floor unregistered so fallback fails loudly.
	if _, forced := forcedTier(opts.P2P.TunnelMode); !forced {
		h.SetStreamHandler(p2p.ProtocolID, func(s network.Stream) {
			remote := s.Conn().RemotePeer()
			if !sessions.BeginStream(remote, s.Conn()) {
				_ = s.Reset()
				return
			}
			defer sessions.EndStream(remote)
			handleHostStream(ctx, ep, s, remote, forwardPort)
		})
	}
	setSessionHandlers(ctx, h, env, sessions, ep, forwardPort)

	announceToken(emitter, encodedToken)

	var wg sync.WaitGroup
	wg.Go(func() {
		handleControl(ctx, os.Stdin, emitter, sessions, requestShutdown)
	})

	<-ctx.Done()
	log.Println("Initiating graceful shutdown...")
	h.RemoveStreamHandler(p2p.ProtocolID)
	h.RemoveStreamHandler(p2p.NegotiateProtocolID)
	h.RemoveStreamHandler(p2p.ControlProtocolID)
	sessions.Shutdown()
	wg.Wait()
	p2p.Close(idht, h)
	log.Println("Shutdown completed.")
	return nil
}

func setSessionHandlers(ctx context.Context, h host.Host, env cascadeEnv, sessions *SessionManager, ep endpoint.Endpoint, port int) {
	h.SetStreamHandler(p2p.NegotiateProtocolID, func(s network.Stream) {
		remote := s.Conn().RemotePeer()
		if !sessions.beginNegotiation(remote) {
			_ = s.Reset()
			return
		}
		defer sessions.endNegotiation(remote)

		p, err := env.negotiateHost(ctx, NewExchange(s), remote.String())
		if err != nil {
			log.Printf("Tier negotiation with %s failed: %v", remote, err)
			if p.id != floor.id {
				_ = s.Reset()
				return
			}
		}
		// Protection isn't refcounted: a per-stream tag stops a displaced Unprotect stripping its replacement.
		tag := sessionTag + "/" + s.ID()
		h.ConnManager().Protect(remote, tag)
		defer h.ConnManager().Unprotect(remote, tag)
		sessions.servePeer(ctx, s, p, ep, port, err != nil)
	})
	h.SetStreamHandler(p2p.ControlProtocolID, func(s network.Stream) {
		sessions.adoptControl(s.Conn().RemotePeer(), s)
	})
}

func handleHostStream(ctx context.Context, ep endpoint.Endpoint, s endpoint.Stream, remote peer.ID, port int) {
	log.Println("New stream opened from:", remote)
	ep.Serve(ctx, s, port)
	log.Println("Stream closed for peer:", remote)
}

func announceToken(emitter *Emitter, encodedToken string) {
	log.Println("Connection Token:")
	log.Println("-------------")
	log.Println(encodedToken)
	log.Println("-------------")
	emitter.Emit(Output{Action: TOKEN, Token: encodedToken})
}
