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

	env, err := newCascadeEnv(opts)
	if err != nil {
		p2p.Close(idht, h)
		return err
	}
	encodedToken, err := p2p.Token{Network: ep.Network(), ID: h.ID()}.Encode()
	if err != nil {
		p2p.Close(idht, h)
		return err
	}
	sessions := NewSessionManager(h.Network(), emitter)

	// Handlers exist before the token does, so no client can arrive to find none.
	setSessionHandlers(ctx, h, env, sessions, ep, forwardPort)

	announceToken(emitter, encodedToken)

	var wg sync.WaitGroup
	wg.Go(func() {
		handleControl(ctx, os.Stdin, emitter, sessions, requestShutdown)
	})

	<-ctx.Done()
	log.Println("Initiating graceful shutdown...")
	h.RemoveStreamHandler(p2p.DataProtocolID)
	h.RemoveStreamHandler(p2p.NegotiateProtocolID)
	h.RemoveStreamHandler(p2p.ControlProtocolID)
	sessions.Shutdown()
	wg.Wait()
	p2p.Close(idht, h)
	log.Println("Shutdown completed.")
	return nil
}

// A forced tier leaves the floor's data protocol unregistered, so a fallback fails loudly.
func setSessionHandlers(ctx context.Context, h host.Host, env cascadeEnv, sessions *SessionManager, ep endpoint.Endpoint, port int) {
	if _, forced := forcedTier(env.opts.P2P.TunnelMode); !forced {
		h.SetStreamHandler(p2p.DataProtocolID, func(s network.Stream) {
			sessions.adoptData(s.Conn().RemotePeer(), s)
		})
	}
	h.SetStreamHandler(p2p.NegotiateProtocolID, func(s network.Stream) {
		remote := s.Conn().RemotePeer()
		if !sessions.beginNegotiation(remote) {
			_ = s.Reset()
			return
		}
		defer sessions.endNegotiation()

		p, err := env.negotiateHost(ctx, NewExchange(s), remote.String())
		if err != nil {
			log.Printf("Tier negotiation with %s failed: %v", remote, err)
			if p.id != floor.id {
				sessions.abandonNegotiation(remote)
				_ = s.Reset()
				return
			}
		}
		logTierSelected(p.id)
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

func announceToken(emitter *Emitter, encodedToken string) {
	log.Println("Connection Token:")
	log.Println("-------------")
	log.Println(encodedToken)
	log.Println("-------------")
	emitter.Emit(Output{Action: TOKEN, Token: encodedToken})
}
