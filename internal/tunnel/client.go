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
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// RunClient takes ownership of h.
func RunClient(ctx context.Context, h host.Host, emitter *Emitter, token string, localPort int, opts Options) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	decodedToken, err := p2p.DecodeToken(token)
	if err != nil {
		_ = h.Close()
		return err
	}
	target := decodedToken.ID
	ep, err := endpoint.Parse(string(decodedToken.Network))
	if err != nil {
		_ = h.Close()
		return err
	}
	if opts.P2P.Protocols, err = p2p.ProtocolsFor(decodedToken.Version); err != nil {
		_ = h.Close()
		return err
	}

	clientDHT, err := p2p.NewDHT(ctx, h, false, opts.P2P.DHTMode)
	if err != nil {
		_ = h.Close()
		return fmt.Errorf("bootstrap DHT: %w", err)
	}
	log.Println("Routing table size:", clientDHT.RoutingTable().Size())

	info, err := p2p.FindPeer(ctx, clientDHT, target)
	if err != nil {
		p2p.Close(clientDHT, h)
		return fmt.Errorf("discover peer %s: %w", target, err)
	}

	requestShutdown := func(reason string) {
		log.Printf("Shutdown requested: %s", reason)
		cancel()
	}
	go handleControl(ctx, os.Stdin, emitter, nil, requestShutdown)

	if err := p2p.Connect(ctx, h, info, opts.P2P); err != nil {
		p2p.Close(clientDHT, h)
		return fmt.Errorf("connect to peer %s: %w", target, err)
	}

	env, err := newCascadeEnv(opts, ep.Network().Datagram())
	if err != nil {
		p2p.Close(clientDHT, h)
		return err
	}
	s, err := p2p.OpenSignalStream(ctx, h, target, opts.P2P.Protocols.Negotiate)
	if err != nil {
		logTierSelected(floor.id)
		p2p.Close(clientDHT, h)
		return err
	}
	p, err := env.negotiateClient(ctx, s, target.String(), decodedToken.WireGuardPubKey)
	if err != nil {
		p2p.Close(clientDHT, h)
		return err
	}

	if opts.P2P.DHTMode == p2p.DHTCloseAfterConnect {
		if err := clientDHT.Close(); err != nil {
			_ = p.close()
			p2p.Close(nil, h)
			return fmt.Errorf("close client DHT after connect: %w", err)
		}
		clientDHT = nil
		log.Println("Client DHT closed after discovery and connection")
	}

	h.ConnManager().Protect(target, sessionTag)
	defer h.ConnManager().Unprotect(target, sessionTag)

	var wg sync.WaitGroup
	control := newLink(s)
	gone, stopGone := peerGone(h.Network(), target)
	wg.Go(func() {
		if control.run(ctx, gone, reopenControl(h, target, opts.P2P.Protocols.Control)) != linkClosed {
			log.Printf("Remote peer %s disconnected", target)
			requestShutdown("remote peer disconnected")
		}
	})

	var opener endpoint.Opener = streamOpener{h: h, target: target, config: opts.P2P}
	if p.link.Opener != nil {
		opener = p.link.Opener
	}
	forwarder, err := ep.Listen(ctx, localPort, opener)
	if err != nil {
		control.bye()
		stopGone()
		cancel()
		_ = p.close()
		p2p.Close(clientDHT, h)
		wg.Wait()
		return fmt.Errorf("listen on local port %d: %w", localPort, err)
	}

	log.Printf("Listening for local connections on %s", forwarder.Addr)
	emitter.Emit(Output{
		Action:    CONNECTED,
		SessionId: h.ID(),
		Port:      forwarder.Port(),
		Tier:      p.id,
	})
	wg.Go(forwarder.Serve)

	<-ctx.Done()
	log.Println("Initiating graceful shutdown...")
	control.bye()
	stopGone()
	_ = forwarder.Close()
	_ = p.close()
	p2p.Close(clientDHT, h)
	wg.Wait()
	log.Println("Shutdown completed.")
	return nil
}

// A host that never advertised the control protocol is legacy: its link is never reopened.
func reopenControl(h host.Host, target peer.ID, proto protocol.ID) func(context.Context) (ctrlStream, error) {
	return func(ctx context.Context) (ctrlStream, error) {
		if supported, _ := h.Peerstore().SupportsProtocols(target, proto); len(supported) == 0 {
			return nil, errLegacyPeer
		}
		return p2p.OpenControlStream(ctx, h, target, proto)
	}
}

type streamOpener struct {
	h      host.Host
	target peer.ID
	config p2p.Config
}

func (o streamOpener) OpenStream(ctx context.Context) (endpoint.Stream, error) {
	return p2p.OpenStream(ctx, o.h, o.target, o.config)
}
