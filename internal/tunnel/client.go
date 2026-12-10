package tunnel

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"sync"

	"mtunnel-libp2p/internal/carrier"
	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/p2p"
	"mtunnel-libp2p/internal/vnet"

	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// RunClient takes ownership of h. Its teardown is the defer stack: Bye, stop watching the peer,
// local listener, netstack, pipe and substrate, libp2p, then the goroutines.
func RunClient(ctx context.Context, h host.Host, emitter *Emitter, token string, localPort int, opts Options) error {
	defer log.Println("Shutdown completed.")
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	defer wg.Wait()
	var clientDHT *dht.IpfsDHT
	defer func() { p2p.Close(clientDHT, h) }()

	decodedToken, err := p2p.DecodeToken(token)
	if err != nil {
		return err
	}
	target := decodedToken.ID
	ep, err := endpoint.Parse(string(decodedToken.Network))
	if err != nil {
		return err
	}

	if clientDHT, err = p2p.NewDHT(ctx, h, false, opts.P2P.DHTMode); err != nil {
		return fmt.Errorf("bootstrap DHT: %w", err)
	}
	log.Println("Routing table size:", clientDHT.RoutingTable().Size())

	info, err := p2p.FindPeer(ctx, clientDHT, target)
	if err != nil {
		return fmt.Errorf("discover peer %s: %w", target, err)
	}

	go handleControl(os.Stdin, emitter, nil, cancel)

	if err := p2p.Connect(ctx, h, info, opts.P2P); err != nil {
		return fmt.Errorf("connect to peer %s: %w", target, err)
	}

	env, err := newCascadeEnv(opts)
	if err != nil {
		return err
	}
	s, err := p2p.OpenSignalStream(ctx, h, target, p2p.NegotiateProtocolID)
	if err != nil {
		return err
	}
	p, err := env.negotiateClient(ctx, s, target.String())
	if err != nil {
		return err
	}
	logTierSelected(p.id)
	// p.pipe is replaced on the floor, so the deferred close must read it late.
	defer func() { _ = p.close() }()

	if opts.P2P.DHTMode == p2p.DHTCloseAfterConnect {
		err := clientDHT.Close()
		clientDHT = nil
		if err != nil {
			return fmt.Errorf("close client DHT after connect: %w", err)
		}
		log.Println("Client DHT closed after discovery and connection")
	}

	h.ConnManager().Protect(target, sessionTag)
	defer h.ConnManager().Unprotect(target, sessionTag)

	stack, err := openDataPlane(ctx, h, target, opts.P2P, &p)
	if err != nil {
		sendBye(s)
		return err
	}
	defer stack.Close()

	dial := func(ctx context.Context) (net.Conn, error) { return stack.Dial(ctx, string(ep.Network())) }
	forwarder, err := ep.Listen(ctx, localPort, dial)
	if err != nil {
		sendBye(s)
		return fmt.Errorf("listen on local port %d: %w", localPort, err)
	}
	defer forwarder.Close()

	control := newLink(s)
	gone, stopGone := peerGone(h.Network(), target)
	defer stopGone()
	defer control.bye()
	disconnected := func() {
		log.Printf("Remote peer %s disconnected", target)
		cancel()
	}
	wg.Go(func() {
		select {
		case <-gone:
		case <-stack.Done():
		case <-ctx.Done():
			return
		}
		disconnected()
	})
	wg.Go(func() {
		if control.run() {
			disconnected()
		}
	})
	wg.Go(func() {
		keepOpen(ctx, control.slot, true, func(ctx context.Context) (stream, error) {
			return p2p.OpenControlStream(ctx, h, target, p2p.ControlProtocolID)
		})
	})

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
	return nil
}

func openDataPlane(ctx context.Context, h host.Host, target peer.ID, cfg p2p.Config, p *plane) (*vnet.Client, error) {
	if p.id == carrier.Libp2p {
		p.pipe = newClientFloorPipe(ctx, func(ctx context.Context) (stream, error) {
			// Never dial: a redial could resurrect a peer the host just disconnected.
			return p2p.OpenDataStream(network.WithNoDial(ctx, "mtunnel:data"), h, target, cfg)
		})
	}
	stack, err := vnet.NewClient(p.pipe)
	if err != nil {
		return nil, fmt.Errorf("start session data plane: %w", err)
	}
	return stack, nil
}
