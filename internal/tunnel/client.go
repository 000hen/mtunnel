package tunnel

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"sync"

	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/p2p"

	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// RunClient takes ownership of h. Its teardown is the defer stack: Bye, stop watching the peer,
// local listener, the QUIC session with its pipe, libp2p, then the goroutines.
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

	neg, err := newNegotiator(opts)
	if err != nil {
		return err
	}
	h.ConnManager().Protect(target, sessionTag)
	defer h.ConnManager().Unprotect(target, sessionTag)

	s, err := p2p.OpenSignalStream(ctx, h, target, p2p.NegotiateProtocolID)
	if err != nil {
		return err
	}
	path, plane, err := neg.negotiateClient(ctx, s, target.String(), func() *floorPipe {
		return newClientFloor(ctx, h, target, opts.P2P)
	})
	if err != nil {
		return err
	}
	logTierSelected(path)
	defer plane.Close()

	if opts.P2P.DHTMode == p2p.DHTCloseAfterConnect {
		err := clientDHT.Close()
		clientDHT = nil
		if err != nil {
			return fmt.Errorf("close client DHT after connect: %w", err)
		}
		log.Println("Client DHT closed after discovery and connection")
	}

	dial := func(ctx context.Context) (net.Conn, error) { return plane.Dial(ctx, ep.Network()) }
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
		case <-plane.Done():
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
		Tier:      path,
	})
	wg.Go(forwarder.Serve)

	<-ctx.Done()
	log.Println("Initiating graceful shutdown...")
	return nil
}

// newClientFloor never dials: a redial could resurrect a peer the host just disconnected.
func newClientFloor(ctx context.Context, h host.Host, target peer.ID, cfg p2p.Config) *floorPipe {
	return newClientFloorPipe(ctx, func(ctx context.Context) (stream, error) {
		return p2p.OpenDataStream(network.WithNoDial(ctx, "mtunnel:data"), h, target, cfg)
	})
}
