package tunnel

import (
	"context"
	"errors"
	"log"
	"net"
	"sync"
	"time"

	"mtunnel-libp2p/internal/carrier"
	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/vnet"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

type hostPeer struct {
	link  *link
	tier  carrier.ID
	floor *floorPipe // set only on the floor, where the client's data streams are adopted
	addr  string
	stop  context.CancelFunc
}

// SessionManager emits exactly one CONNECTED when a peer session attaches and one DISCONNECT
// when it ends, however many virtual connections it carries.
type SessionManager struct {
	mu    sync.Mutex
	peers map[peer.ID]*hostPeer
	// negotiating counts negotiations still deciding a tier, not handlers: it drops at attach or on
	// failure, while the handler itself runs for the whole session under negotiators.
	negotiating map[peer.ID]int
	settled     chan struct{} // closed and replaced whenever a negotiation ends, and closed by Shutdown
	network     network.Network
	emitter     *Emitter

	negotiators sync.WaitGroup
	// closing is set under mu, the same lock every Add takes, so no Add races Wait.
	closing bool
}

func NewSessionManager(network network.Network, emitter *Emitter) *SessionManager {
	return &SessionManager{
		peers:       make(map[peer.ID]*hostPeer),
		negotiating: make(map[peer.ID]int),
		settled:     make(chan struct{}),
		network:     network,
		emitter:     emitter,
	}
}

func (sm *SessionManager) beginNegotiation(id peer.ID) bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.closing {
		return false
	}
	sm.negotiators.Add(1)
	sm.negotiating[id]++
	return true
}

// endNegotiation pairs with a successful beginNegotiation once the handler returns.
func (sm *SessionManager) endNegotiation() { sm.negotiators.Done() }

// abandonNegotiation ends a negotiation that will never attach.
func (sm *SessionManager) abandonNegotiation(id peer.ID) {
	sm.mu.Lock()
	sm.settleLocked(id)
	sm.mu.Unlock()
}

// settleLocked runs under the same lock as attach, so a stream arriving in between never finds
// the peer neither negotiating nor attached.
func (sm *SessionManager) settleLocked(id peer.ID) {
	if sm.negotiating[id]--; sm.negotiating[id] <= 0 {
		delete(sm.negotiating, id)
	}
	if !sm.closing {
		close(sm.settled)
		sm.settled = make(chan struct{})
	}
}

// attach starts hp's session and ends any session it displaces; during shutdown it stops hp instead.
func (sm *SessionManager) attach(id peer.ID, hp *hostPeer) {
	sm.mu.Lock()
	sm.settleLocked(id)
	if sm.closing {
		sm.mu.Unlock()
		hp.stop()
		return
	}
	displaced := sm.peers[id]
	sm.peers[id] = hp
	if displaced != nil {
		sm.emitter.Emit(Output{Action: DISCONNECT, SessionId: id})
	}
	sm.emitter.Emit(Output{Action: CONNECTED, SessionId: id, Addr: hp.addr, Tier: hp.tier})
	sm.mu.Unlock()
	if displaced != nil {
		displaced.stop()
	}
}

// detach checks identity: a stale session may still be unwinding after its replacement attached.
func (sm *SessionManager) detach(id peer.ID, hp *hostPeer) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.peers[id] == hp {
		delete(sm.peers, id)
		sm.emitter.Emit(Output{Action: DISCONNECT, SessionId: id})
	}
}

// A peer still negotiating (its punch may time out first, or it is replacing its session) is reset
// to retry; one with no session gets Bye.
func (sm *SessionManager) adoptControl(id peer.ID, s ctrlStream) {
	sm.mu.Lock()
	hp := sm.peers[id]
	pending := sm.negotiating[id] > 0
	sm.mu.Unlock()
	switch {
	case pending:
		_ = s.Reset()
	case hp != nil:
		hp.link.adopt(s)
	default:
		sendBye(s)
	}
}

// adoptData hands a client's floor data stream to its session. The client opens it as soon as its
// own negotiation ends, which can be before the host's session attaches, so a stream from a peer
// still negotiating waits for that negotiation rather than costing the client a reopen interval,
// and is never handed to the session the negotiation is about to displace.
func (sm *SessionManager) adoptData(id peer.ID, s dataStream) {
	deadline := time.NewTimer(negotiateTimeout)
	defer deadline.Stop()
	for {
		sm.mu.Lock()
		hp, pending, closing, settled := sm.peers[id], sm.negotiating[id] > 0, sm.closing, sm.settled
		sm.mu.Unlock()
		switch {
		case closing:
		case pending:
			select {
			case <-settled:
				continue
			case <-deadline.C:
			}
		case hp != nil && hp.floor != nil:
			hp.floor.adopt(s)
			return
		}
		_ = s.Reset()
		return
	}
}

func (sm *SessionManager) Remove(id peer.ID) {
	sm.mu.Lock()
	hp := sm.peers[id]
	if hp == nil {
		sm.mu.Unlock()
		return
	}
	delete(sm.peers, id)
	sm.emitter.Emit(Output{Action: DISCONNECT, SessionId: id})
	sm.mu.Unlock()

	hp.link.bye()
	sm.closePeer(id)
	hp.stop()
}

func (sm *SessionManager) List() []peer.ID {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	var ids []peer.ID
	for id := range sm.peers {
		ids = append(ids, id)
	}
	return ids
}

func (sm *SessionManager) Shutdown() {
	sm.mu.Lock()
	sm.closing = true
	peers := sm.peers
	sm.peers = make(map[peer.ID]*hostPeer)
	close(sm.settled)
	sm.mu.Unlock()

	for id := range peers {
		sm.emitter.Emit(Output{Action: DISCONNECT, SessionId: id})
	}
	// Peers stop first: each negotiator serves its session until stopped, so waiting first would hang.
	for _, hp := range peers {
		hp.link.bye()
		hp.stop()
	}
	for id := range peers {
		sm.closePeer(id)
	}
	sm.negotiators.Wait()
}

func (sm *SessionManager) closePeer(id peer.ID) {
	for _, conn := range sm.network.ConnsToPeer(id) {
		for _, s := range conn.GetStreams() {
			_ = s.Reset()
		}
	}
	_ = sm.network.ClosePeer(id)
}

// servePeer runs one session until its control link ends. desynced: the negotiate stream is
// reset only after the peer is attached, because the reset prompts the client to reopen its
// control link, and a reopen arriving first would get Bye.
func (sm *SessionManager) servePeer(ctx context.Context, s network.Stream, p plane, ep endpoint.Endpoint, port int, desynced bool) {
	conn := s.Conn()
	remote := conn.RemotePeer()
	ctx, stop := context.WithCancel(ctx)
	defer stop()

	hp := &hostPeer{link: newLink(s), tier: p.id, addr: conn.RemoteMultiaddr().String(), stop: stop}
	if p.id == carrier.Libp2p {
		hp.floor = newFloorPipe()
		p.pipe = hp.floor
	}
	stack, err := vnet.NewHost(p.pipe, string(ep.Network()))
	if err != nil {
		sm.abandonNegotiation(remote)
		log.Printf("Session data plane for %s failed: %v", remote, err)
		_ = s.Reset()
		_ = p.close()
		return
	}
	sm.attach(remote, hp)
	defer sm.detach(remote, hp)
	if desynced {
		_ = s.Reset()
	}

	gone, stopGone := peerGone(sm.network, remote)
	defer stopGone()

	var teardown sync.WaitGroup
	teardown.Go(func() {
		hp.link.run(ctx, either(gone, stack.Done()), nil)
		stop()
		hp.link.close()
		_ = stack.Close()
		_ = p.close()
	})
	serveConns(ctx, stack, ep, port, remote)
	stop()
	teardown.Wait()
}

// serveConns returns once the stack stops accepting, after every forward it started has ended.
func serveConns(ctx context.Context, stack *vnet.Host, ep endpoint.Endpoint, port int, remote peer.ID) {
	var forwards sync.WaitGroup
	defer forwards.Wait()
	for {
		c, err := stack.Accept()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				log.Printf("Virtual listener for %s stopped: %v", remote, err)
			}
			return
		}
		forwards.Go(func() {
			log.Printf("New connection from %s (%s)", remote, c.RemoteAddr())
			ep.Serve(ctx, c, port)
			log.Printf("Connection closed for %s (%s)", remote, c.RemoteAddr())
		})
	}
}

func either(a, b <-chan struct{}) <-chan struct{} {
	ch := make(chan struct{})
	go func() {
		select {
		case <-a:
		case <-b:
		}
		close(ch)
	}()
	return ch
}

// One connection closing is not a disconnect: libp2p cycles relay and direct connections while punching.
func peerGone(n network.Network, id peer.ID) (gone <-chan struct{}, stop func()) {
	ch := make(chan struct{})
	var once sync.Once
	check := func() {
		if n.Connectedness(id) == network.NotConnected {
			once.Do(func() { close(ch) })
		}
	}
	notifiee := &network.NotifyBundle{DisconnectedF: func(_ network.Network, c network.Conn) {
		if c.RemotePeer() == id {
			check()
		}
	}}
	n.Notify(notifiee)
	// Notify does not replay a disconnect that happened before it.
	check()
	return ch, func() { n.StopNotify(notifiee) }
}
