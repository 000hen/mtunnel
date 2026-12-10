package tunnel

import (
	"context"
	"log"
	"sync"

	"mtunnel-libp2p/internal/carrier"
	"mtunnel-libp2p/internal/endpoint"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// hostPeer outlives the peer's session, which exists only while forwarded streams do.
type hostPeer struct {
	link  *link
	plane plane
	stop  context.CancelFunc
}

// SessionManager emits exactly one CONNECTED when a peer's first forwarded stream begins and one
// DISCONNECT when its last ends, however many streams share the peer's connection.
type SessionManager struct {
	mu       sync.Mutex
	sessions    map[peer.ID]int
	peers       map[peer.ID]*hostPeer
	negotiating map[peer.ID]int
	network     network.Network
	emitter  *Emitter

	handlers    sync.WaitGroup
	negotiators sync.WaitGroup
	// closing is set under mu, the same lock every Add takes, so no Add races Wait.
	closing bool
}

func NewSessionManager(network network.Network, emitter *Emitter) *SessionManager {
	return &SessionManager{
		sessions:    make(map[peer.ID]int),
		peers:       make(map[peer.ID]*hostPeer),
		negotiating: make(map[peer.ID]int),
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

func (sm *SessionManager) endNegotiation(id peer.ID) {
	sm.mu.Lock()
	if sm.negotiating[id]--; sm.negotiating[id] <= 0 {
		delete(sm.negotiating, id)
	}
	sm.mu.Unlock()
	sm.negotiators.Done()
}

// attach retires any plane hp displaces; during shutdown it retires hp instead.
func (sm *SessionManager) attach(id peer.ID, hp *hostPeer) {
	sm.mu.Lock()
	if sm.closing {
		sm.mu.Unlock()
		hp.stop()
		return
	}
	displaced := sm.peers[id]
	sm.peers[id] = hp
	sm.mu.Unlock()
	if displaced != nil {
		displaced.stop()
	}
}

// detach checks identity: a stale plane may still be unwinding after its replacement attached.
func (sm *SessionManager) detach(id peer.ID, hp *hostPeer) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.peers[id] == hp {
		delete(sm.peers, id)
	}
}

// If BeginStream returns true the caller must call EndStream exactly once.
func (sm *SessionManager) BeginStream(id peer.ID, conn network.Conn) bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.closing {
		return false
	}
	sm.handlers.Add(1)
	sm.sessions[id]++
	if sm.sessions[id] > 1 {
		return true
	}

	tier := carrier.Libp2p
	if hp, ok := sm.peers[id]; ok {
		tier = hp.plane.id
	}
	sm.emitter.Emit(Output{
		Action:    CONNECTED,
		SessionId: id,
		Addr:      conn.RemoteMultiaddr().String(),
		Tier:      tier,
	})
	return true
}

func (sm *SessionManager) EndStream(id peer.ID) {
	sm.mu.Lock()
	if n, ok := sm.sessions[id]; ok {
		if n <= 1 {
			delete(sm.sessions, id)
			sm.emitter.Emit(Output{Action: DISCONNECT, SessionId: id})
		} else {
			sm.sessions[id] = n - 1
		}
	}
	sm.mu.Unlock()
	sm.handlers.Done()
}

// A peer with no session gets Bye; one still negotiating (its punch may time out first) is reset to retry.
func (sm *SessionManager) adoptControl(id peer.ID, s ctrlStream) {
	sm.mu.Lock()
	hp := sm.peers[id]
	pending := sm.negotiating[id] > 0
	sm.mu.Unlock()
	switch {
	case hp != nil:
		hp.link.adopt(s)
	case pending:
		_ = s.Reset()
	default:
		sendBye(s)
	}
}

func (sm *SessionManager) Remove(id peer.ID) {
	sm.mu.Lock()
	if _, ok := sm.sessions[id]; !ok {
		sm.mu.Unlock()
		return
	}
	hp := sm.peers[id]
	delete(sm.peers, id)
	sm.mu.Unlock()

	// Bye is written outside the lock, so re-check the session to keep its DISCONNECT single;
	// the peer is closed regardless, since a legacy client never reads Bye.
	if hp != nil {
		hp.link.bye()
	}
	sm.mu.Lock()
	sm.closePeer(id)
	if _, ok := sm.sessions[id]; ok {
		delete(sm.sessions, id)
		sm.emitter.Emit(Output{Action: DISCONNECT, SessionId: id})
	}
	sm.mu.Unlock()

	if hp != nil {
		hp.stop()
	}
}

func (sm *SessionManager) List() []peer.ID {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	var ids []peer.ID
	for id := range sm.sessions {
		ids = append(ids, id)
	}
	return ids
}

func (sm *SessionManager) Shutdown() {
	sm.mu.Lock()
	sm.closing = true
	peers := sm.peers
	sm.peers = make(map[peer.ID]*hostPeer)
	sm.mu.Unlock()

	// Peers stop first: stream resets never reach a plane above the floor, and a negotiator
	// serving one returns only after its forwards drain.
	for _, hp := range peers {
		hp.link.bye()
		hp.stop()
	}

	sm.mu.Lock()
	for id := range sm.sessions {
		sm.closePeer(id)
	}
	sm.sessions = make(map[peer.ID]int)
	sm.mu.Unlock()
	sm.handlers.Wait()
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

// desynced: the negotiate stream is reset only after the peer is attached, because the reset
// prompts the client to reopen its control link, and a reopen arriving first would get Bye.
func (sm *SessionManager) servePeer(ctx context.Context, s network.Stream, p plane, ep endpoint.Endpoint, port int, desynced bool) {
	conn := s.Conn()
	remote := conn.RemotePeer()
	planeCtx, stop := context.WithCancel(ctx)
	defer stop()
	hp := &hostPeer{link: newLink(s), plane: p, stop: stop}
	sm.attach(remote, hp)
	defer sm.detach(remote, hp)
	if desynced {
		_ = s.Reset()
	}

	gone, stopGone := peerGone(sm.network, remote)
	defer stopGone()

	var live streamSet
	var teardown sync.WaitGroup
	teardown.Go(func() {
		hp.link.run(planeCtx, gone, nil)
		stop()
		hp.link.close()
		_ = p.close()
		// A WireGuard conn whose device stopped blocks in Read forever; only closing the stream releases it.
		live.closeAll()
	})
	if p.link.Acceptor != nil {
		sm.acceptLoop(planeCtx, conn, p, ep, port, &live)
		stop()
	}
	teardown.Wait()
}

func (sm *SessionManager) acceptLoop(ctx context.Context, conn network.Conn, p plane, ep endpoint.Endpoint, port int, live *streamSet) {
	var handlers sync.WaitGroup
	defer handlers.Wait()

	remote := conn.RemotePeer()
	for {
		s, err := p.link.Acceptor.AcceptStream(ctx)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("%s listener for %s stopped: %v", p.id, remote, err)
			}
			return
		}
		if !live.add(s) {
			_ = s.Close()
			return
		}
		if !sm.BeginStream(remote, conn) {
			live.remove(s)
			_ = s.Close()
			return
		}
		handlers.Go(func() {
			defer sm.EndStream(remote)
			defer live.remove(s)
			handleHostStream(ctx, ep, s, remote, port)
		})
	}
}

type streamSet struct {
	mu      sync.Mutex
	streams map[endpoint.Stream]struct{}
	closed  bool
}

func (set *streamSet) add(s endpoint.Stream) bool {
	set.mu.Lock()
	defer set.mu.Unlock()
	if set.closed {
		return false
	}
	if set.streams == nil {
		set.streams = make(map[endpoint.Stream]struct{})
	}
	set.streams[s] = struct{}{}
	return true
}

func (set *streamSet) remove(s endpoint.Stream) {
	set.mu.Lock()
	defer set.mu.Unlock()
	delete(set.streams, s)
}

func (set *streamSet) closeAll() {
	set.mu.Lock()
	set.closed = true
	streams := set.streams
	set.streams = nil
	set.mu.Unlock()
	for s := range streams {
		_ = s.Close()
	}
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
