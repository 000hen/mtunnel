package tunnel

import (
	"context"
	"errors"
	"log"
	"net"
	"sync"

	"mtunnel-libp2p/internal/carrier"
	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/vnet"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

type session struct {
	ctx   context.Context
	stop  context.CancelFunc
	ready chan struct{} // closed at attach, after which link, floor, tier and addr stay fixed

	attached bool // guarded by SessionManager.mu
	link     *link
	floor    *floorPipe // set only on the floor, where the client's data streams are adopted
	tier     carrier.ID
	addr     string
}

// SessionManager tracks one session per peer, from its negotiate stream until its handler returns.
// It emits exactly one CONNECTED when a session attaches and one DISCONNECT when it ends, however
// many virtual connections it carries.
type SessionManager struct {
	mu       sync.Mutex
	sessions map[peer.ID]*session
	network  network.Network
	emitter  *Emitter

	handlers sync.WaitGroup
	// closing is set under mu, the same lock every Add takes, so no Add races Wait.
	closing bool
}

func NewSessionManager(network network.Network, emitter *Emitter) *SessionManager {
	return &SessionManager{sessions: make(map[peer.ID]*session), network: network, emitter: emitter}
}

// begin registers a session for a new negotiate stream; nil refuses the stream, during shutdown or
// while the peer already has a session.
func (sm *SessionManager) begin(ctx context.Context, id peer.ID) *session {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.closing || sm.sessions[id] != nil {
		return nil
	}
	sm.handlers.Add(1)
	ctx, stop := context.WithCancel(ctx)
	sess := &session{ctx: ctx, stop: stop, ready: make(chan struct{})}
	sm.sessions[id] = sess
	return sess
}

// end pairs with begin once the handler returns. It checks identity: after Remove, a successor
// may already hold the peer's entry.
func (sm *SessionManager) end(id peer.ID, sess *session) {
	sess.stop()
	sm.mu.Lock()
	if sm.sessions[id] == sess {
		delete(sm.sessions, id)
		if sess.attached {
			sm.emitter.Emit(Output{Action: DISCONNECT, SessionId: id})
		}
	}
	sm.mu.Unlock()
	sm.handlers.Done()
}

func (sm *SessionManager) attach(id peer.ID, sess *session) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.sessions[id] != sess {
		return
	}
	sess.attached = true
	close(sess.ready)
	sm.emitter.Emit(Output{Action: CONNECTED, SessionId: id, Addr: sess.addr, Tier: sess.tier})
}

// adoptControl swaps a reopened control stream into its peer's session. A peer still negotiating is
// reset to retry (a client can give up on a punch before the host does); one with no session gets Bye.
func (sm *SessionManager) adoptControl(id peer.ID, s stream) {
	sm.mu.Lock()
	sess := sm.sessions[id]
	attached := sess != nil && sess.attached
	sm.mu.Unlock()
	switch {
	case sess == nil:
		sendBye(s)
	case !attached:
		_ = s.Reset()
	default:
		sess.link.adopt(s)
	}
}

// adoptData hands a client's floor data stream to its session. The client opens it as soon as its
// own negotiation ends, which can be before the host's session attaches, so it waits for the attach
// rather than costing the client a reopen interval.
func (sm *SessionManager) adoptData(id peer.ID, s stream) {
	sm.mu.Lock()
	sess := sm.sessions[id]
	sm.mu.Unlock()
	if sess != nil {
		select {
		case <-sess.ready:
			if sess.floor != nil {
				sess.floor.adopt(s)
				return
			}
		case <-sess.ctx.Done():
		}
	}
	_ = s.Reset()
}

func (sm *SessionManager) Remove(id peer.ID) {
	sm.mu.Lock()
	sess := sm.sessions[id]
	attached := sess != nil && sess.attached
	if attached {
		delete(sm.sessions, id)
	}
	sm.mu.Unlock()
	if attached {
		sm.hangUp(id, sess)
	}
}

// hangUp ends an attached session the host chose to end; the caller took it out of sessions first,
// so the session's own end emits nothing more.
func (sm *SessionManager) hangUp(id peer.ID, sess *session) {
	sm.emitter.Emit(Output{Action: DISCONNECT, SessionId: id})
	sess.link.bye()
	_ = sm.network.ClosePeer(id)
	sess.stop()
}

func (sm *SessionManager) List() []peer.ID {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	var ids []peer.ID
	for id, sess := range sm.sessions {
		if sess.attached {
			ids = append(ids, id)
		}
	}
	return ids
}

func (sm *SessionManager) Shutdown() {
	sm.mu.Lock()
	sm.closing = true
	sessions := sm.sessions
	sm.sessions = nil
	sm.mu.Unlock()

	// Sessions stop first: each handler serves its session until stopped, so waiting first would hang.
	for id, sess := range sessions {
		if sess.attached {
			sm.hangUp(id, sess)
		}
		sess.stop()
	}
	sm.handlers.Wait()
}

// servePeer runs sess until it ends. desynced: the negotiate stream is reset only after the peer is
// attached, because the reset prompts the client to reopen its control link, and a reopen arriving
// before attach is reset rather than adopted.
func (sm *SessionManager) servePeer(sess *session, s network.Stream, p plane, ep endpoint.Endpoint, port int, desynced bool) {
	remote := s.Conn().RemotePeer()
	sess.link, sess.tier, sess.addr = newLink(s), p.id, s.Conn().RemoteMultiaddr().String()
	if p.id == carrier.Libp2p {
		sess.floor = newFloorPipe()
		p.pipe = sess.floor
	}
	defer p.close()
	stack, err := vnet.NewHost(p.pipe, string(ep.Network()))
	if err != nil {
		log.Printf("Session data plane for %s failed: %v", remote, err)
		_ = s.Reset()
		return
	}
	// May race the watcher's close below; stack.Close runs once and both wait for it.
	defer stack.Close()
	sm.attach(remote, sess)
	if desynced {
		_ = s.Reset()
	}

	gone, stopGone := peerGone(sm.network, remote)
	defer stopGone()
	go func() {
		sess.link.run()
		sess.stop()
	}()
	go func() {
		select {
		case <-gone:
		case <-stack.Done():
		case <-sess.ctx.Done():
		}
		sess.stop()
		sess.link.close()
		_ = stack.Close()
	}()

	var forwards sync.WaitGroup
	defer forwards.Wait()
	for {
		c, err := stack.Accept()
		if err != nil {
			if sess.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				log.Printf("Virtual listener for %s stopped: %v", remote, err)
			}
			sess.stop()
			return
		}
		forwards.Go(func() {
			log.Printf("New connection from %s (%s)", remote, c.RemoteAddr())
			ep.Serve(sess.ctx, c, port)
			log.Printf("Connection closed for %s (%s)", remote, c.RemoteAddr())
		})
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
