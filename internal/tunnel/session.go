package tunnel

import (
	"context"
	"errors"
	"log"
	"net"
	"sync"

	"mtunnel-libp2p/internal/endpoint"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

type session struct {
	ctx  context.Context
	stop context.CancelFunc
	// floor exists from begin, so the client's data streams are adopted the moment they arrive;
	// the host's QUIC session takes it over if the session settles on the floor.
	floor *floorPipe

	attached bool // guarded by SessionManager.mu
	// Set before attach and fixed after it.
	link *link
	path Path
	addr string
}

// SessionManager tracks one session per peer, from its negotiate stream until its handler returns.
// It emits exactly one CONNECTED when a session attaches, after its QUIC handshake, and one
// DISCONNECT when it ends, however many connections it carries.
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
	sess := &session{ctx: ctx, stop: stop, floor: newFloorPipe()}
	sm.sessions[id] = sess
	return sess
}

// end pairs with begin once the handler returns. It checks identity: after Remove, a successor
// may already hold the peer's entry.
func (sm *SessionManager) end(id peer.ID, sess *session) {
	sess.stop()
	_ = sess.floor.Close()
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
	sm.emitter.Emit(Output{Action: CONNECTED, SessionId: id, Addr: sess.addr, Tier: sess.path})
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

// adoptData hands a client's floor data stream to its session at once: the client opens it before
// the floor's QUIC handshake, so the host's session cannot attach until it has one.
func (sm *SessionManager) adoptData(id peer.ID, s stream) {
	sm.mu.Lock()
	sess := sm.sessions[id]
	sm.mu.Unlock()
	if sess == nil {
		_ = s.Reset()
		return
	}
	sess.floor.adopt(s)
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

// servePeer runs sess until it ends.
func (sm *SessionManager) servePeer(sess *session, s network.Stream, p hostPlane, ep endpoint.Endpoint, port int) {
	remote := s.Conn().RemotePeer()
	sess.link, sess.path, sess.addr = newLink(s), p.path, s.Conn().RemoteMultiaddr().String()
	// May race the watcher's close below; Close is idempotent.
	defer p.host.Close()
	sm.attach(remote, sess)

	go func() {
		sess.link.run()
		sess.stop()
	}()
	go func() {
		select {
		case <-p.host.Done():
		case <-sess.ctx.Done():
		}
		sess.stop()
		sess.link.close()
		_ = p.host.Close()
	}()

	var forwards sync.WaitGroup
	defer forwards.Wait()
	for {
		c, err := p.host.Accept()
		if err != nil {
			if sess.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				log.Printf("Session listener for %s stopped: %v", remote, err)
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
