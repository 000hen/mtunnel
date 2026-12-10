package tunnel

import (
	"encoding/json"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"mtunnel-libp2p/internal/carrier"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/test"
)

// fakeNetwork stands in for libp2p's network. It embeds the interface so only the two
// methods SessionManager actually calls need implementing; anything else would panic
// on the nil embedded value, which is the point - a new call site should be a visible
// failure rather than a silent nil result.
type fakeNetwork struct {
	network.Network

	mu     sync.Mutex
	closed []peer.ID
}

func (n *fakeNetwork) ConnsToPeer(peer.ID) []network.Conn { return nil }

func (n *fakeNetwork) ClosePeer(id peer.ID) error {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.closed = append(n.closed, id)
	return nil
}

// events collects what the manager emitted, decoded back from the wire so the test
// sees exactly what an external supervisor would.
type events struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (e *events) Write(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	return e.buf.Write(p)
}

func (e *events) decoded(t *testing.T) []Output {
	t.Helper()
	e.mu.Lock()
	raw := e.buf.String()
	e.mu.Unlock()

	var out []Output
	dec := json.NewDecoder(strings.NewReader(raw))
	for {
		var o Output
		if err := dec.Decode(&o); err != nil {
			if err == io.EOF {
				return out
			}
			t.Fatalf("decode emitted event: %v", err)
		}
		out = append(out, o)
	}
}

func newTestManager(t *testing.T) (*SessionManager, *fakeNetwork, *events) {
	t.Helper()
	net := &fakeNetwork{}
	ev := &events{}
	return NewSessionManager(net, NewEmitter(ev)), net, ev
}

const testAddr = "/ip4/198.51.100.7/udp/4001/quic-v1"

func wireGuardPeer(stop func()) *hostPeer {
	return &hostPeer{link: newLink(nopStream{}), tier: carrier.WireGuard, addr: testAddr, stop: stop}
}

func actions(out []Output) []Action {
	var got []Action
	for _, o := range out {
		got = append(got, o.Action)
	}
	return got
}

// nopStream is a control stream whose peer is never heard from.
type nopStream struct{}

func (nopStream) Read([]byte) (int, error)         { return 0, io.EOF }
func (nopStream) Write(p []byte) (int, error)      { return len(p), nil }
func (nopStream) Close() error                     { return nil }
func (nopStream) Reset() error                     { return nil }
func (nopStream) SetWriteDeadline(time.Time) error { return nil }

func testPeer(t *testing.T) peer.ID {
	t.Helper()
	id, err := peer.Decode("12D3KooWGRUMDGgZgHqZzHqf4dcNBHKPHqXhz9YsHKGHwHhkYFHb")
	if err != nil {
		t.Fatalf("decode peer ID: %v", err)
	}
	return id
}

// TestAttachReportsSession covers what the CONNECTED event tells an operator: one event
// per session, naming the tier its traffic actually rides and where the peer is.
func TestAttachReportsSession(t *testing.T) {
	t.Parallel()
	sm, _, ev := newTestManager(t)
	id := testPeer(t)

	hp := wireGuardPeer(func() {})
	sm.attach(id, hp)
	sm.detach(id, hp)

	emitted := ev.decoded(t)
	if got := actions(emitted); !slices.Equal(got, []Action{CONNECTED, DISCONNECT}) {
		t.Fatalf("emitted %v, want one CONNECTED then one DISCONNECT", got)
	}
	if emitted[0].Tier != carrier.WireGuard || emitted[0].Addr != testAddr || emitted[0].SessionId != id {
		t.Errorf("CONNECTED = %+v, want tier %q, addr %q, session %s", emitted[0], carrier.WireGuard, testAddr, id)
	}
}

// TestDetachChecksIdentity guards the ABA hazard flowTable.remove documents: a session
// can still be unwinding when the peer reconnects and attaches a replacement, and
// evicting by peer alone would end the live one.
func TestDetachChecksIdentity(t *testing.T) {
	t.Parallel()
	sm, _, ev := newTestManager(t)
	id := testPeer(t)

	stale := wireGuardPeer(func() {})
	sm.attach(id, stale)
	// Attaching a replacement retires the predecessor, but the predecessor's own
	// deferred detach still runs afterwards.
	sm.attach(id, wireGuardPeer(func() {}))
	sm.detach(id, stale)

	sm.mu.Lock()
	_, stillRegistered := sm.peers[id]
	sm.mu.Unlock()
	if !stillRegistered {
		t.Fatal("a stale detach evicted the live session")
	}
	// The displaced session ended exactly once, at the attach that displaced it.
	if got := actions(ev.decoded(t)); !slices.Equal(got, []Action{CONNECTED, DISCONNECT, CONNECTED}) {
		t.Errorf("emitted %v, want CONNECTED, DISCONNECT, CONNECTED", got)
	}
}

// TestAttachRetiresPredecessor covers the leak a second negotiation would otherwise
// cause: only one session can carry a peer's traffic, so the displaced one has to be
// told to release its netstack, pipe and substrate.
func TestAttachRetiresPredecessor(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	stopped := make(chan struct{})
	sm.attach(id, wireGuardPeer(func() { close(stopped) }))
	sm.attach(id, wireGuardPeer(func() {}))

	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the displaced session was never retired")
	}
}

// TestAttachWhileClosing covers the window between Shutdown starting and a plane's
// own context noticing: an attach that took then would leave a plane nothing stops.
func TestAttachWhileClosing(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	sm.Shutdown()

	stopped := make(chan struct{})
	hp := wireGuardPeer(func() { close(stopped) })
	sm.attach(id, hp)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("a plane attached during shutdown was never stopped")
	}
	sm.mu.Lock()
	_, attached := sm.peers[id]
	sm.mu.Unlock()
	if attached {
		t.Error("attach took a plane after shutdown")
	}
	sm.detach(id, hp)
}

// TestShutdownStopsSessionsBeforeWaiting is the deadlock guard: each negotiator serves
// its session until stopped, so Shutdown must stop sessions before waiting on them.
func TestShutdownStopsSessionsBeforeWaiting(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	if !sm.beginNegotiation(id) {
		t.Fatal("beginNegotiation refused on a live manager")
	}
	release := make(chan struct{})
	sm.attach(id, wireGuardPeer(func() { close(release) }))
	go func() {
		<-release
		sm.endNegotiation()
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		sm.Shutdown()
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Shutdown waited for a session it never stopped")
	}
}

// TestRemoveStopsSession covers the operator DISCONNECT path: closing the peer's libp2p
// connection does not reach a data plane that is not made of libp2p streams.
func TestRemoveStopsSession(t *testing.T) {
	t.Parallel()
	sm, net, ev := newTestManager(t)
	id := testPeer(t)

	stopped := make(chan struct{})
	hp := wireGuardPeer(func() { close(stopped) })
	sm.attach(id, hp)

	sm.Remove(id)

	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Remove left the peer's session running")
	}
	// The session's own unwinding must not emit a second DISCONNECT.
	sm.detach(id, hp)

	net.mu.Lock()
	closed := len(net.closed)
	net.mu.Unlock()
	if closed != 1 {
		t.Errorf("ClosePeer called %d times, want 1", closed)
	}
	if got := actions(ev.decoded(t)); !slices.Equal(got, []Action{CONNECTED, DISCONNECT}) {
		t.Fatalf("emitted %v, want CONNECTED then one DISCONNECT", got)
	}
	if ids := sm.List(); len(ids) != 0 {
		t.Errorf("List = %v after Remove, want empty", ids)
	}
}

// TestRemoveWithoutSessionIsNoOp preserves the documented contract that
// disconnecting a peer that is not connected emits nothing.
func TestRemoveWithoutSessionIsNoOp(t *testing.T) {
	t.Parallel()
	sm, net, ev := newTestManager(t)

	sm.Remove(testPeer(t))

	net.mu.Lock()
	closed := len(net.closed)
	net.mu.Unlock()
	if closed != 0 {
		t.Errorf("ClosePeer called %d times for an unconnected peer, want 0", closed)
	}
	if emitted := ev.decoded(t); len(emitted) != 0 {
		t.Errorf("emitted %+v for an unconnected peer, want nothing", emitted)
	}
}

// TestNegotiatorsRefusedAfterShutdown pins what makes the negotiate handler safe to
// wait on: once Shutdown has begun, a handler libp2p dispatched just before removal
// cannot Add concurrently with Wait.
func TestNegotiatorsRefusedAfterShutdown(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	if !sm.beginNegotiation(id) {
		t.Fatal("beginNegotiation refused before shutdown")
	}
	waited := make(chan struct{})
	go func() {
		sm.Shutdown()
		close(waited)
	}()

	select {
	case <-waited:
		t.Fatal("Shutdown returned while a negotiation was still in flight")
	case <-time.After(50 * time.Millisecond):
	}

	sm.endNegotiation()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown did not return after the last negotiation finished")
	}
	if sm.beginNegotiation(id) {
		t.Error("beginNegotiation accepted after shutdown; a late handler could race Wait")
	}
}

func TestRemoveSendsBye(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	local, remote := streamPair(t)
	sm.attach(id, &hostPeer{link: newLink(local), tier: carrier.Libp2p, stop: func() {}})
	sm.Remove(id)

	if got := readAll(t, remote); got != byeFrame {
		t.Fatalf("removed peer received %s, want the Bye frame %s", got, byeFrame)
	}
}

func TestShutdownByesAndStopsEveryPeer(t *testing.T) {
	t.Parallel()
	sm, _, ev := newTestManager(t)

	type peerEnd struct {
		remote  net.Conn
		stopped chan struct{}
	}
	var ends []peerEnd
	for range 2 {
		local, remote := streamPair(t)
		end := peerEnd{remote: remote, stopped: make(chan struct{})}
		sm.attach(test.RandPeerIDFatal(t), &hostPeer{link: newLink(local), tier: carrier.Libp2p, stop: func() { close(end.stopped) }})
		ends = append(ends, end)
	}
	sm.Shutdown()

	for i, end := range ends {
		if got := readAll(t, end.remote); got != byeFrame {
			t.Errorf("peer %d received %s, want the Bye frame %s", i, got, byeFrame)
		}
		select {
		case <-end.stopped:
		default:
			t.Errorf("peer %d was not stopped by Shutdown", i)
		}
	}
	if got := actions(ev.decoded(t)); !slices.Equal(got, []Action{CONNECTED, CONNECTED, DISCONNECT, DISCONNECT}) {
		t.Errorf("emitted %v, want each session's CONNECTED and DISCONNECT", got)
	}
}

func adoptDataAsync(sm *SessionManager, id peer.ID, s dataStream) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		sm.adoptData(id, s)
		close(done)
	}()
	return done
}

func requireParked(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
		t.Fatal("adoptData returned instead of waiting on the negotiation in flight")
	case <-time.After(100 * time.Millisecond):
	}
}

func floorHolds(p *floorPipe, s dataStream) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cur != nil && p.cur.s == s
}

// TestAdoptDataWakesWhenNegotiationFails: a data stream parked on a negotiation that then
// fails is reset at once, not held until the negotiate timeout.
func TestAdoptDataWakesWhenNegotiationFails(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	if !sm.beginNegotiation(id) {
		t.Fatal("beginNegotiation refused")
	}
	defer sm.endNegotiation()
	stream := &floorStreamStub{}
	done := adoptDataAsync(sm, id, stream)
	requireParked(t, done)
	sm.abandonNegotiation(id)

	select {
	case <-done:
	case <-time.After(negotiateTimeout / 2):
		t.Fatal("adoptData kept waiting after the negotiation failed")
	}
	if stream.resets != 1 {
		t.Fatalf("stream reset %d times, want 1", stream.resets)
	}
}

// TestAdoptDataWaitsForReplacementSession: while a peer negotiates a replacement, its data
// stream belongs to the replacement, never to the session about to be displaced.
func TestAdoptDataWaitsForReplacementSession(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	old := &hostPeer{link: newLink(nopStream{}), tier: carrier.Libp2p, floor: newFloorPipe(), stop: func() {}}
	if !sm.beginNegotiation(id) {
		t.Fatal("beginNegotiation refused")
	}
	defer sm.endNegotiation()
	sm.attach(id, old)
	if !sm.beginNegotiation(id) {
		t.Fatal("beginNegotiation refused")
	}
	defer sm.endNegotiation()

	stream := &floorStreamStub{}
	done := adoptDataAsync(sm, id, stream)
	requireParked(t, done)
	replacement := &hostPeer{link: newLink(nopStream{}), tier: carrier.Libp2p, floor: newFloorPipe(), stop: func() {}}
	sm.attach(id, replacement)

	select {
	case <-done:
	case <-time.After(negotiateTimeout / 2):
		t.Fatal("adoptData never handed the stream over")
	}
	if floorHolds(old.floor, stream) {
		t.Fatal("stream went to the displaced session")
	}
	if !floorHolds(replacement.floor, stream) {
		t.Fatal("stream did not reach the replacement session")
	}
}

// TestControlReopenAfterRemoveGetsBye: a removed session may still be unwinding, but its peer
// is no longer negotiating, so a control reopen must be told Bye rather than reset to retry.
func TestControlReopenAfterRemoveGetsBye(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	if !sm.beginNegotiation(id) {
		t.Fatal("beginNegotiation refused")
	}
	defer sm.endNegotiation()
	sm.attach(id, wireGuardPeer(func() {}))
	sm.Remove(id)

	local, remote := streamPair(t)
	sm.adoptControl(id, local)
	if got := readAll(t, remote); got != byeFrame {
		t.Fatalf("reopen after Remove received %s, want the Bye frame %s", got, byeFrame)
	}
}
