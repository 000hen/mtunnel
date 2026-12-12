package tunnel

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/p2p"
	"mtunnel-libp2p/internal/quicnet"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/test"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
)

// fakeNetwork embeds the interface so only what SessionManager calls needs implementing; a new
// call site panics on the nil embedded value rather than silently getting a zero result.
type fakeNetwork struct {
	network.Network

	mu     sync.Mutex
	closed []peer.ID
}

func (n *fakeNetwork) ClosePeer(id peer.ID) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.closed = append(n.closed, id)
	return nil
}

func (n *fakeNetwork) closedCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.closed)
}

// events collects what the manager emitted, decoded back from the wire so the test sees exactly
// what an external supervisor would.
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

func (e *events) actions(t *testing.T) []Action {
	t.Helper()
	var got []Action
	for _, o := range e.decoded(t) {
		got = append(got, o.Action)
	}
	return got
}

func newTestManager(t *testing.T) (*SessionManager, *fakeNetwork, *events) {
	t.Helper()
	net := &fakeNetwork{}
	ev := &events{}
	return NewSessionManager(net, NewEmitter(ev)), net, ev
}

const testAddr = "/ip4/198.51.100.7/udp/4001/quic-v1"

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

func begin(t *testing.T, sm *SessionManager, id peer.ID) *session {
	t.Helper()
	sess := sm.begin(context.Background(), id)
	if sess == nil {
		t.Fatal("begin refused a new peer on a live manager")
	}
	return sess
}

// serveFake attaches a session whose handler, like the real one, returns once the session is stopped.
func serveFake(t *testing.T, sm *SessionManager, id peer.ID, l *link) *session {
	t.Helper()
	sess := begin(t, sm, id)
	sess.link, sess.path, sess.addr = l, PathPunch, testAddr
	sm.attach(id, sess)
	go func() {
		<-sess.ctx.Done()
		sm.end(id, sess)
	}()
	return sess
}

func requireStopped(t *testing.T, sess *session) {
	t.Helper()
	select {
	case <-sess.ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the session was never stopped")
	}
}

func requireReturns(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s never returned", what)
	}
}

func inBackground(f func()) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	return done
}

// TestAttachReportsSession covers what the CONNECTED event tells an operator: one event per
// session, naming the path its traffic actually rides and where the peer is.
func TestAttachReportsSession(t *testing.T) {
	t.Parallel()
	sm, _, ev := newTestManager(t)
	id := testPeer(t)

	sess := begin(t, sm, id)
	sess.path, sess.addr = PathPunch, testAddr
	sm.attach(id, sess)
	if got := sm.List(); !slices.Equal(got, []peer.ID{id}) {
		t.Errorf("List = %v, want the attached session", got)
	}
	sm.end(id, sess)

	emitted := ev.decoded(t)
	if got := ev.actions(t); !slices.Equal(got, []Action{CONNECTED, DISCONNECT}) {
		t.Fatalf("emitted %v, want one CONNECTED then one DISCONNECT", got)
	}
	if emitted[0].Tier != PathPunch || emitted[0].Addr != testAddr || emitted[0].SessionId != id {
		t.Errorf("CONNECTED = %+v, want tier %q, addr %q, session %s", emitted[0], PathPunch, testAddr, id)
	}
}

// TestNegotiatingSessionIsUnlisted: a session is reported only once it attaches, and one that never
// does ends without a DISCONNECT.
func TestNegotiatingSessionIsUnlisted(t *testing.T) {
	t.Parallel()
	sm, net, ev := newTestManager(t)
	id := testPeer(t)

	sess := begin(t, sm, id)
	if got := sm.List(); len(got) != 0 {
		t.Errorf("List = %v while negotiating, want empty", got)
	}
	sm.Remove(id)
	if net.closedCount() != 0 || sess.ctx.Err() != nil {
		t.Error("Remove acted on a session that never attached")
	}
	sm.end(id, sess)
	if got := ev.actions(t); len(got) != 0 {
		t.Errorf("emitted %v for a session that never attached, want nothing", got)
	}
}

// TestSecondNegotiationRejected: one peer carries one session, so a second negotiate stream from a
// peer that already has one is refused rather than displacing it.
func TestSecondNegotiationRejected(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	first := begin(t, sm, id)
	if sm.begin(context.Background(), id) != nil {
		t.Fatal("a second negotiation from the same peer was accepted")
	}
	sm.attach(id, first)
	if sm.begin(context.Background(), id) != nil {
		t.Fatal("a negotiation from an attached peer was accepted")
	}
	sm.end(id, first)
	if sess := sm.begin(context.Background(), id); sess == nil {
		t.Fatal("the peer could not negotiate again after its session ended")
	} else {
		sm.end(id, sess)
	}
}

// TestEndChecksIdentity: a removed session can still be unwinding when its peer negotiates a
// successor, and ending it by peer alone would evict the live one.
func TestEndChecksIdentity(t *testing.T) {
	t.Parallel()
	sm, _, ev := newTestManager(t)
	id := testPeer(t)

	stale := begin(t, sm, id)
	stale.link = newLink(nopStream{})
	sm.attach(id, stale)
	sm.Remove(id)
	successor := begin(t, sm, id)
	sm.attach(id, successor)
	sm.end(id, stale)

	if got := sm.List(); !slices.Equal(got, []peer.ID{id}) {
		t.Fatal("a stale end evicted the live session")
	}
	if got := ev.actions(t); !slices.Equal(got, []Action{CONNECTED, DISCONNECT, CONNECTED}) {
		t.Errorf("emitted %v, want CONNECTED, DISCONNECT, CONNECTED", got)
	}
	sm.end(id, successor)
}

// TestAttachWhileClosing covers the window between Shutdown starting and a session's handler
// noticing: an attach then must not report a session nothing will end.
func TestAttachWhileClosing(t *testing.T) {
	t.Parallel()
	sm, _, ev := newTestManager(t)
	id := testPeer(t)

	sess := begin(t, sm, id)
	shut := inBackground(sm.Shutdown)
	requireStopped(t, sess)
	sm.attach(id, sess)
	if got := sm.List(); len(got) != 0 {
		t.Errorf("List = %v, attach took a session after shutdown", got)
	}
	sm.end(id, sess)
	requireReturns(t, shut, "Shutdown")
	if got := ev.actions(t); len(got) != 0 {
		t.Errorf("emitted %v, want nothing", got)
	}
}

// TestHandlersRefusedAfterShutdown pins what makes the negotiate handler safe to wait on: Shutdown
// waits for every handler, and once it has begun a late handler cannot Add concurrently with Wait.
func TestHandlersRefusedAfterShutdown(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	sess := begin(t, sm, id)
	shut := inBackground(sm.Shutdown)
	select {
	case <-shut:
		t.Fatal("Shutdown returned while a handler was still running")
	case <-time.After(50 * time.Millisecond):
	}
	sm.end(id, sess)
	requireReturns(t, shut, "Shutdown")
	if sm.begin(context.Background(), test.RandPeerIDFatal(t)) != nil {
		t.Error("begin accepted after shutdown; a late handler could race Wait")
	}
}

// TestRemoveStopsSession covers the operator DISCONNECT path: closing the peer's libp2p connection
// does not reach a punched path that is not made of libp2p streams.
func TestRemoveStopsSession(t *testing.T) {
	t.Parallel()
	sm, net, ev := newTestManager(t)
	id := testPeer(t)

	sess := serveFake(t, sm, id, newLink(nopStream{}))
	sm.Remove(id)
	requireStopped(t, sess)
	// The handler's own end must not emit a second DISCONNECT.
	sm.Shutdown()

	if n := net.closedCount(); n != 1 {
		t.Errorf("ClosePeer called %d times, want 1", n)
	}
	if got := ev.actions(t); !slices.Equal(got, []Action{CONNECTED, DISCONNECT}) {
		t.Fatalf("emitted %v, want CONNECTED then one DISCONNECT", got)
	}
	if ids := sm.List(); len(ids) != 0 {
		t.Errorf("List = %v after Remove, want empty", ids)
	}
}

// TestRemoveWithoutSessionIsNoOp: disconnecting a peer that is not connected emits nothing.
func TestRemoveWithoutSessionIsNoOp(t *testing.T) {
	t.Parallel()
	sm, net, ev := newTestManager(t)

	sm.Remove(testPeer(t))

	if n := net.closedCount(); n != 0 {
		t.Errorf("ClosePeer called %d times for an unconnected peer, want 0", n)
	}
	if emitted := ev.decoded(t); len(emitted) != 0 {
		t.Errorf("emitted %+v for an unconnected peer, want nothing", emitted)
	}
}

func TestRemoveSendsBye(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	local, remote := streamPair(t)
	serveFake(t, sm, id, newLink(local))
	sm.Remove(id)

	if got := readAll(t, remote); got != byeFrame {
		t.Fatalf("removed peer received %s, want the Bye frame %s", got, byeFrame)
	}
}

// TestShutdownByesAndStopsEveryPeer is also the deadlock guard: each handler serves its session
// until stopped, so Shutdown must stop sessions before waiting on them.
func TestShutdownByesAndStopsEveryPeer(t *testing.T) {
	t.Parallel()
	sm, fnet, ev := newTestManager(t)

	type peerEnd struct {
		remote net.Conn
		sess   *session
	}
	var ends []peerEnd
	for range 2 {
		local, remote := streamPair(t)
		ends = append(ends, peerEnd{remote, serveFake(t, sm, test.RandPeerIDFatal(t), newLink(local))})
	}
	requireReturns(t, inBackground(sm.Shutdown), "Shutdown")

	for i, end := range ends {
		if got := readAll(t, end.remote); got != byeFrame {
			t.Errorf("peer %d received %s, want the Bye frame %s", i, got, byeFrame)
		}
		if end.sess.ctx.Err() == nil {
			t.Errorf("peer %d was not stopped by Shutdown", i)
		}
	}
	if n := fnet.closedCount(); n != 2 {
		t.Errorf("ClosePeer called %d times, want 2", n)
	}
	if got := ev.actions(t); !slices.Equal(got, []Action{CONNECTED, CONNECTED, DISCONNECT, DISCONNECT}) {
		t.Errorf("emitted %v, want each session's CONNECTED and DISCONNECT", got)
	}
}

func floorHolds(p *floorPipe, s stream) bool {
	cur, _ := p.streams.peek()
	return cur != nil && cur.stream == s
}

// TestAdoptDataAdoptsAtOnce: the client opens its data stream before the floor's QUIC handshake,
// so the host's session cannot attach until it has adopted one.
func TestAdoptDataAdoptsAtOnce(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	sess := begin(t, sm, id)
	stream := &floorStreamStub{}
	sm.adoptData(id, stream)
	if !floorHolds(sess.floor, stream) {
		t.Fatal("a negotiating session's floor did not take the stream")
	}
	sm.end(id, sess)
	if stream.resets != 1 {
		t.Fatalf("stream reset %d times when its session ended, want 1", stream.resets)
	}
}

// TestAdoptDataWithoutSessionResets: a data stream from a peer with no session is reset at once.
func TestAdoptDataWithoutSessionResets(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	sess := begin(t, sm, id)
	sm.end(id, sess)
	stream := &floorStreamStub{}
	sm.adoptData(id, stream)
	if stream.resets != 1 {
		t.Fatalf("stream reset %d times, want 1", stream.resets)
	}
}

// hostFixture is the production host handlers on a mocknet peer connected to a client peer.
type hostFixture struct {
	mn       mocknet.Mocknet
	client   host.Host
	host     host.Host
	sessions *SessionManager
	events   *events
}

func newHostFixture(t *testing.T, ctx context.Context, neg negotiator) *hostFixture {
	t.Helper()
	if testing.Short() {
		t.Skip("mocknet integration")
	}
	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	clientH, err := mn.GenPeer()
	if err != nil {
		t.Fatalf("generate peer: %v", err)
	}
	hostH, err := mn.GenPeer()
	if err != nil {
		t.Fatalf("generate peer: %v", err)
	}
	if _, err := mn.LinkPeers(clientH.ID(), hostH.ID()); err != nil {
		t.Fatalf("link peers: %v", err)
	}
	if _, err := mn.ConnectPeers(clientH.ID(), hostH.ID()); err != nil {
		t.Fatalf("connect peers: %v", err)
	}
	ep, err := endpoint.Parse("tcp")
	if err != nil {
		t.Fatalf("endpoint: %v", err)
	}
	ev := &events{}
	sessions := NewSessionManager(hostH.Network(), NewEmitter(ev))
	setSessionHandlers(ctx, hostH, neg, sessions, ep, echoService(t))
	t.Cleanup(sessions.Shutdown)
	return &hostFixture{mn: mn, client: clientH, host: hostH, sessions: sessions, events: ev}
}

// negotiate runs the client's side as RunClient does and counts the floors it opens.
func (f *hostFixture) negotiate(t *testing.T, ctx context.Context, neg negotiator) (Path, *quicnet.Client, network.Stream, int) {
	t.Helper()
	target := f.host.ID()
	s, err := p2p.OpenSignalStream(ctx, f.client, target, p2p.NegotiateProtocolID)
	if err != nil {
		t.Fatalf("open negotiate stream: %v", err)
	}
	floors := 0
	path, plane, err := neg.negotiateClient(ctx, s, target.String(), func() *floorPipe {
		floors++
		return newClientFloor(ctx, f.client, target, p2p.Config{ConnectionMode: p2p.ConnectionDirectFirst})
	})
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	t.Cleanup(func() { _ = plane.Close() })
	return path, plane, s, floors
}

// handlersDone waits for every host handler to return.
func (f *hostFixture) handlersDone(t *testing.T) {
	t.Helper()
	requireReturns(t, inBackground(f.sessions.handlers.Wait), "the host's session handler")
}

// punchingNegotiators are a client and host whose punches land a loopback UDP pair.
func punchingNegotiators(t *testing.T, clientMode, hostMode p2p.TunnelMode) (client, host negotiator) {
	t.Helper()
	clientConn, hostConn := udpPair(t)
	client, host = testNegotiator(t, negotiateOptions(clientMode)), testNegotiator(t, negotiateOptions(hostMode))
	client.newAgent, host.newAgent = fixedAgent(clientConn, "client"), fixedAgent(hostConn, "host")
	return client, host
}

// TestServedSessionReportsOnce runs the production host over mocknet and ends an attached session
// each way it can end on its own: one CONNECTED and one DISCONNECT, whichever it was.
func TestServedSessionReportsOnce(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		end  func(t *testing.T, f *hostFixture, plane *quicnet.Client, s network.Stream)
	}{
		{"client closes its QUIC session", func(t *testing.T, _ *hostFixture, plane *quicnet.Client, _ network.Stream) {
			_ = plane.Close()
		}},
		{"client says Bye", func(t *testing.T, _ *hostFixture, _ *quicnet.Client, s network.Stream) {
			newLink(s).bye()
		}},
		{"libp2p reports the peer gone", func(t *testing.T, f *hostFixture, _ *quicnet.Client, _ network.Stream) {
			if err := f.mn.DisconnectPeers(f.client.ID(), f.host.ID()); err != nil {
				t.Fatalf("disconnect: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 4*linkTestTimeout)
			defer cancel()
			clientNeg, hostNeg := punchingNegotiators(t, p2p.TunnelAuto, p2p.TunnelAuto)
			f := newHostFixture(t, ctx, hostNeg)

			path, plane, s, _ := f.negotiate(t, ctx, clientNeg)
			if path != PathPunch {
				t.Fatalf("negotiated %q, want %q", path, PathPunch)
			}
			waitSession(t, f.sessions, f.client)
			tc.end(t, f, plane, s)
			f.handlersDone(t)
			f.sessions.Shutdown()

			if got := f.events.actions(t); !slices.Equal(got, []Action{CONNECTED, DISCONNECT}) {
				t.Fatalf("emitted %v, want one CONNECTED then one DISCONNECT", got)
			}
		})
	}
}

// TestNegotiationStopsWhenPeerGoes: a host negotiating with a peer that libp2p reports gone stops
// at once, rather than waiting out a path the peer will never open. Here that is the floor, whose
// data stream never comes.
func TestNegotiationStopsWhenPeerGoes(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 4*linkTestTimeout)
	defer cancel()
	floorOnly := negotiateOptions(p2p.TunnelLibp2p)
	f := newHostFixture(t, ctx, testNegotiator(t, floorOnly))

	s, err := p2p.OpenSignalStream(ctx, f.client, f.host.ID(), p2p.NegotiateProtocolID)
	if err != nil {
		t.Fatalf("open negotiate stream: %v", err)
	}
	if err := swap(ctx, s, testNegotiator(t, floorOnly).hello(), &Hello{}); err != nil {
		t.Fatalf("swap Hello: %v", err)
	}
	// Give the host time to move on from the Hello to waiting for the floor.
	time.Sleep(100 * time.Millisecond)
	if err := f.mn.DisconnectPeers(f.client.ID(), f.host.ID()); err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	f.handlersDone(t)
	if got := f.events.actions(t); len(got) != 0 {
		t.Errorf("emitted %v for a session that never attached, want nothing", got)
	}
}

// TestControlReopenAfterRemoveGetsBye: a removed session may still be unwinding, but its peer is no
// longer negotiating, so a control reopen must be told Bye rather than reset to retry.
func TestControlReopenAfterRemoveGetsBye(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)

	serveFake(t, sm, id, newLink(nopStream{}))
	sm.Remove(id)

	local, remote := streamPair(t)
	sm.adoptControl(id, local)
	if got := readAll(t, remote); got != byeFrame {
		t.Fatalf("reopen after Remove received %s, want the Bye frame %s", got, byeFrame)
	}
}
