package tunnel

import (
	"context"
	"encoding/hex"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/p2p"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
)

const linkTestTimeout = 10 * time.Second

const byeFrame = "000000020102"

// testStream is one end of a TCP pair standing in for a libp2p stream.
type testStream struct{ net.Conn }

func (s testStream) Reset() error { return s.Close() }

// streamPair returns a link-side stream and the raw conn its peer holds.
func streamPair(t *testing.T) (stream, net.Conn) {
	t.Helper()
	local, remote := connPair(t)
	return testStream{local}, remote
}

func runLink(l *link) <-chan bool {
	done := make(chan bool, 1)
	go func() { done <- l.run() }()
	return done
}

func waitRun(t *testing.T, done <-chan bool, wantBye bool) {
	t.Helper()
	select {
	case got := <-done:
		if got != wantBye {
			t.Fatalf("link run = %v, want %v (Bye received)", got, wantBye)
		}
	case <-time.After(linkTestTimeout):
		t.Fatal("link never ended")
	}
}

// readAll returns everything the peer end receives until the link closes it.
func readAll(t *testing.T, c net.Conn) string {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(linkTestTimeout))
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read peer end: %v", err)
	}
	return hex.EncodeToString(got)
}

func writeBye(t *testing.T, c net.Conn) {
	t.Helper()
	if err := writeFrame(c, control{kind: controlBye}); err != nil {
		t.Fatalf("write bye: %v", err)
	}
}

func TestLinkSurvivesStreamDrop(t *testing.T) {
	t.Parallel()
	local, remote := streamPair(t)
	l := newLink(local)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reopened := make(chan net.Conn, 4)
	go keepOpen(ctx, l.slot, true, func(context.Context) (stream, error) {
		s, peerEnd := streamPair(t)
		reopened <- peerEnd
		return s, nil
	})
	done := runLink(l)
	_ = remote.Close()

	var peerEnd net.Conn
	select {
	case peerEnd = <-reopened:
	case r := <-done:
		t.Fatalf("link ended (bye=%v) when its stream dropped", r)
	case <-time.After(linkTestTimeout):
		t.Fatal("link never reopened its dropped stream")
	}
	// A Bye arriving on the replacement proves the link moved onto it.
	writeBye(t, peerEnd)
	waitRun(t, done, true)
}

func TestLinkCloseEndsRun(t *testing.T) {
	t.Parallel()
	local, remote := streamPair(t)
	l := newLink(local)
	done := runLink(l)

	l.close()
	waitRun(t, done, false)
	if got := readAll(t, remote); got != "" {
		t.Fatalf("peer received %s on a reset, want nothing", got)
	}
}

func TestLinkByeSendsBye(t *testing.T) {
	t.Parallel()
	local, remote := streamPair(t)
	l := newLink(local)
	done := runLink(l)

	l.bye()
	if got := readAll(t, remote); got != byeFrame {
		t.Fatalf("peer received %s, want exactly the Bye frame %s", got, byeFrame)
	}
	waitRun(t, done, false)
	l.bye()
}

func TestLinkIgnoresUnknownKind(t *testing.T) {
	t.Parallel()
	local, remote := streamPair(t)
	done := runLink(newLink(local))

	if err := writeFrame(remote, control{kind: 7}); err != nil {
		t.Fatalf("write unknown kind: %v", err)
	}
	// A future kind with a body.
	withBody, _ := hex.DecodeString("000000040108abcd")
	if _, err := remote.Write(withBody); err != nil {
		t.Fatalf("write unknown kind with body: %v", err)
	}
	writeBye(t, remote)
	waitRun(t, done, true)
}

func TestHostAnswersUnknownPeerWithBye(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	local, remote := streamPair(t)

	sm.adoptControl(testPeer(t), local)
	if got := readAll(t, remote); got != byeFrame {
		t.Fatalf("unknown peer received %s, want the Bye frame %s", got, byeFrame)
	}
}

// A client that gave up on a punch before the host did reopens while the host is still
// negotiating; Bye would end a session that is about to land on the floor.
func TestHostDoesNotByeAPeerStillNegotiating(t *testing.T) {
	t.Parallel()
	sm, _, _ := newTestManager(t)
	id := testPeer(t)
	local, remote := streamPair(t)

	sess := begin(t, sm, id)
	defer sm.end(id, sess)
	sm.adoptControl(id, local)
	if got := readAll(t, remote); got == byeFrame {
		t.Fatal("peer still negotiating received Bye, want a reset it can retry after")
	}
}

// clientLink runs the client's side of the control link as RunClient does.
func clientLink(ctx context.Context, h host.Host, target peer.ID, s stream) (*link, <-chan bool) {
	l := newLink(s)
	go keepOpen(ctx, l.slot, true, func(ctx context.Context) (stream, error) {
		return p2p.OpenControlStream(ctx, h, target, p2p.ControlProtocolID)
	})
	return l, runLink(l)
}

// TestControlLinkSurvivesConnectionMigration runs the production handlers and reopen over mocknet:
// closing the connection carrying the link while another remains is what a relay-to-direct
// migration looks like, and the session must survive it.
func TestControlLinkSurvivesConnectionMigration(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("mocknet integration")
	}

	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	clientH, hostH := doublyConnectedPair(t, mn)

	ctx, cancel := context.WithTimeout(context.Background(), 4*linkTestTimeout)
	defer cancel()
	cfg := p2p.Config{TunnelMode: p2p.TunnelLibp2p, ConnectionMode: p2p.ConnectionDirectFirst}
	floorOnly := Options{P2P: cfg}
	ep, err := endpoint.Parse("tcp")
	if err != nil {
		t.Fatalf("endpoint: %v", err)
	}
	sessions := NewSessionManager(hostH.Network(), NewEmitter(io.Discard))
	setSessionHandlers(ctx, hostH, testNegotiator(t, floorOnly), sessions, ep, 0)
	t.Cleanup(sessions.Shutdown)

	target := hostH.ID()
	s, err := p2p.OpenSignalStream(ctx, clientH, target, p2p.NegotiateProtocolID)
	if err != nil {
		t.Fatalf("open negotiate stream: %v", err)
	}
	path, plane, err := testNegotiator(t, floorOnly).negotiateClient(ctx, s, target.String(), func() *floorPipe {
		return newClientFloor(ctx, clientH, target, cfg)
	})
	if err != nil || path != PathLibp2p {
		t.Fatalf("negotiate = %q, %v; want the floor", path, err)
	}
	defer plane.Close()

	l, done := clientLink(ctx, clientH, target, s)
	defer l.close()
	gone, stopGone := peerGone(clientH.Network(), target)
	defer stopGone()

	sess := waitSession(t, sessions, clientH)
	sess.link.mu.Lock()
	adopted := sess.link.changed
	sess.link.mu.Unlock()

	if err := s.Conn().Close(); err != nil {
		t.Fatalf("close the link's connection: %v", err)
	}
	select {
	case <-adopted:
	case r := <-done:
		t.Fatalf("client link ended (bye=%v) across a connection migration", r)
	case <-time.After(linkTestTimeout):
		t.Fatal("host never adopted a reopened control stream")
	}
	if got := clientH.Network().Connectedness(target); got != network.Connected {
		t.Fatalf("client connectedness = %v after migration, want connected", got)
	}

	if err := mn.DisconnectPeers(clientH.ID(), target); err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	select {
	case <-gone:
	case <-time.After(linkTestTimeout):
		t.Fatal("the client never saw the peer go")
	}
	hostDone := make(chan struct{})
	go func() {
		sessions.handlers.Wait()
		close(hostDone)
	}()
	select {
	case <-hostDone:
	case <-time.After(linkTestTimeout):
		t.Fatal("host kept serving a session whose peer is gone")
	}
}

// doublyConnectedPair returns two peers with two connections between them. Mocknet reuses an
// existing connection for every later dial, so the only way to get a second is a simultaneous dial
// from each side; a pair that lost the race is discarded.
func doublyConnectedPair(t *testing.T, mn mocknet.Mocknet) (host.Host, host.Host) {
	t.Helper()
	for range 50 {
		a, err := mn.GenPeer()
		if err != nil {
			t.Fatalf("generate peer: %v", err)
		}
		b, err := mn.GenPeer()
		if err != nil {
			t.Fatalf("generate peer: %v", err)
		}
		if _, err := mn.LinkPeers(a.ID(), b.ID()); err != nil {
			t.Fatalf("link peers: %v", err)
		}
		start := make(chan struct{})
		var dials sync.WaitGroup
		dials.Go(func() { <-start; _, _ = mn.ConnectPeers(a.ID(), b.ID()) })
		dials.Go(func() { <-start; _, _ = mn.ConnectPeers(b.ID(), a.ID()) })
		close(start)
		dials.Wait()
		if len(a.Network().ConnsToPeer(b.ID())) >= 2 {
			return a, b
		}
	}
	t.Skip("mocknet never produced two concurrent connections")
	return nil, nil
}

// waitSession returns the client's session once the host has attached it.
func waitSession(t *testing.T, sm *SessionManager, client host.Host) *session {
	t.Helper()
	deadline := time.After(linkTestTimeout)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		sm.mu.Lock()
		sess := sm.sessions[client.ID()]
		attached := sess != nil && sess.attached
		sm.mu.Unlock()
		if attached {
			return sess
		}
		select {
		case <-tick.C:
		case <-deadline:
			t.Fatal("host never attached the negotiated peer")
		}
	}
}
