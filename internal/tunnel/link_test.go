package tunnel

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/p2p"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
)

const linkTestTimeout = 10 * time.Second

const byeFrame = "000000020101"

// testStream is one end of a TCP pair standing in for a libp2p stream.
type testStream struct{ net.Conn }

func (s testStream) Reset() error { return s.Close() }

// streamPair returns a link-side stream and the raw conn its peer holds.
func streamPair(t *testing.T) (ctrlStream, net.Conn) {
	t.Helper()
	local, remote := connPair(t)
	return testStream{local}, remote
}

func runLink(l *link, gone <-chan struct{}, reopen func(context.Context) (ctrlStream, error)) <-chan string {
	done := make(chan string, 1)
	go func() { done <- l.run(context.Background(), gone, reopen) }()
	return done
}

func waitReason(t *testing.T, done <-chan string, want string) {
	t.Helper()
	select {
	case got := <-done:
		if got != want {
			t.Fatalf("link ended with %q, want %q", got, want)
		}
	case <-time.After(linkTestTimeout):
		t.Fatalf("link never ended, want %q", want)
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

func TestLinkSurvivesStreamDropWhilePeerConnected(t *testing.T) {
	t.Parallel()
	local, remote := streamPair(t)
	l := newLink(local)

	reopened := make(chan net.Conn, 4)
	done := runLink(l, make(chan struct{}), func(context.Context) (ctrlStream, error) {
		s, peerEnd := streamPair(t)
		reopened <- peerEnd
		return s, nil
	})
	_ = remote.Close()

	var peerEnd net.Conn
	select {
	case peerEnd = <-reopened:
	case r := <-done:
		t.Fatalf("link ended with %q when its stream dropped while the peer stayed connected", r)
	case <-time.After(linkTestTimeout):
		t.Fatal("link never reopened its dropped stream")
	}
	// A Bye arriving on the replacement proves the link moved onto it.
	writeBye(t, peerEnd)
	waitReason(t, done, linkBye)
}

func TestLinkEndsWhenPeerGone(t *testing.T) {
	t.Parallel()
	local, remote := streamPair(t)
	l := newLink(local)

	gone := make(chan struct{})
	done := runLink(l, gone, func(context.Context) (ctrlStream, error) {
		return nil, errors.New("no connection left")
	})
	_ = remote.Close()
	close(gone)
	waitReason(t, done, linkGone)
}

func TestLinkLegacyPeerNeverReopens(t *testing.T) {
	t.Parallel()
	local, remote := streamPair(t)
	l := newLink(local)

	calls := make(chan struct{}, 8)
	gone := make(chan struct{})
	done := runLink(l, gone, func(context.Context) (ctrlStream, error) {
		calls <- struct{}{}
		return nil, errLegacyPeer
	})
	_ = remote.Close()

	select {
	case <-calls:
	case <-time.After(linkTestTimeout):
		t.Fatal("link never checked whether the peer can reopen")
	}
	select {
	case <-calls:
		t.Fatal("link retried a legacy peer")
	case r := <-done:
		t.Fatalf("legacy link ended with %q before the peer was gone", r)
	case <-time.After(2 * reopenInterval):
	}
	close(gone)
	waitReason(t, done, linkGone)
}

func TestLinkCloseSendsBye(t *testing.T) {
	t.Parallel()
	local, remote := streamPair(t)
	l := newLink(local)
	done := runLink(l, nil, nil)

	l.bye()
	if got := readAll(t, remote); got != byeFrame {
		t.Fatalf("peer received %s, want exactly the Bye frame %s", got, byeFrame)
	}
	waitReason(t, done, linkClosed)
	l.bye()
}

func TestLinkIgnoresUnknownKind(t *testing.T) {
	t.Parallel()
	local, remote := streamPair(t)
	l := newLink(local)
	done := runLink(l, nil, nil)

	if err := writeFrame(remote, control{kind: 7}); err != nil {
		t.Fatalf("write unknown kind: %v", err)
	}
	// A future kind with a body.
	withBody, _ := hex.DecodeString("000000040108abcd")
	if _, err := remote.Write(withBody); err != nil {
		t.Fatalf("write unknown kind with body: %v", err)
	}
	writeBye(t, remote)
	waitReason(t, done, linkBye)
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

	if !sm.beginNegotiation(id) {
		t.Fatal("beginNegotiation refused")
	}
	defer sm.endNegotiation(id)
	sm.adoptControl(id, local)
	if got := readAll(t, remote); got == byeFrame {
		t.Fatal("peer still negotiating received Bye, want a reset it can retry after")
	}
}

// TestControlLinkSurvivesConnectionMigration runs the production handlers and reopen
// over mocknet: closing the connection carrying the link while another remains is
// what a relay-to-direct migration looks like, and the session must survive it.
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
	floorOnly := Options{P2P: p2p.Config{TunnelMode: p2p.TunnelLibp2p}}
	ep, err := endpoint.Parse("tcp")
	if err != nil {
		t.Fatalf("endpoint: %v", err)
	}
	sessions := NewSessionManager(hostH.Network(), NewEmitter(io.Discard))
	setSessionHandlers(ctx, hostH, testEnv(t, floorOnly, false), sessions, ep, 0)
	t.Cleanup(sessions.Shutdown)

	target := hostH.ID()
	s, err := p2p.OpenSignalStream(ctx, clientH, target, p2p.NegotiateProtocolID)
	if err != nil {
		t.Fatalf("open negotiate stream: %v", err)
	}
	p, err := testEnv(t, floorOnly, false).negotiateClient(ctx, s, target.String(), [32]byte{})
	if err != nil || p.id != floor.id {
		t.Fatalf("negotiate = %q, %v; want the floor", p.id, err)
	}

	l := newLink(s)
	gone, stopGone := peerGone(clientH.Network(), target)
	defer stopGone()
	done := make(chan string, 1)
	go func() { done <- l.run(ctx, gone, reopenControl(clientH, target, p2p.ControlProtocolID)) }()

	hp := waitHostPeer(t, sessions, clientH)
	hp.link.mu.Lock()
	adopted := hp.link.changed
	hp.link.mu.Unlock()

	if err := s.Conn().Close(); err != nil {
		t.Fatalf("close the link's connection: %v", err)
	}
	select {
	case <-adopted:
	case r := <-done:
		t.Fatalf("client link ended with %q across a connection migration", r)
	case <-time.After(linkTestTimeout):
		t.Fatal("host never adopted a reopened control stream")
	}
	if got := clientH.Network().Connectedness(target); got != network.Connected {
		t.Fatalf("client connectedness = %v after migration, want connected", got)
	}

	if err := mn.DisconnectPeers(clientH.ID(), target); err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	waitReason(t, done, linkGone)
	hostDone := make(chan struct{})
	go func() {
		sessions.negotiators.Wait()
		close(hostDone)
	}()
	select {
	case <-hostDone:
	case <-time.After(linkTestTimeout):
		t.Fatal("host kept serving a session whose peer is gone")
	}
}

// doublyConnectedPair returns two peers with two connections between them. Mocknet
// reuses an existing connection for every later dial, so the only way to get a second
// is a simultaneous dial from each side; a pair that lost the race is discarded.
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

func waitHostPeer(t *testing.T, sm *SessionManager, client host.Host) *hostPeer {
	t.Helper()
	deadline := time.After(linkTestTimeout)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		sm.mu.Lock()
		hp := sm.peers[client.ID()]
		sm.mu.Unlock()
		if hp != nil {
			return hp
		}
		select {
		case <-tick.C:
		case <-deadline:
			t.Fatal("host never registered the negotiated peer")
		}
	}
}
