package tunnel

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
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
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/test"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
)

var floorConfig = p2p.Config{TunnelMode: p2p.TunnelLibp2p, ConnectionMode: p2p.ConnectionDirectFirst}

type hostHarness struct {
	t         *testing.T
	ctx       context.Context
	mn        mocknet.Mocknet
	host      host.Host
	sessions  *SessionManager
	emitter   *Emitter
	events    *events
	clientNeg negotiator
}

func newHostHarness(t *testing.T, punched bool) *hostHarness {
	t.Helper()
	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	hostH, err := mn.GenPeer()
	if err != nil {
		t.Fatalf("generate peer: %v", err)
	}
	ep, err := endpoint.Parse("tcp")
	if err != nil {
		t.Fatalf("endpoint: %v", err)
	}
	hostNeg, clientNeg := testNegotiator(t, Options{P2P: floorConfig}), testNegotiator(t, Options{P2P: floorConfig})
	if punched {
		clientConn, hostConn := udpPair(t)
		auto := punchSide{mode: p2p.TunnelAuto}
		hostNeg = punchingNegotiator(t, auto, &punches{lands: []net.Conn{hostConn}})
		clientNeg = punchingNegotiator(t, auto, &punches{lands: []net.Conn{clientConn}})
	}
	ev := &events{}
	h := &hostHarness{t: t, ctx: t.Context(), mn: mn, host: hostH, emitter: NewEmitter(ev), events: ev, clientNeg: clientNeg}
	h.sessions = NewSessionManager(hostH.Network(), h.emitter)
	setSessionHandlers(h.ctx, hostH, hostNeg, h.sessions, ep, echoService(t))
	t.Cleanup(h.sessions.Shutdown)
	return h
}

// addClient connects a client peer; double gives it two connections, so closing one migrates.
func (h *hostHarness) addClient(double bool) host.Host {
	h.t.Helper()
	for range 50 {
		c, err := h.mn.GenPeer()
		if err != nil {
			h.t.Fatalf("generate peer: %v", err)
		}
		if _, err := h.mn.LinkPeers(c.ID(), h.host.ID()); err != nil {
			h.t.Fatalf("link peers: %v", err)
		}
		if !double {
			if _, err := h.mn.ConnectPeers(c.ID(), h.host.ID()); err != nil {
				h.t.Fatalf("connect peers: %v", err)
			}
			return c
		}
		// Mocknet reuses a connection for later dials; only simultaneous dials yield a second.
		start := make(chan struct{})
		var dials sync.WaitGroup
		dials.Go(func() { <-start; _, _ = h.mn.ConnectPeers(c.ID(), h.host.ID()) })
		dials.Go(func() { <-start; _, _ = h.mn.ConnectPeers(h.host.ID(), c.ID()) })
		close(start)
		dials.Wait()
		if len(c.Network().ConnsToPeer(h.host.ID())) >= 2 {
			return c
		}
	}
	h.t.Skip("mocknet never produced two concurrent connections")
	return nil
}

func (h *hostHarness) floor(c host.Host, opened chan<- network.Stream) func() *floorPipe {
	return func() *floorPipe {
		return newClientFloorPipe(h.ctx, func(ctx context.Context) (stream, error) {
			s, err := p2p.OpenDataStream(network.WithNoDial(ctx, "test"), c, h.host.ID(), floorConfig)
			if err != nil {
				return nil, err
			}
			select {
			case opened <- s:
			default:
			}
			return s, nil
		})
	}
}

func (h *hostHarness) negotiate(c host.Host, newFloor func() *floorPipe) (*quicnet.Client, network.Stream, error) {
	s, err := p2p.OpenSignalStream(h.ctx, c, h.host.ID(), p2p.NegotiateProtocolID)
	if err != nil {
		return nil, nil, err
	}
	_, plane, err := h.clientNeg.negotiateClient(h.ctx, s, h.host.ID().String(), newFloor)
	if err != nil {
		return nil, nil, err
	}
	h.t.Cleanup(func() { _ = plane.Close() })
	return plane, s, nil
}

type clientSession struct {
	plane  *quicnet.Client
	stream network.Stream // negotiate stream, then the first control stream
	link   *link
	ended  chan bool // the link's run result: true once the host said Bye
	data   chan network.Stream
}

func (h *hostHarness) dial(c host.Host) *clientSession {
	h.t.Helper()
	cs := &clientSession{ended: make(chan bool, 1), data: make(chan network.Stream, 16)}
	var err error
	if cs.plane, cs.stream, err = h.negotiate(c, h.floor(c, cs.data)); err != nil {
		h.t.Fatalf("negotiate: %v", err)
	}
	cs.link = newLink(cs.stream)
	go keepOpen(h.ctx, cs.link.slot, true, func(ctx context.Context) (stream, error) {
		return p2p.OpenControlStream(ctx, c, h.host.ID(), p2p.ControlProtocolID)
	})
	go func() { cs.ended <- cs.link.run() }()

	eventually(h.t, "the host listing the session", func() bool { return slices.Contains(h.sessions.List(), c.ID()) })
	return cs
}

func (h *hostHarness) dialThrough(cs *clientSession) net.Conn {
	h.t.Helper()
	c, err := cs.plane.Dial(h.ctx, endpoint.TCP)
	if err != nil {
		h.t.Fatalf("dial through the session: %v", err)
	}
	h.t.Cleanup(func() { _ = c.Close() })
	return c
}

func echo(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(testTimeout))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write %q: %v", msg, err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
		t.Fatalf("echo = %q, %v; want %q", got, err, msg)
	}
}

func peerReply(t *testing.T, s network.Stream) (string, error) {
	t.Helper()
	type reply struct {
		b   []byte
		err error
	}
	done := make(chan reply, 1)
	go func() {
		b, err := io.ReadAll(s)
		done <- reply{b, err}
	}()
	r := within(t, done, "the host closing the stream")
	return hex.EncodeToString(r.b), r.err
}

func expectBye(t *testing.T, cs *clientSession) {
	t.Helper()
	if bye := within(t, cs.ended, "the client's control link ending"); !bye {
		t.Error("the client's control link ended without a Bye")
	}
}

func TestSessionReportsOnceHoweverItEnds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		end  func(h *hostHarness, c host.Host, cs *clientSession)
	}{
		{"client closes its QUIC session", func(_ *hostHarness, _ host.Host, cs *clientSession) { _ = cs.plane.Close() }},
		{"libp2p reports the peer gone", func(h *hostHarness, c host.Host, _ *clientSession) {
			_ = h.mn.DisconnectPeers(c.ID(), h.host.ID())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHostHarness(t, true)
			c := h.addClient(false)
			cs := h.dial(c)
			for _, msg := range []string{"first conn", "second conn"} {
				echo(t, h.dialThrough(cs), msg)
			}
			tc.end(h, c, cs)
			h.events.await(t, 2)
			h.sessions.Shutdown()

			out := h.events.decoded(t)
			if got := h.events.actions(t); !slices.Equal(got, []Action{CONNECTED, DISCONNECT}) {
				t.Fatalf("emitted %v, want one CONNECTED then one DISCONNECT", got)
			}
			if out[0].SessionId != c.ID() || out[0].Tier != PathPunch || out[0].Addr == "" || out[1].SessionId != c.ID() {
				t.Errorf("events = %+v, want the session's peer, its tier %q and its address", out, PathPunch)
			}
		})
	}
}

// A negotiation waits on paths libp2p does not carry, so only libp2p reporting the peer gone stops it.
func TestStreamsAndPeerLossBeforeASession(t *testing.T) {
	t.Parallel()
	h := newHostHarness(t, false)
	c := h.addClient(false)
	open := func(proto protocol.ID) (string, error) {
		s, err := p2p.OpenSignalStream(h.ctx, c, h.host.ID(), proto)
		if err != nil {
			t.Fatalf("open %s: %v", proto, err)
		}
		return peerReply(t, s)
	}
	if got, err := open(p2p.ControlProtocolID); err != nil || got != byeFrame {
		t.Errorf("control stream without a session got %q, %v; want the Bye frame %s", got, err, byeFrame)
	}
	if got, err := open(p2p.DataProtocolID); !errors.Is(err, network.ErrReset) {
		t.Errorf("data stream without a session got %q, %v; want a reset", got, err)
	}
	agreed := make(chan struct{})
	go func() {
		// A floor that never gets a stream holds both sides past the Hello swap.
		_, _, _ = h.negotiate(c, func() *floorPipe { close(agreed); return newFloorPipe() })
	}()
	within(t, agreed, "the Hello swap")
	if got := h.sessions.List(); len(got) != 0 {
		t.Errorf("List = %v while negotiating, want empty", got)
	}
	// A client can give up on a punch before the host does; Bye would end a session about to land.
	if got, err := open(p2p.ControlProtocolID); !errors.Is(err, network.ErrReset) {
		t.Errorf("control stream while negotiating got %q, %v; want a reset", got, err)
	}

	disconnected := make(chan struct{}, 8)
	notifiee := &network.NotifyBundle{DisconnectedF: func(network.Network, network.Conn) { disconnected <- struct{}{} }}
	h.host.Network().Notify(notifiee)
	if err := h.mn.DisconnectPeers(c.ID(), h.host.ID()); err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	within(t, disconnected, "the host seeing the peer go")
	// StopNotify waits out the notification round, so the host has seen the peer gone before it returns.
	h.host.Network().StopNotify(notifiee)
	if _, err := h.mn.ConnectPeers(c.ID(), h.host.ID()); err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	// The host refuses a second negotiation while the first still runs.
	eventually(t, "negotiating again after leaving mid-negotiation", func() bool {
		_, _, err := h.negotiate(c, h.floor(c, nil))
		return err == nil
	})
	h.events.await(t, 1)
	if got := h.events.actions(t); !slices.Equal(got, []Action{CONNECTED}) {
		t.Errorf("emitted %v, want only the second session's CONNECTED", got)
	}
}

func TestHostListsRemovesAndShutsDownSessions(t *testing.T) {
	t.Parallel()
	h := newHostHarness(t, false)
	var clients []host.Host
	var sessions []*clientSession
	for range 3 {
		c := h.addClient(false)
		clients, sessions = append(clients, c), append(sessions, h.dial(c))
	}
	removed := clients[0].ID()
	if _, _, err := h.negotiate(clients[0], h.floor(clients[0], nil)); err == nil {
		t.Fatal("a second negotiation from a peer with a live session was accepted")
	}
	shutdowns := 0
	in := fmt.Sprintf(`{"action":"LIST"}{"action":"DISCONNECT","session_id":%q}{"action":"DISCONNECT","session_id":%q}{"action":"LIST"}{"action":"SHUTDOWN"}{"action":"LIST"}`, removed, test.RandPeerIDFatal(t))
	handleControl(strings.NewReader(in), h.emitter, h.sessions, func() { shutdowns++ })
	if shutdowns != 1 {
		t.Errorf("shutdown requested %d times, want 1", shutdowns)
	}
	expectBye(t, sessions[0])
	// Bye goes out before the host closes the peer; reopening any earlier would ride the
	// connection the close is about to tear down.
	eventually(t, "the host closing the removed peer", func() bool {
		return clients[0].Network().Connectedness(h.host.ID()) != network.Connected
	})
	s, err := p2p.OpenSignalStream(h.ctx, clients[0], h.host.ID(), p2p.ControlProtocolID)
	if err != nil {
		t.Fatalf("open control stream: %v", err)
	}
	if got, err := peerReply(t, s); err != nil || got != byeFrame {
		t.Errorf("control stream reopened after Remove got %q, %v; want the Bye frame %s", got, err, byeFrame)
	}

	done := make(chan struct{})
	go func() {
		h.sessions.Shutdown()
		close(done)
	}()
	within(t, done, "Shutdown returning")
	for _, cs := range sessions[1:] {
		expectBye(t, cs)
	}
	out := h.events.decoded(t)
	want := []Action{CONNECTED, CONNECTED, CONNECTED, LIST, DISCONNECT, LIST, DISCONNECT, DISCONNECT}
	if got := h.events.actions(t); !slices.Equal(got, want) {
		t.Fatalf("emitted %v, want %v: input after SHUTDOWN is not read", got, want)
	}
	if len(out[3].Sessions) != 3 || out[4].SessionId != removed || len(out[5].Sessions) != 2 || slices.Contains(out[5].Sessions, removed) {
		t.Errorf("events = %+v, want all sessions listed, one removed, then the rest", out)
	}
	if _, _, err := h.negotiate(clients[1], h.floor(clients[1], nil)); err == nil {
		t.Error("a negotiation was accepted after Shutdown")
	}
}

// libp2p resets streams when it migrates a connection.
func TestSessionSurvivesStreamLoss(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		lose func(cs *clientSession, data network.Stream)
	}{
		{"data stream reset", func(_ *clientSession, data network.Stream) { _ = data.Reset() }},
		{"data stream's connection closes", func(_ *clientSession, data network.Stream) { _ = data.Conn().Close() }},
		{"control stream's connection closes", func(cs *clientSession, _ network.Stream) { _ = cs.stream.Conn().Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHostHarness(t, false)
			c := h.addClient(true)
			cs := h.dial(c)
			conn := h.dialThrough(cs)
			echo(t, conn, "before")

			tc.lose(cs, <-cs.data)
			echo(t, conn, "after")
			select {
			case bye := <-cs.ended:
				t.Fatalf("the client's control link ended (bye=%v) across the loss", bye)
			default:
			}
			if got := h.events.actions(t); !slices.Equal(got, []Action{CONNECTED}) {
				t.Fatalf("emitted %v across the loss, want the session to continue", got)
			}

			// Only a host holding the client's current control stream, adopted after a loss, hears this Bye.
			cs.link.bye()
			h.events.await(t, 2)
			h.sessions.Shutdown()
			if got := h.events.actions(t); !slices.Equal(got, []Action{CONNECTED, DISCONNECT}) {
				t.Errorf("emitted %v, want one CONNECTED then one DISCONNECT", got)
			}
		})
	}
}
