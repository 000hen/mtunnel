package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/nat"
	"mtunnel-libp2p/internal/p2p"
	"mtunnel-libp2p/internal/quicnet"
)

type fakeAgent struct {
	local  nat.Credentials
	conn   net.Conn
	closed atomic.Bool
}

func (a *fakeAgent) Local() nat.Credentials          { return a.local }
func (a *fakeAgent) AddRemote(nat.Credentials) error { return nil }

func (a *fakeAgent) Connect(context.Context, bool) (net.Conn, error) {
	if a.conn == nil {
		return nil, errors.New("checks timed out")
	}
	return a.conn, nil
}

func (a *fakeAgent) Close() error {
	a.closed.Store(true)
	if a.conn != nil {
		return a.conn.Close()
	}
	return nil
}

// punches issues one agent per punch attempt; attempt i lands lands[i], or fails if that is nil.
type punches struct {
	local  nat.Credentials
	lands  []net.Conn
	agents []*fakeAgent
}

func (p *punches) agent(context.Context, nat.Config) (punchAgent, error) {
	a := &fakeAgent{local: p.local}
	if a.local.Ufrag == "" {
		a.local = nat.Credentials{Ufrag: "ufrag", Pwd: "password", Candidates: []string{"candidate:1 1 udp 2130706431 192.0.2.1 40000 typ host"}}
	}
	if i := len(p.agents); i < len(p.lands) {
		a.conn = p.lands[i]
	}
	p.agents = append(p.agents, a)
	return a, nil
}

type punchSide struct {
	mode     p2p.TunnelMode
	attempts uint8
	fails    int // leading punch attempts that fail
	local    nat.Credentials
}

func punchingNegotiator(t *testing.T, side punchSide, p *punches) negotiator {
	t.Helper()
	n := testNegotiator(t, Options{P2P: p2p.Config{TunnelMode: side.mode}, PunchAttempts: side.attempts, HandshakeTimeout: time.Second})
	n.newAgent = p.agent
	return n
}

// muteOnceHeard lets the client complete the QUIC handshake but never deliver its Finished.
type muteOnceHeard struct {
	net.Conn
	heard atomic.Bool
}

func (m *muteOnceHeard) Read(p []byte) (int, error) {
	n, err := m.Conn.Read(p)
	m.heard.CompareAndSwap(false, err == nil)
	return n, err
}

func (m *muteOnceHeard) Write(p []byte) (int, error) {
	if m.heard.Load() {
		return len(p), nil
	}
	return m.Conn.Write(p)
}

type negotiation struct {
	path    Path
	client  *quicnet.Client
	err     error
	host    hostPlane
	hostErr error
	floors  int
}

func runNegotiators(t *testing.T, client, host negotiator, network endpoint.Network, wrapHost func(net.Conn) stream) *negotiation {
	t.Helper()
	clientSignal, hostSignal := connPair(t)
	clientData, hostData := connPair(t)
	hostFloor := newFloorPipe()
	hostFloor.adopt(testStream{hostData})
	t.Cleanup(func() { _ = hostFloor.Close() })
	var hostStream stream = testStream{hostSignal}
	if wrapHost != nil {
		hostStream = wrapHost(hostSignal)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*testTimeout)
	defer cancel()
	run := &negotiation{}
	hostDone := make(chan struct{})
	go func() {
		defer close(hostDone)
		run.host, run.hostErr = host.negotiateHost(ctx, hostStream, hostFloor, network, "test-client")
	}()
	run.path, run.client, run.err = client.negotiateClient(ctx, testStream{clientSignal}, "test-host", func() *floorPipe {
		run.floors++
		p := newFloorPipe()
		p.adopt(testStream{clientData})
		return p
	})
	<-hostDone
	t.Cleanup(func() {
		if run.client != nil {
			_ = run.client.Close()
		}
		if run.host.host != nil {
			_ = run.host.host.Close()
		}
	})
	return run
}

func echoThrough(t *testing.T, client *quicnet.Client, host *quicnet.Host, network endpoint.Network) {
	t.Helper()
	go func() {
		if c, err := host.Accept(); err == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()
	c, err := client.Dial(t.Context(), network)
	if err != nil {
		t.Fatalf("dial %s through the session: %v", network, err)
	}
	defer c.Close()
	echoed := make(chan string, 1)
	go func() {
		got := make([]byte, 64)
		n, _ := c.Read(got)
		echoed <- string(got[:n])
	}()
	// UDP has nothing to retransmit with, so resend until an echo arrives.
	for range 10 {
		_, _ = c.Write([]byte("ping"))
		select {
		case got := <-echoed:
			if !strings.HasPrefix(got, "ping") {
				t.Fatalf("echo = %q, want ping", got)
			}
			return
		case <-time.After(time.Second):
		}
	}
	t.Fatal("no echo came back")
}

func TestNegotiation(t *testing.T) {
	t.Parallel()
	const all = 3 // every attempt either side may make
	auto := punchSide{mode: p2p.TunnelAuto}
	for _, tc := range []struct {
		name         string
		client, host punchSide
		pair         func(testing.TB) (net.Conn, net.Conn)
		network      endpoint.Network
		wrapHost     func(net.Conn) stream
		want         Path // empty: both sides fail
		wantAttempts int
	}{
		{name: "auto on both sides lands on punch", client: auto, host: auto, network: endpoint.TCP, want: PathPunch, wantAttempts: 1},
		{name: "forced libp2p on the client lands on the floor", client: punchSide{mode: p2p.TunnelLibp2p}, host: auto, network: endpoint.UDP, want: PathLibp2p},
		{name: "forced libp2p on the host lands on the floor", client: auto, host: punchSide{mode: p2p.TunnelLibp2p}, network: endpoint.TCP, want: PathLibp2p},
		{name: "forced punch on the client lands on punch", client: punchSide{mode: p2p.TunnelPunch}, host: auto, network: endpoint.UDP, want: PathPunch, wantAttempts: 1},
		{name: "forced punch on the host lands on punch", client: auto, host: punchSide{mode: p2p.TunnelPunch}, network: endpoint.TCP, want: PathPunch, wantAttempts: 1},
		{name: "failed punch falls to the floor", client: punchSide{mode: p2p.TunnelAuto, fails: all}, host: punchSide{mode: p2p.TunnelAuto, fails: all}, network: endpoint.UDP, want: PathLibp2p, wantAttempts: 2},
		{name: "one-sided handshake falls to the floor", client: auto, host: auto, pair: func(t testing.TB) (net.Conn, net.Conn) { c, h := udpPair(t); return &muteOnceHeard{Conn: c}, h }, network: endpoint.TCP, want: PathLibp2p, wantAttempts: 1},
		{name: "a retry recovers a failed client punch", client: punchSide{mode: p2p.TunnelAuto, fails: 1}, host: auto, network: endpoint.TCP, want: PathPunch, wantAttempts: 2},
		{name: "a retry recovers a failed host punch", client: auto, host: punchSide{mode: p2p.TunnelAuto, fails: 1}, network: endpoint.UDP, want: PathPunch, wantAttempts: 2},
		{name: "retries stop at the lower attempt count", client: punchSide{mode: p2p.TunnelAuto, attempts: 3, fails: all}, host: punchSide{mode: p2p.TunnelAuto, attempts: 2}, network: endpoint.TCP, want: PathLibp2p, wantAttempts: 2},
		{name: "a single agreed attempt does not retry", client: punchSide{mode: p2p.TunnelAuto, attempts: 1, fails: 1}, host: punchSide{mode: p2p.TunnelAuto, attempts: 3}, network: endpoint.TCP, want: PathLibp2p, wantAttempts: 1},
		{name: "forced punch that fails has no floor", client: punchSide{mode: p2p.TunnelPunch, fails: all}, host: punchSide{mode: p2p.TunnelAuto, fails: all}, network: endpoint.TCP, wantAttempts: 2},
		{name: "disjoint paths share nothing", client: punchSide{mode: p2p.TunnelPunch}, host: punchSide{mode: p2p.TunnelLibp2p}, network: endpoint.TCP},
		// No frame can carry credentials this long, so the host's PunchInfo write fails and it resets the stream.
		{name: "host desync moves both to the floor", client: auto, host: punchSide{mode: p2p.TunnelAuto, local: nat.Credentials{Ufrag: strings.Repeat("u", 1<<16)}}, network: endpoint.TCP, want: PathLibp2p, wantAttempts: 1},
		// A side that cannot learn its peer's verdict may be alone on the punched path, so it cannot fall back.
		{name: "failed verdict swap ends the session", client: auto, host: auto, network: endpoint.TCP, wantAttempts: 1, wrapHost: func(c net.Conn) stream {
			return &frameCutter{stream: testStream{c}, cut: 3} // Hello, PunchInfo and Outcome pass
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pair := tc.pair
			if pair == nil {
				pair = udpPair
			}
			clientPunches, hostPunches := &punches{local: tc.client.local}, &punches{local: tc.host.local}
			for i := range all {
				c, h := pair(t)
				if i < tc.client.fails {
					c = nil
				}
				if i < tc.host.fails {
					h = nil
				}
				clientPunches.lands, hostPunches.lands = append(clientPunches.lands, c), append(hostPunches.lands, h)
			}
			start := time.Now()
			run := runNegotiators(t, punchingNegotiator(t, tc.client, clientPunches), punchingNegotiator(t, tc.host, hostPunches), tc.network, tc.wrapHost)
			if elapsed := time.Since(start); elapsed >= punchExchangeTimeout {
				t.Errorf("negotiation took %v, waiting out the punch exchange timeout", elapsed)
			}

			for side, p := range map[string]*punches{"client": clientPunches, "host": hostPunches} {
				agents := p.agents
				if len(agents) != tc.wantAttempts {
					t.Errorf("%s made %d punch attempts, want %d", side, len(agents), tc.wantAttempts)
				}
				for i, a := range agents[:max(len(agents)-1, 0)] {
					if !a.closed.Load() {
						t.Errorf("%s left the agent of superseded attempt %d open", side, i+1)
					}
				}
			}
			if tc.want == "" {
				if run.err == nil || run.hostErr == nil {
					t.Fatalf("negotiate: client %v, host %v; want both to fail", run.err, run.hostErr)
				}
				if run.floors != 0 {
					t.Errorf("client opened %d floors, want none", run.floors)
				}
				return
			}
			if run.err != nil || run.hostErr != nil {
				t.Fatalf("negotiate: client %v, host %v", run.err, run.hostErr)
			}
			if run.path != tc.want || run.host.path != tc.want {
				t.Fatalf("settled on client %q / host %q, want %q", run.path, run.host.path, tc.want)
			}
			if wantFloors := map[Path]int{PathLibp2p: 1}[tc.want]; run.floors != wantFloors {
				t.Errorf("client opened %d floors, want %d", run.floors, wantFloors)
			}
			echoThrough(t, run.client, run.host.host, tc.network)
		})
	}
}

// frameCutter closes its stream instead of writing frame number cut, counted from zero.
type frameCutter struct {
	stream
	cut, frames, left int
}

func (c *frameCutter) Write(p []byte) (int, error) {
	for rest := p; len(rest) > 0; {
		if c.left == 0 {
			if c.frames == c.cut {
				_ = c.stream.Close()
				return 0, net.ErrClosed
			}
			c.frames++
			c.left = 4 + int(binary.BigEndian.Uint32(rest))
		}
		n := min(c.left, len(rest))
		c.left, rest = c.left-n, rest[n:]
	}
	return c.stream.Write(p)
}

func TestSilentPeerTimesOutHelloSwap(t *testing.T) {
	t.Parallel()
	for _, side := range []string{"client", "host"} {
		t.Run(side, func(t *testing.T) {
			t.Parallel()
			conn, _ := connPair(t)
			n := testNegotiator(t, Options{})
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			var err error
			if side == "client" {
				_, _, err = n.negotiateClient(ctx, testStream{conn}, "silent-host", newFloorPipe)
			} else {
				_, err = n.negotiateHost(ctx, testStream{conn}, newFloorPipe(), endpoint.TCP, "silent-client")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("negotiate = %v, want context.DeadlineExceeded", err)
			}
		})
	}
}
