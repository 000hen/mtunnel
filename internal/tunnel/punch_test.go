package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"mtunnel-libp2p/internal/nat"
	"mtunnel-libp2p/internal/p2p"
)

func testNegotiator(t testing.TB, opts Options) negotiator {
	t.Helper()
	n, err := newNegotiator(opts)
	if err != nil {
		t.Fatalf("build negotiator: %v", err)
	}
	return n
}

func testHello(t *testing.T, mode p2p.TunnelMode) Hello {
	t.Helper()
	return testNegotiator(t, Options{P2P: p2p.Config{TunnelMode: mode}}).hello()
}

// connPair returns the two ends of a loopback TCP connection, closed automatically
// when the test finishes. A real socket, not net.Pipe: the Hello swap is symmetric
// (both sides send before either receives), which needs a buffered transport - the
// same reason wire_test.go uses loopback TCP.
func connPair(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	type accepted struct {
		conn net.Conn
		err  error
	}
	accept := make(chan accepted, 1)
	go func() {
		conn, err := listener.Accept()
		accept <- accepted{conn, err}
	}()

	dialed, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	got := <-accept
	if got.err != nil {
		_ = dialed.Close()
		t.Fatalf("accept: %v", got.err)
	}

	t.Cleanup(func() {
		_ = dialed.Close()
		_ = got.conn.Close()
	})
	return dialed, got.conn
}

// TestHelloSwapTimesOutOnSilentPeer: a peer that accepts the negotiate stream and
// never replies must not hang the client or pin a host handler.
func TestHelloSwapTimesOutOnSilentPeer(t *testing.T) {
	t.Parallel()
	conn, peer := connPair(t)

	// Read and discard the local Hello so the write completes, then stay silent.
	go func() { _, _ = io.Copy(io.Discard, peer) }()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := swap(ctx, conn, testHello(t, p2p.TunnelAuto), &Hello{})
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("hello swap error = %v, want context.DeadlineExceeded", err)
	}
	// The deadline must be what returns, not some unrelated slow path.
	if elapsed > 5*time.Second {
		t.Fatalf("hello swap took %v to honour a 50ms deadline", elapsed)
	}
}

// fakePunchAgent stands in for nat.Agent so punch phases can be driven without ICE.
type fakePunchAgent struct {
	local      nat.Credentials
	connectErr error

	mu     sync.Mutex
	conn   net.Conn // what Connect hands out; a dead one when unset
	closed int
}

func (f *fakePunchAgent) Local() nat.Credentials { return f.local }

func (f *fakePunchAgent) AddRemote(nat.Credentials) error { return nil }

func (f *fakePunchAgent) Connect(context.Context, bool) (net.Conn, error) {
	if f.connectErr != nil {
		return nil, f.connectErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conn == nil {
		conn, peer := net.Pipe()
		_ = peer.Close()
		f.conn = conn
	}
	return f.conn, nil
}

func (f *fakePunchAgent) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed++
	if f.conn != nil {
		return f.conn.Close()
	}
	return nil
}

func (f *fakePunchAgent) closeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func gatheredCredentials(tag string) nat.Credentials {
	return nat.Credentials{
		Ufrag:      tag + "-ufrag",
		Pwd:        tag + "-password",
		Candidates: []string{"candidate:1 1 udp 2130706431 192.0.2.1 40000 typ host"},
	}
}

// punchDeadline MUST stay well below punchExchangeTimeout: a side that returns
// before sending strands its peer for exactly that long, and a looser bound would
// let the stranding pass unnoticed.
const punchDeadline = punchExchangeTimeout / 4

// scriptedAgents is a punchFactory that issues one agent per attempt and drives each
// one's outcome from a script.
//
// A factory rather than a single reusable double on purpose: nat.Agent is documented as
// not reusable - its ICE credentials belong to one attempt - so a retry that handed the
// old agent back would be testing something the production path cannot do. Every agent
// it issues is recorded, which is what lets a test assert both how many attempts ran and
// that each got its own agent.
type scriptedAgents struct {
	tag string
	// fail[n] fails the (n+1)th attempt's connectivity checks. Attempts past the end of
	// the script succeed.
	fail []bool

	mu     sync.Mutex
	issued []*fakePunchAgent
}

func (s *scriptedAgents) factory() punchFactory {
	return func(context.Context, nat.Config) (punchAgent, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		agent := &fakePunchAgent{local: gatheredCredentials(s.tag)}
		if n := len(s.issued); n < len(s.fail) && s.fail[n] {
			agent.connectErr = errors.New("checks timed out")
		}
		s.issued = append(s.issued, agent)
		return agent, nil
	}
}

func (s *scriptedAgents) made() []*fakePunchAgent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.issued)
}

// runPunchPair drives both halves of punch against each other over a real loopback
// stream with the given agreed attempt count, and returns each side's error.
//
// Both sides are given the same count deliberately: production derives it from
// EffectivePunchAttempts, which is symmetric by construction, and a test that
// passed different numbers would be exercising a state the wire cannot produce.
func runPunchPair(t *testing.T, attempts uint8, client, host *scriptedAgents) (clientErr, hostErr error) {
	t.Helper()
	clientConn, hostConn := connPair(t)
	opts := Options{PunchTimeout: time.Second, PunchAttempts: attempts}

	type outcome struct {
		side string
		conn net.Conn
		err  error
	}
	done := make(chan outcome, 2)
	run := func(side string, rw net.Conn, controlling bool, agents *scriptedAgents) {
		n := negotiator{opts: opts, newAgent: agents.factory()}
		conn, err := n.punch(context.Background(), rw, controlling, "peer-"+side, attempts)
		done <- outcome{side: side, conn: conn, err: err}
	}
	go run("client", clientConn, true, client)
	go run("host", hostConn, false, host)

	seen := make([]string, 0, 2)
	for range 2 {
		select {
		case got := <-done:
			seen = append(seen, got.side)
			// Whatever the verdict, a punch that returns must not leave a conn
			// behind for a caller that was handed an error.
			if got.err != nil && got.conn != nil {
				t.Errorf("%s returned an error and a conn; the conn should have been released", got.side)
			}
			if got.conn != nil {
				t.Cleanup(func() { _ = got.conn.Close() })
			}
			if got.side == "client" {
				clientErr = got.err
			} else {
				hostErr = got.err
			}
		case <-time.After(punchDeadline):
			t.Fatalf("punch stalled: only %v finished within %v; the two sides are out of lockstep", seen, punchDeadline)
		}
	}
	return clientErr, hostErr
}

// TestPunchRetriesInLockstep is the retry's central claim: the two sides make the same
// number of attempts and stop on the same one, whichever of them actually failed.
//
// The asymmetric rows are the point. Each side runs its own ICE agent against its own
// NAT, so "did the punch work" has two answers, and a side that acted on its own answer
// alone would go on to a QUIC handshake while its peer looped back to gather - two
// message types crossing on one stream, which is a hang rather than a fallback.
func TestPunchRetriesInLockstep(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		attempts    uint8
		clientFails []bool
		hostFails   []bool
		wantErr     bool
		wantAgents  int
	}{
		{
			name:       "both land on the first attempt",
			attempts:   2,
			wantErr:    false,
			wantAgents: 1,
		},
		{
			// The recovery the retry exists for: a first attempt that failed for a
			// reason a second one does not hit.
			name:        "client fails once then lands",
			attempts:    2,
			clientFails: []bool{true},
			wantErr:     false,
			wantAgents:  2,
		},
		{
			// The host is the one that failed, but the client retries too - and had to
			// throw away a conn that worked, because a conn the peer does not
			// share is not one.
			name:       "host fails once then lands",
			attempts:   2,
			hostFails:  []bool{true},
			wantErr:    false,
			wantAgents: 2,
		},
		{
			// Exhaustion is the floor, and it is bounded: exactly the agreed number of
			// attempts, not one more.
			name:        "both fail every attempt",
			attempts:    2,
			clientFails: []bool{true, true},
			hostFails:   []bool{true, true},
			wantErr:     true,
			wantAgents:  2,
		},
		{
			// A single attempt still swaps its outcome, so the host drops a punch only it landed.
			name:        "a single agreed attempt does not retry",
			attempts:    1,
			clientFails: []bool{true},
			wantErr:     true,
			wantAgents:  1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client := &scriptedAgents{tag: "client", fail: tt.clientFails}
			host := &scriptedAgents{tag: "host", fail: tt.hostFails}
			clientErr, hostErr := runPunchPair(t, tt.attempts, client, host)

			clientAgents, hostAgents := client.made(), host.made()
			if len(clientAgents) != tt.wantAgents || len(hostAgents) != tt.wantAgents {
				t.Errorf("agents issued = client %d / host %d, want %d each", len(clientAgents), len(hostAgents), tt.wantAgents)
			}

			// The verdict is joint, so the two sides must agree.
			if (clientErr != nil) != (hostErr != nil) {
				t.Errorf("sides disagree: client = %v, host = %v", clientErr, hostErr)
			}
			if (clientErr != nil) != tt.wantErr {
				t.Errorf("punch error = %v, want error: %v", clientErr, tt.wantErr)
			}

			// Every agent but the surviving one must be closed. That includes agents
			// whose own Connect succeeded: keeping one would leak an ICE agent and, worse,
			// tempt a caller into using a conn the peer abandoned.
			assertSpentAgentsClosed(t, "client", clientAgents, clientErr == nil)
			assertSpentAgentsClosed(t, "host", hostAgents, hostErr == nil)
		})
	}
}

// assertSpentAgentsClosed checks that every agent from a superseded attempt was released.
// When the punch succeeded the final agent is the live one and must NOT be closed - it
// owns the conn the punched path is about to run on.
func assertSpentAgentsClosed(t *testing.T, side string, agents []*fakePunchAgent, succeeded bool) {
	t.Helper()
	for i, agent := range agents {
		closed := agent.closeCount()
		last := i == len(agents)-1
		if last && succeeded {
			if closed != 0 {
				t.Errorf("%s agent %d closed %d times, want 0 - it owns the surviving conn", side, i, closed)
			}
			continue
		}
		if closed == 0 {
			t.Errorf("%s agent %d was never closed; a superseded punch attempt leaks its ICE agent", side, i)
		}
	}
}

// TestHelloResolvesPaths pins the property negotiation rests on: both sides see the same
// pair of Hellos and so reach the same shared paths with no extra round trip, each learning
// the other's QUIC fingerprint from it.
func TestHelloResolvesPaths(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		clientMode p2p.TunnelMode
		hostMode   p2p.TunnelMode
		want       pathSet
		wantErr    bool
	}{
		{name: "auto both sides", clientMode: p2p.TunnelAuto, hostMode: p2p.TunnelAuto, want: punchPath | libp2pPath},
		{name: "punch forced on one side", clientMode: p2p.TunnelPunch, hostMode: p2p.TunnelAuto, want: punchPath},
		{name: "host pinned to the floor", clientMode: p2p.TunnelAuto, hostMode: p2p.TunnelLibp2p, want: libp2pPath},
		{name: "client pinned to the floor", clientMode: p2p.TunnelLibp2p, hostMode: p2p.TunnelAuto, want: libp2pPath},
		// A forced path is a policy, not just a preference: a peer that cannot provide it
		// must fail negotiation before either side claims a path.
		{name: "incompatible forcing", clientMode: p2p.TunnelPunch, hostMode: p2p.TunnelLibp2p, wantErr: true},
	}

	type outcome struct {
		peer   Hello
		shared pathSet
		err    error
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			clientConn, hostConn := connPair(t)
			client := testNegotiator(t, Options{P2P: p2p.Config{TunnelMode: tt.clientMode}})
			host := testNegotiator(t, Options{P2P: p2p.Config{TunnelMode: tt.hostMode}})

			run := func(conn net.Conn, n negotiator) <-chan outcome {
				out := make(chan outcome, 1)
				go func() {
					var o outcome
					o.peer, o.shared, o.err = n.agree(t.Context(), conn)
					out <- o
				}()
				return out
			}
			// Start both sides before awaiting either: neither completes until its
			// counterpart has sent.
			clientOut, hostOut := run(clientConn, client), run(hostConn, host)
			c, h := <-clientOut, <-hostOut

			if tt.wantErr {
				if c.err == nil || h.err == nil {
					t.Fatalf("agree errors: client=%v host=%v, want both to fail", c.err, h.err)
				}
				return
			}
			if c.err != nil || h.err != nil {
				t.Fatalf("agree errors: client=%v host=%v", c.err, h.err)
			}
			if c.shared != tt.want || h.shared != tt.want {
				t.Fatalf("shared paths = client %#02x / host %#02x, want %#02x on both", c.shared, h.shared, tt.want)
			}
			if c.peer.Fingerprint != host.identity.Fingerprint || h.peer.Fingerprint != client.identity.Fingerprint {
				t.Error("a side did not learn its peer's QUIC fingerprint from the Hello")
			}
		})
	}
}
