package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"mtunnel-libp2p/internal/carrier"
	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/nat"
	"mtunnel-libp2p/internal/vnet"
)

// These tests drive the real fallback ladder - the real WireGuard device, the real
// QUIC handshake, the real substrate hand-off between them - with only the punch
// itself replaced. That is the one part that needs a NAT to be interesting, and the
// part whose result is a plain net.Conn, so a loopback socket pair substitutes for it
// exactly.
//
// What they exist to catch is the class of bug that only appears on the second rung:
// the first tier's teardown leaving the shared substrate unusable. Nothing in a
// single-tier test can see that, and in production it would present as "the cascade
// ran and every fallback failed" - which reads like bad luck rather than a defect.

const (
	// cascadeHandshakeTimeout is how long a rung gets to prove itself. A refused rung
	// costs exactly this, and a working one lands in single-digit milliseconds over
	// loopback, so it is sized for the slowest plausible machine rather than tuned.
	cascadeHandshakeTimeout = time.Second

	// cascadeDeadline bounds the whole exchange, generously: it is a stall detector,
	// not a performance assertion.
	cascadeDeadline = 30 * time.Second
)

// udpLink connects an unconnected UDP socket to one fixed peer, which is the shape
// nat.Agent's punched conn has: ICE nominated a single candidate pair, so there is
// exactly one address to read from and write to.
type udpLink struct {
	*net.UDPConn
	remote *net.UDPAddr
}

func (u udpLink) Read(p []byte) (int, error) {
	n, _, err := u.UDPConn.ReadFromUDP(p)
	return n, err
}

func (u udpLink) Write(p []byte) (int, error) { return u.UDPConn.WriteToUDP(p, u.remote) }
func (u udpLink) RemoteAddr() net.Addr        { return u.remote }

// substrateShape selects what the rungs of a ladder run actually sit on.
type substrateShape int

const (
	// punchedSubstrate is production's shape. nat.Agent.Connect never hands a rung the
	// socket it punched: it hands over nat.WithDeadlines(conn), because pion/ice
	// implements the deadline setters as stubs that record nothing. That wrapper is the
	// thing the hand-off between rungs actually depends on, so it is the default here.
	punchedSubstrate substrateShape = iota

	// rawSubstrate is the bare loopback socket, whose deadlines the kernel implements.
	// It is the control, kept so a break in deadlineConn stays distinguishable from a
	// break in a rung: both shapes failing means a rung is at fault, only the punched
	// one failing means the wrapper is.
	rawSubstrate

	// stubDeadlineSubstrate accepts a read deadline and does nothing with it, which is
	// what pion/ice's Conn does and the reason nat.WithDeadlines exists at all.
	//
	// It is fault injection, not a shape production ships: a rung tearing down on one of
	// these cannot release its read loop, so it waits out the close grace and closes the
	// substrate to break out. Any teardown that outlasts the grace ends the same way -
	// a device too busy to come back, say - but this is the one trigger that fires
	// deterministically, which is what a test needs.
	stubDeadlineSubstrate
)

// stubDeadlineConn accepts deadlines and ignores them, exactly as pion/ice's Conn does.
type stubDeadlineConn struct{ net.Conn }

func (stubDeadlineConn) SetDeadline(time.Time) error      { return nil }
func (stubDeadlineConn) SetReadDeadline(time.Time) error  { return nil }
func (stubDeadlineConn) SetWriteDeadline(time.Time) error { return nil }

// substratePair returns the two ends of a loopback UDP link, standing in for what a
// punch produces. A real datagram socket rather than net.Pipe because both tiers above
// the punch are datagram protocols and a message boundary is not a detail either of
// them can do without.
//
// What the socket's own read deadlines are is deliberately *not* what the ladder runs
// on. The kernel implements them and they simply work, so a hand-off tested against
// one is tested against an implementation that cannot exhibit the failure mode the
// test exists for. Under punchedSubstrate
// each end is wrapped exactly as Agent.Connect wraps a punched conn, so the deadline
// implementation under test is the one the shipped binary runs on.
func substratePair(t *testing.T, shape substrateShape) (net.Conn, net.Conn) {
	t.Helper()

	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}

	a, b := listen(), listen()
	var one, two net.Conn = udpLink{a, b.LocalAddr().(*net.UDPAddr)}, udpLink{b, a.LocalAddr().(*net.UDPAddr)}
	switch shape {
	case punchedSubstrate:
		// No extra cleanup: each wrapper's pump is parked in its socket's Read, and the
		// close registered above is what releases it - the same event that releases it
		// in production, where Agent.Close closes the sockets underneath.
		one, two = nat.WithDeadlines(one), nat.WithDeadlines(two)
	case stubDeadlineSubstrate:
		one, two = stubDeadlineConn{one}, stubDeadlineConn{two}
	}
	return one, two
}

// fixedAgent is a punch factory that hands out one already-connected substrate.
func fixedAgent(substrate net.Conn, tag string) punchFactory {
	return func(context.Context, nat.Config) (punchAgent, error) {
		return &fakePunchAgent{local: gatheredCredentials(tag), conn: substrate}, nil
	}
}

// hostCarrier records every rung the host was asked to serve. A refused rung fails
// Serve at once, exactly as a host whose own rung failed: nothing is signalled back.
type hostCarrier struct {
	carrier.Carrier
	refuse bool
	served *[]carrier.ID
}

func (c hostCarrier) Serve(ctx context.Context, substrate net.Conn, peerCredential []byte) (carrier.Pipe, error) {
	*c.served = append(*c.served, c.ID())
	if c.refuse {
		return nil, errors.New("refused by test")
	}
	return c.Carrier.Serve(ctx, substrate, peerCredential)
}

// cascadeRun is one two-sided run: the client's climb against the production
// negotiateHost, over one negotiate stream and one substrate pair.
type cascadeRun struct {
	client  plane
	err     error
	host    plane
	hostErr error
	served  []carrier.ID
}

func runCascade(t *testing.T, shape substrateShape, refuse ...carrier.ID) cascadeRun {
	t.Helper()

	opts := Options{HandshakeTimeout: cascadeHandshakeTimeout}
	client := testEnv(t, opts)
	host := testEnv(t, opts)
	clientSub, hostSub := substratePair(t, shape)
	client.newAgent = fixedAgent(clientSub, "client")
	host.newAgent = fixedAgent(hostSub, "host")

	var run cascadeRun
	for i, c := range host.carriers {
		host.carriers[i] = hostCarrier{Carrier: c, refuse: slices.Contains(refuse, c.ID()), served: &run.served}
	}

	clientSignal, hostSignal := connPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), cascadeDeadline)
	defer cancel()

	hostDone := make(chan struct{})
	go func() {
		defer close(hostDone)
		run.host, run.hostErr = host.negotiateHost(ctx, NewExchange(hostSignal), "cascade-client")
	}()

	x := NewExchange(clientSignal)
	local := client.hello()
	_, peerHello, err := exchangeHello(ctx, x, local, negotiateTimeout)
	if err != nil {
		t.Fatalf("hello: %v", err)
	}
	cascade, err := RequiredCascade(local, peerHello)
	if err != nil {
		t.Fatalf("cascade: %v", err)
	}
	run.client, run.err = client.climb(ctx, x, peerHello, cascade, "cascade-host", false)

	select {
	case <-hostDone:
	case <-ctx.Done():
		t.Fatal("host half of the cascade never finished")
	}
	t.Cleanup(func() {
		_ = run.client.close()
		_ = run.host.close()
	})
	return run
}

// TestCascadeCarriesTraffic runs the ladder to each upper tier and then carries TCP and
// UDP through a session netstack on the winning pipe - a stronger claim than "the
// handshake completed".
//
// The QUIC rows are also the regression test for a substrate handed on in an unusable
// state: the client tries WireGuard, gets nothing back, tears it down, and brings QUIC up
// on the very same punched conn. The WireGuard bind releases its receive loop with a read
// deadline in the past; if it does not clear that deadline on the way out, every QUIC read
// fails instantly and the second rung can never come up.
//
// Only the punched rows prove anything about production; the raw row is what tells you
// whether a failure came from deadlineConn or from a rung - see substrateShape.
func TestCascadeCarriesTraffic(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		shape   substrateShape
		refuse  []carrier.ID
		want    carrier.ID
		network endpoint.Network
	}{
		{"wireguard tcp", punchedSubstrate, nil, carrier.WireGuard, endpoint.TCP},
		{"wireguard udp", punchedSubstrate, nil, carrier.WireGuard, endpoint.UDP},
		{"quic after wireguard tcp", punchedSubstrate, []carrier.ID{carrier.WireGuard}, carrier.QUIC, endpoint.TCP},
		{"quic after wireguard udp", punchedSubstrate, []carrier.ID{carrier.WireGuard}, carrier.QUIC, endpoint.UDP},
		{"quic after wireguard raw", rawSubstrate, []carrier.ID{carrier.WireGuard}, carrier.QUIC, endpoint.TCP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			run := runCascade(t, tc.shape, tc.refuse...)
			if run.err != nil {
				t.Fatalf("climb: %v (host: %v)", run.err, run.hostErr)
			}
			if run.hostErr != nil {
				t.Fatalf("host half: %v", run.hostErr)
			}
			if run.client.id != tc.want {
				t.Fatalf("client settled on tier %q, want %q", run.client.id, tc.want)
			}
			if run.host.id != tc.want {
				t.Fatalf("host stood up tier %q, want %q", run.host.id, tc.want)
			}

			ctx, cancel := context.WithTimeout(context.Background(), cascadeDeadline)
			defer cancel()
			echoThrough(t, ctx, run.client.pipe, run.host.pipe, tc.network)
		})
	}
}

// TestCascadeExhaustsEveryRung covers the other end of the ladder: with no rung able
// to come up, the client has to give up and tell the host so, rather than hang or
// leave the host serving a tier nobody is on. The host's libp2p data handler is
// already live, so naming the floor is the whole handover.
func TestCascadeExhaustsEveryRung(t *testing.T) {
	t.Parallel()

	run := runCascade(t, punchedSubstrate, carrier.WireGuard, carrier.QUIC)
	if run.err == nil {
		t.Fatalf("climb unexpectedly succeeded on tier %q", run.client.id)
	}
	if run.hostErr != nil {
		t.Fatalf("host half: %v", run.hostErr)
	}
	if run.host.id != carrier.Libp2p {
		t.Errorf("host settled on %q, want the libp2p floor the client named", run.host.id)
	}
	// Every rung, in order. This is the baseline the abandoned substrate case below is
	// measured against: both end on the floor, and what tells them apart is how much of
	// the ladder the client got through first.
	want := []carrier.ID{carrier.WireGuard, carrier.QUIC}
	if !slices.Equal(run.served, want) {
		t.Errorf("host was asked for %v, want %v", run.served, want)
	}
}

// TestCascadeStopsWhenTheSubstrateIsAbandoned covers the failure that made a recoverable
// WireGuard problem an unrecoverable session: a rung whose teardown cannot release its
// read loop closes the shared substrate to break out, and everything below it then fails
// for a reason that has nothing to do with that tier.
//
// The client must notice and stop. Continuing costs a wasted handshake timeout and, worse,
// produces a report naming QUIC as broken when QUIC was never given a substrate to run on
// - which is exactly how this has been presenting in the field.
//
// The substrate here accepts read deadlines and ignores them; see stubDeadlineSubstrate
// for why that stands in for every way a teardown outlasts the close grace.
func TestCascadeStopsWhenTheSubstrateIsAbandoned(t *testing.T) {
	t.Parallel()

	run := runCascade(t, stubDeadlineSubstrate, carrier.WireGuard)
	if run.err == nil {
		t.Fatalf("climb unexpectedly succeeded on tier %q", run.client.id)
	}
	if !errors.Is(run.err, carrier.ErrSubstrateAbandoned) {
		t.Errorf("climb error = %v, want one reporting an abandoned substrate", run.err)
	}
	if run.hostErr != nil {
		t.Fatalf("host half: %v", run.hostErr)
	}

	// The whole point: WireGuard, then straight to the floor. A QUIC request in here
	// means the client tried a rung on a conn that was already closed.
	want := []carrier.ID{carrier.WireGuard}
	if !slices.Equal(run.served, want) {
		t.Errorf("host was asked for %v, want %v - the client kept climbing on a dead substrate", run.served, want)
	}
	if run.host.id != carrier.Libp2p {
		t.Errorf("host settled on %q, want the libp2p floor the client named", run.host.id)
	}
}

// echoThrough runs a session netstack on each end of the winning pipe and bounces a
// payload off the host end of one virtual connection, which is the only evidence that
// the tier is actually carrying traffic rather than merely built.
func echoThrough(t *testing.T, ctx context.Context, clientPipe, hostPipe carrier.Pipe, network endpoint.Network) {
	t.Helper()

	host, err := vnet.NewHost(hostPipe, string(network))
	if err != nil {
		t.Fatalf("host netstack: %v", err)
	}
	defer host.Close()
	client, err := vnet.NewClient(clientPipe)
	if err != nil {
		t.Fatalf("client netstack: %v", err)
	}
	defer client.Close()

	go func() {
		c, err := host.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 65535)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			if _, err := c.Write(buf[:n]); err != nil {
				return
			}
		}
	}()

	c, err := client.Dial(ctx, string(network))
	if err != nil {
		t.Fatalf("dial %s through the tunnel: %v", network, err)
	}
	defer c.Close()

	payload := []byte("cascade round trip")
	got := make([]byte, 65535)
	// The pipe is unreliable, and UDP above it has nothing to retransmit with.
	for attempt := 0; ; attempt++ {
		if _, err := c.Write(payload); err != nil {
			t.Fatalf("write: %v", err)
		}
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		n, err := io.ReadAtLeast(c, got, len(payload))
		if err == nil {
			if string(got[:n]) != string(payload) {
				t.Fatalf("round trip returned %q, want %q", got[:n], payload)
			}
			return
		}
		if network == endpoint.TCP || attempt == 10 || ctx.Err() != nil {
			t.Fatalf("read back: %v", err)
		}
	}
}
