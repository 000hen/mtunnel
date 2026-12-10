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

// These tests drive the real fallback ladder - the real WireGuard device, the real QUIC
// handshake, the real hand-off between them on one substrate - with only the punch replaced:
// a loopback socket pair behind nat.Substrate is exactly what a punch produces. They exist to
// catch the bug that only appears on the second rung: the first rung's teardown leaving the
// shared substrate unusable, which in production reads like every fallback failing by bad luck.

const (
	// A refused rung costs exactly this; a working one lands in milliseconds over loopback.
	cascadeHandshakeTimeout = time.Second
	// A stall detector, not a performance assertion.
	cascadeDeadline = 30 * time.Second
)

// udpLink connects an unconnected UDP socket to one fixed peer, the shape of the conn ICE
// nominates.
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

// substratePair wraps each end of a loopback UDP pair as Agent.Connect wraps a punched conn.
func substratePair(t *testing.T) (*nat.Substrate, *nat.Substrate) {
	t.Helper()
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		return c
	}
	a, b := listen(), listen()
	one := nat.NewSubstrate(udpLink{a, b.LocalAddr().(*net.UDPAddr)})
	two := nat.NewSubstrate(udpLink{b, a.LocalAddr().(*net.UDPAddr)})
	t.Cleanup(func() {
		_ = one.Close()
		_ = two.Close()
	})
	return one, two
}

// fixedAgent is a punch factory that hands out one already-connected substrate.
func fixedAgent(sub *nat.Substrate, tag string) punchFactory {
	return func(context.Context, nat.Config) (punchAgent, error) {
		return &fakePunchAgent{local: gatheredCredentials(tag), sub: sub}, nil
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

func runCascade(t *testing.T, refuse ...carrier.ID) cascadeRun {
	t.Helper()

	opts := Options{HandshakeTimeout: cascadeHandshakeTimeout}
	client := testEnv(t, opts)
	host := testEnv(t, opts)
	clientSub, hostSub := substratePair(t)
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
		run.host, run.hostErr = host.negotiateHost(ctx, hostSignal, "cascade-client")
	}()

	x := clientSignal
	local := client.hello()
	var peerHello Hello
	if err := swap(ctx, x, local, &peerHello); err != nil {
		t.Fatalf("hello: %v", err)
	}
	cascade, err := RequiredCascade(local, peerHello)
	if err != nil {
		t.Fatalf("cascade: %v", err)
	}
	run.client, run.err = client.climb(ctx, x, peerHello, cascade, "cascade-host")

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

// TestCascadeCarriesTraffic runs the ladder to each upper tier and then carries TCP and UDP
// through a session netstack on the winning pipe. The QUIC rows are the regression test for
// the hand-off: the client tries WireGuard, gets nothing back, tears it down, and brings QUIC
// up on a fresh lease of the very same substrate.
func TestCascadeCarriesTraffic(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		refuse  []carrier.ID
		want    carrier.ID
		network endpoint.Network
	}{
		{"wireguard tcp", nil, carrier.WireGuard, endpoint.TCP},
		{"wireguard udp", nil, carrier.WireGuard, endpoint.UDP},
		{"quic after wireguard tcp", []carrier.ID{carrier.WireGuard}, carrier.QUIC, endpoint.TCP},
		{"quic after wireguard udp", []carrier.ID{carrier.WireGuard}, carrier.QUIC, endpoint.UDP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			run := runCascade(t, tc.refuse...)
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

	run := runCascade(t, carrier.WireGuard, carrier.QUIC)
	if run.err == nil {
		t.Fatalf("climb unexpectedly succeeded on tier %q", run.client.id)
	}
	if run.hostErr != nil {
		t.Fatalf("host half: %v", run.hostErr)
	}
	if run.host.id != carrier.Libp2p {
		t.Errorf("host settled on %q, want the libp2p floor the client named", run.host.id)
	}
	// Every rung, in order.
	want := []carrier.ID{carrier.WireGuard, carrier.QUIC}
	if !slices.Equal(run.served, want) {
		t.Errorf("host was asked for %v, want %v", run.served, want)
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
