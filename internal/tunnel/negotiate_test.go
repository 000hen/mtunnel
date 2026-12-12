package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/nat"
	"mtunnel-libp2p/internal/p2p"
	"mtunnel-libp2p/internal/quicnet"
)

// These tests drive the production negotiation on both sides - the punch lockstep, the real
// QUIC handshake over the punched conn, the verdict swap and the fall to the floor - with only
// the punch replaced: a loopback UDP pair is exactly the shape of the conn ICE nominates.

const (
	// A refused handshake costs exactly this; a working one lands in milliseconds over loopback.
	negotiateHandshakeTimeout = time.Second
	// A stall detector, not a performance assertion.
	negotiateDeadline = 30 * time.Second
)

// udpLink connects an unconnected UDP socket to one fixed peer, the shape of the conn ICE
// nominates. Datagrams from anyone else are skipped.
type udpLink struct {
	*net.UDPConn
	remote *net.UDPAddr
}

func (u udpLink) Read(p []byte) (int, error) {
	for {
		n, addr, err := u.ReadFromUDP(p)
		if err != nil || addr.Port == u.remote.Port {
			return n, err
		}
	}
}

func (u udpLink) Write(p []byte) (int, error) { return u.WriteToUDP(p, u.remote) }
func (u udpLink) RemoteAddr() net.Addr        { return u.remote }

func listenUDP(t testing.TB) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// udpPair is two punched conns that reach each other.
func udpPair(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()
	a, b := listenUDP(t), listenUDP(t)
	return udpLink{a, b.LocalAddr().(*net.UDPAddr)}, udpLink{b, a.LocalAddr().(*net.UDPAddr)}
}

// blackholePair is two punched conns whose datagrams all go to a socket nobody reads: the punch
// landed, but nothing gets through, so the QUIC handshake times out on both sides.
func blackholePair(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()
	sink := listenUDP(t).LocalAddr().(*net.UDPAddr)
	return udpLink{listenUDP(t), sink}, udpLink{listenUDP(t), sink}
}

// oneSidedHandshakePair is two punched conns where the client's datagrams stop arriving once it
// has heard from the host: the client completes the QUIC handshake from the host's flight, but its
// Finished never reaches the host, whose handshake times out.
func oneSidedHandshakePair(t testing.TB) (net.Conn, net.Conn) {
	client, host := udpPair(t)
	return &muteOnceHeard{Conn: client}, host
}

type muteOnceHeard struct {
	net.Conn
	heard atomic.Bool
}

func (m *muteOnceHeard) Read(p []byte) (int, error) {
	n, err := m.Conn.Read(p)
	if err == nil {
		m.heard.Store(true)
	}
	return n, err
}

func (m *muteOnceHeard) Write(p []byte) (int, error) {
	if m.heard.Load() {
		return len(p), nil
	}
	return m.Conn.Write(p)
}

// fixedAgent is a punch factory whose agents land conn, or fail when conn is nil.
func fixedAgent(conn net.Conn, tag string) punchFactory {
	return func(context.Context, nat.Config) (punchAgent, error) {
		agent := &fakePunchAgent{local: gatheredCredentials(tag), conn: conn}
		if conn == nil {
			agent.connectErr = errors.New("checks timed out")
		}
		return agent, nil
	}
}

// negotiateRun is one two-sided run of the production negotiation over one negotiate stream.
type negotiateRun struct {
	path       Path
	client     *quicnet.Client
	err        error
	host       hostPlane
	hostErr    error
	floorsOpen atomic.Int32
}

func negotiateOptions(mode p2p.TunnelMode) Options {
	return Options{P2P: p2p.Config{TunnelMode: mode}, HandshakeTimeout: negotiateHandshakeTimeout}
}

// runNegotiation runs both sides; clientConn and hostConn are what each side's punch lands, nil
// for a punch that fails.
func runNegotiation(t *testing.T, clientMode, hostMode p2p.TunnelMode, clientConn, hostConn net.Conn, network endpoint.Network) *negotiateRun {
	t.Helper()
	client, host := testNegotiator(t, negotiateOptions(clientMode)), testNegotiator(t, negotiateOptions(hostMode))
	client.newAgent, host.newAgent = fixedAgent(clientConn, "client"), fixedAgent(hostConn, "host")
	return runNegotiators(t, client, host, network)
}

// runNegotiators runs both sides over one negotiate stream. The floor is a TCP pair standing in
// for the client's data stream.
func runNegotiators(t *testing.T, client, host negotiator, network endpoint.Network) *negotiateRun {
	t.Helper()
	clientSignal, hostSignal := connPair(t)
	clientData, hostData := connPair(t)
	hostFloor := newFloorPipe()
	hostFloor.adopt(testStream{hostData})
	t.Cleanup(func() { _ = hostFloor.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), negotiateDeadline)
	defer cancel()
	run := &negotiateRun{}
	hostDone := make(chan struct{})
	go func() {
		defer close(hostDone)
		run.host, run.hostErr = host.negotiateHost(ctx, testStream{hostSignal}, hostFloor, network, "test-client")
	}()
	run.path, run.client, run.err = client.negotiateClient(ctx, testStream{clientSignal}, "test-host", func() *floorPipe {
		run.floorsOpen.Add(1)
		p := newFloorPipe()
		p.adopt(testStream{clientData})
		return p
	})
	select {
	case <-hostDone:
	case <-ctx.Done():
		t.Fatal("host half of the negotiation never finished")
	}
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

// TestNegotiateCarriesTraffic settles each path both sides agree on and carries TCP and UDP
// through the QUIC session on it. The fallback rows are the regression test for the hand-off:
// a punch or a handshake that fails must leave both sides on the floor, still in step.
func TestNegotiateCarriesTraffic(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		clientMode p2p.TunnelMode
		pair       func(testing.TB) (net.Conn, net.Conn)
		network    endpoint.Network
		want       Path
	}{
		{"punch tcp", p2p.TunnelAuto, udpPair, endpoint.TCP, PathPunch},
		{"punch udp", p2p.TunnelAuto, udpPair, endpoint.UDP, PathPunch},
		{"floor tcp", p2p.TunnelLibp2p, udpPair, endpoint.TCP, PathLibp2p},
		{"floor udp", p2p.TunnelLibp2p, udpPair, endpoint.UDP, PathLibp2p},
		{"floor after a failed punch", p2p.TunnelAuto, nil, endpoint.TCP, PathLibp2p},
		{"floor after a failed handshake", p2p.TunnelAuto, blackholePair, endpoint.UDP, PathLibp2p},
		{"floor after a one-sided handshake", p2p.TunnelAuto, oneSidedHandshakePair, endpoint.TCP, PathLibp2p},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var clientConn, hostConn net.Conn
			if tc.pair != nil {
				clientConn, hostConn = tc.pair(t)
			}
			run := runNegotiation(t, tc.clientMode, p2p.TunnelAuto, clientConn, hostConn, tc.network)
			if run.err != nil || run.hostErr != nil {
				t.Fatalf("negotiate: client %v, host %v", run.err, run.hostErr)
			}
			if run.path != tc.want || run.host.path != tc.want {
				t.Fatalf("settled on client %q / host %q, want %q", run.path, run.host.path, tc.want)
			}
			if got, want := run.floorsOpen.Load(), int32(0); tc.want == PathLibp2p {
				want = 1
				if got != want {
					t.Errorf("client opened %d floors, want %d", got, want)
				}
			} else if got != want {
				t.Errorf("client opened %d floors on the punched path, want none", got)
			}

			ctx, cancel := context.WithTimeout(context.Background(), negotiateDeadline)
			defer cancel()
			echoThrough(t, ctx, run.client, run.host.host, tc.network)
		})
	}
}

// TestNegotiateForcedPunchHasNoFloor: a side that forces the punched path must fail rather than
// settle on the floor when the punch does not land.
func TestNegotiateForcedPunchHasNoFloor(t *testing.T) {
	t.Parallel()

	run := runNegotiation(t, p2p.TunnelPunch, p2p.TunnelAuto, nil, nil, endpoint.TCP)
	if run.err == nil || run.hostErr == nil {
		t.Fatalf("negotiate: client %v, host %v; want both to fail", run.err, run.hostErr)
	}
	if n := run.floorsOpen.Load(); n != 0 {
		t.Errorf("client opened %d floors under a forced punch", n)
	}
}

// TestOneSidedHandshakeIsOneSided pins the precondition of the one-sided fallback row: over that
// pair the client's handshake completes and only the host's fails, so the verdict swap is what
// keeps the client off a path the host never finished.
func TestOneSidedHandshakeIsOneSided(t *testing.T) {
	t.Parallel()

	clientConn, hostConn := oneSidedHandshakePair(t)
	client, host := testNegotiator(t, negotiateOptions(p2p.TunnelAuto)), testNegotiator(t, negotiateOptions(p2p.TunnelAuto))
	client.newAgent, host.newAgent = fixedAgent(clientConn, "client"), fixedAgent(hostConn, "host")
	clientSignal, hostSignal := connPair(t)

	ctx, cancel := context.WithTimeout(context.Background(), negotiateDeadline)
	defer cancel()
	settled := func(n negotiator, rw net.Conn, controlling bool) <-chan error {
		out := make(chan error, 1)
		go func() {
			peer, _, err := n.agree(ctx, rw)
			if err == nil {
				if controlling {
					_, _, err = punched(ctx, n, rw, true, peer, "test-host", quicnet.Dial)
				} else {
					_, _, err = punched(ctx, n, rw, false, peer, "test-client", func(ctx context.Context, pipe quicnet.Pipe, cfg quicnet.Config) (*quicnet.Host, error) {
						return quicnet.Listen(ctx, pipe, endpoint.TCP, cfg)
					})
				}
			}
			out <- err
		}()
		return out
	}
	clientOut, hostOut := settled(client, clientSignal, true), settled(host, hostSignal, false)
	clientErr, hostErr := <-clientOut, <-hostOut

	if clientErr == nil || clientErr.Error() != "peer's QUIC handshake failed" {
		t.Errorf("client = %v, want only the peer's handshake to have failed", clientErr)
	}
	if hostErr == nil || errors.Is(hostErr, errVerdict) || errors.Is(hostErr, errNegotiateStream) {
		t.Errorf("host = %v, want its own handshake failure", hostErr)
	}
}

// TestHostDesyncMovesBothToTheFloor: a host whose negotiate stream fails mid-punch resets it at
// once, so a client still punching learns of it from the reset rather than its own exchange
// timeout, and both settle on the floor.
func TestHostDesyncMovesBothToTheFloor(t *testing.T) {
	t.Parallel()

	clientConn, hostConn := udpPair(t)
	client, host := testNegotiator(t, negotiateOptions(p2p.TunnelAuto)), testNegotiator(t, negotiateOptions(p2p.TunnelAuto))
	client.newAgent = fixedAgent(clientConn, "client")
	// Credentials the codec refuses to send fail the host's PunchInfo swap on its own side.
	host.newAgent = func(context.Context, nat.Config) (punchAgent, error) {
		local := gatheredCredentials("host")
		local.Ufrag = strings.Repeat("u", maxICEFieldLen+1)
		return &fakePunchAgent{local: local, conn: hostConn}, nil
	}

	start := time.Now()
	run := runNegotiators(t, client, host, endpoint.TCP)
	if elapsed := time.Since(start); elapsed >= punchExchangeTimeout {
		t.Errorf("negotiation took %v; the client waited out its exchange timeout instead of seeing the reset", elapsed)
	}
	if run.err != nil || run.hostErr != nil {
		t.Fatalf("negotiate: client %v, host %v", run.err, run.hostErr)
	}
	if run.path != PathLibp2p || run.host.path != PathLibp2p {
		t.Fatalf("settled on client %q / host %q, want the floor", run.path, run.host.path)
	}
	ctx, cancel := context.WithTimeout(context.Background(), negotiateDeadline)
	defer cancel()
	echoThrough(t, ctx, run.client, run.host.host, endpoint.TCP)
}

// TestHostForcedPunchKeepsAutoClientOffTheFloor runs a punch-only host, which registers no floor
// data handler, against a client in auto mode: the shared path is the punched one alone, and the
// client must settle there without opening a floor.
func TestHostForcedPunchKeepsAutoClientOffTheFloor(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 4*linkTestTimeout)
	defer cancel()
	clientNeg, hostNeg := punchingNegotiators(t, p2p.TunnelAuto, p2p.TunnelPunch)
	f := newHostFixture(t, ctx, hostNeg)
	if slices.Contains(f.host.Mux().Protocols(), p2p.DataProtocolID) {
		t.Fatal("a punch-only host registered the floor's data handler")
	}

	path, plane, _, floors := f.negotiate(t, ctx, clientNeg)
	if path != PathPunch || floors != 0 {
		t.Fatalf("negotiated %q with %d floors, want %q with none", path, floors, PathPunch)
	}
	if sess := waitSession(t, f.sessions, f.client); sess.path != PathPunch {
		t.Errorf("host attached on %q, want %q", sess.path, PathPunch)
	}

	c, err := plane.Dial(ctx, endpoint.TCP)
	if err != nil {
		t.Fatalf("dial through the session: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(linkTestTimeout))
	want := "over the punched path"
	if _, err := c.Write([]byte(want)); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
		t.Fatalf("echo = %q, %v; want %q", got, err, want)
	}
}

// TestFailedVerdictSwapEndsSession: a client that completed the punched handshake but cannot
// learn the host's verdict must end the session, not fall to the floor, since the host may be
// using the punched path.
func TestFailedVerdictSwapEndsSession(t *testing.T) {
	t.Parallel()

	clientConn, hostConn := udpPair(t)
	opts := Options{HandshakeTimeout: negotiateHandshakeTimeout}
	client, host := testNegotiator(t, opts), testNegotiator(t, opts)
	client.newAgent, host.newAgent = fixedAgent(clientConn, "client"), fixedAgent(hostConn, "host")
	clientSignal, hostSignal := connPair(t)

	ctx, cancel := context.WithTimeout(context.Background(), negotiateDeadline)
	defer cancel()
	hostDone := make(chan error, 1)
	go func() {
		hostDone <- func() error {
			peer, _, err := host.agree(ctx, hostSignal)
			if err != nil {
				return err
			}
			conn, err := host.punch(ctx, hostSignal, false, "test-client", peer.PunchAttempts)
			if err != nil {
				return err
			}
			qh, err := quicnet.Listen(ctx, quicnet.ConnPipe(conn), endpoint.TCP, host.quicConfig(peer.Fingerprint, punchPacketSize, time.Second))
			if err != nil {
				return err
			}
			defer qh.Close()
			// The handshake completed; the host goes away instead of sending its verdict.
			return hostSignal.Close()
		}()
	}()

	floors := 0
	_, qc, err := client.negotiateClient(ctx, testStream{clientSignal}, "test-host", func() *floorPipe {
		floors++
		return newFloorPipe()
	})
	if hostErr := <-hostDone; hostErr != nil {
		t.Fatalf("scripted host: %v", hostErr)
	}
	if err == nil {
		_ = qc.Close()
		t.Fatal("negotiation succeeded without the host's verdict")
	}
	if !errors.Is(err, errVerdict) {
		t.Errorf("negotiate = %v, want a verdict swap failure", err)
	}
	if floors != 0 {
		t.Errorf("client opened %d floors after a failed verdict swap, want none", floors)
	}
}

// echoThrough bounces a payload off the host end of one conn through the session, which is the
// only evidence that the path is actually carrying traffic rather than merely built.
func echoThrough(t *testing.T, ctx context.Context, client *quicnet.Client, host *quicnet.Host, network endpoint.Network) {
	t.Helper()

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

	c, err := client.Dial(ctx, network)
	if err != nil {
		t.Fatalf("dial %s through the session: %v", network, err)
	}
	defer c.Close()

	payload := []byte("negotiated round trip")
	read := make(chan error, 1)
	go func() {
		got := make([]byte, 65535)
		n, err := io.ReadAtLeast(c, got, len(payload))
		if err == nil && string(got[:n]) != string(payload) {
			err = fmt.Errorf("round trip returned %q, want %q", got[:n], payload)
		}
		read <- err
	}()
	// The path is unreliable, and UDP above it has nothing to retransmit with.
	for attempt := 0; ; attempt++ {
		if _, err := c.Write(payload); err != nil {
			t.Fatalf("write: %v", err)
		}
		select {
		case err := <-read:
			if err != nil {
				t.Fatalf("read back: %v", err)
			}
			return
		case <-time.After(time.Second):
		}
		if network == endpoint.TCP || attempt == 10 || ctx.Err() != nil {
			t.Fatal("no echo came back")
		}
	}
}
