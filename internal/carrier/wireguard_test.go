package carrier

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// keypair generates one side's static identity the same way internal/tunnel does, so
// these tests exercise the stdlib-X25519-to-WireGuard key compatibility the tier
// depends on rather than a test-only shortcut.
func keypair(t *testing.T) (private, public [32]byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519 key: %v", err)
	}
	copy(private[:], key.Bytes())
	copy(public[:], key.PublicKey().Bytes())
	return private, public
}

// pairedConn presents an unconnected UDP socket as the connected net.Conn Bind
// expects, which is what a punched ICE connection looks like from here: message
// boundaries preserved, one reachable peer, working deadlines.
type pairedConn struct {
	*net.UDPConn
	remote *net.UDPAddr
}

func (c pairedConn) Read(p []byte) (int, error) {
	for {
		n, addr, err := c.UDPConn.ReadFromUDP(p)
		if err != nil {
			return n, err
		}
		// Loopback sockets are reachable by anything on the machine; a real punched
		// path is not, so ignore strays rather than feed them to the device.
		if addr.Port != c.remote.Port {
			continue
		}
		return n, nil
	}
}

func (c pairedConn) Write(p []byte) (int, error) { return c.UDPConn.WriteToUDP(p, c.remote) }
func (c pairedConn) RemoteAddr() net.Addr        { return c.remote }

var _ net.Conn = pairedConn{}

// substratePair returns two connected loopback UDP conns, closed when the test ends.
func substratePair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()

	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("listen UDP: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}

	a, b := listen(), listen()
	return pairedConn{UDPConn: a, remote: b.LocalAddr().(*net.UDPAddr)},
		pairedConn{UDPConn: b, remote: a.LocalAddr().(*net.UDPAddr)}
}

// tunnelPair builds both ends of a tier: two devices that trust each other's keys,
// wired through a real UDP substrate. It returns them with the host first.
func tunnelPair(t *testing.T) (*wgDevice, *wgDevice) {
	t.Helper()

	hostPriv, hostPub := keypair(t)
	clientPriv, clientPub := keypair(t)
	hostSubstrate, clientSubstrate := substratePair(t)

	host, err := newWGDevice(hostSubstrate, wgConfig{PrivateKey: hostPriv, PeerPublicKey: clientPub})
	if err != nil {
		t.Fatalf("build host device: %v", err)
	}
	t.Cleanup(func() { _ = host.Close() })

	client, err := newWGDevice(clientSubstrate, wgConfig{PrivateKey: clientPriv, PeerPublicKey: hostPub, Initiate: true})
	if err != nil {
		t.Fatalf("build client device: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	return host, client
}

// ipv4Packet is the smallest packet the device forwards: it routes on the destination and
// trims to the header's total length, so both have to be real.
func ipv4Packet(payload []byte) []byte {
	p := make([]byte, 20+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8], p[9] = 64, 17
	copy(p[12:], []byte{10, 64, 0, 2})
	copy(p[16:], []byte{10, 64, 0, 1})
	copy(p[20:], payload)
	return p
}

func recvWithin(t *testing.T, p Pipe, timeout time.Duration) []byte {
	t.Helper()
	got := make(chan []byte, 1)
	go func() {
		packet, err := p.Recv()
		if err != nil {
			packet = nil
		}
		got <- packet
	}()
	select {
	case packet := <-got:
		if packet == nil {
			t.Fatal("Recv failed")
		}
		return packet
	case <-time.After(timeout):
		t.Fatal("no packet arrived")
		return nil
	}
}

// TestTunnelRoundTrip is the tier's end-to-end proof: two devices handshake over a real
// socket and carry whole IP packets both ways, which is all a session netstack asks of it.
func TestTunnelRoundTrip(t *testing.T) {
	t.Parallel()
	host, client := tunnelPair(t)

	if err := host.Up(); err != nil {
		t.Fatalf("host Up: %v", err)
	}
	if err := client.Up(); err != nil {
		t.Fatalf("client Up: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	if err := client.WaitHandshake(ctx, 15*time.Second); err != nil {
		t.Fatalf("wait for handshake: %v", err)
	}
	// Noise-IK is one round trip over a socket with no network in between, so this
	// lands in milliseconds when it lands at all. The bound is here to catch the way
	// it silently stops doing that: if both sides initiate at once they cancel each
	// other out and only wireguard-go's 5s retransmit recovers, which a test with a
	// 15s budget would otherwise pass without complaint.
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("handshake took %v; a 1-RTT exchange this slow means it was retransmitted, not negotiated", elapsed)
	}

	for _, tc := range []struct {
		name     string
		from, to *wgDevice
		size     int
	}{
		{"client to host", client, host, 32},
		{"host to client", host, client, 32},
		{"session MTU", client, host, SessionMTU - 20},
	} {
		want := ipv4Packet(bytes.Repeat([]byte{'x'}, tc.size))
		if err := tc.from.Send(want); err != nil {
			t.Fatalf("%s: send: %v", tc.name, err)
		}
		if got := recvWithin(t, tc.to, 10*time.Second); !bytes.Equal(got, want) {
			t.Fatalf("%s: received %d bytes, want the %d-byte packet sent", tc.name, len(got), len(want))
		}
	}
}

// TestTunnelCloseReleasesRecv proves the teardown path: a pump parked in Recv must
// return once the pipe closes, or the session netstack would outlive the tier.
func TestTunnelCloseReleasesRecv(t *testing.T) {
	t.Parallel()
	host, _ := tunnelPair(t)

	if err := host.Up(); err != nil {
		t.Fatalf("host Up: %v", err)
	}
	recvd := make(chan error, 1)
	go func() {
		_, err := host.Recv()
		recvd <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if err := host.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case err := <-recvd:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("Recv after Close = %v, want net.ErrClosed", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Recv never returned after Close")
	}
	if err := host.Send(ipv4Packet(nil)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Send after Close = %v, want net.ErrClosed", err)
	}
}

// TestTunnelCloseLeavesSubstrateOpen pins the ownership decision the tier's teardown
// depends on: internal/nat's agent owns the punched conn, so a device that closed it
// would leave two owners and a double close.
func TestTunnelCloseLeavesSubstrateOpen(t *testing.T) {
	t.Parallel()
	priv, pub := keypair(t)
	substrate, peer := substratePair(t)

	tun, err := newWGDevice(substrate, wgConfig{PrivateKey: priv, PeerPublicKey: pub})
	if err != nil {
		t.Fatalf("build device: %v", err)
	}
	if err := tun.Up(); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if err := tun.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Close is called on every teardown path, sometimes more than once as composed
	// closers unwind, so it has to stay safe to repeat.
	if err := tun.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	if _, err := substrate.Write([]byte("still usable")); err != nil {
		t.Fatalf("substrate unusable after the device closed: %v", err)
	}
	buf := make([]byte, 64)
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	n, err := peer.Read(buf)
	if err != nil {
		t.Fatalf("read from the substrate after the device closed: %v", err)
	}
	if string(buf[:n]) != "still usable" {
		t.Errorf("substrate delivered %q, want %q", buf[:n], "still usable")
	}
}

// TestNewRejectsMissingPeerKey covers the token-compatibility path: a token that
// predates WireGuard support decodes to an all-zero key, and building a device that
// encrypts to nobody would fail later and less clearly.
func TestNewRejectsMissingPeerKey(t *testing.T) {
	t.Parallel()
	priv, _ := keypair(t)
	substrate, _ := substratePair(t)

	tun, err := newWGDevice(substrate, wgConfig{PrivateKey: priv})
	if !errors.Is(err, errNoPeerKey) {
		t.Fatalf("New with a zero peer key = %v, want %v", err, errNoPeerKey)
	}
	if tun != nil {
		t.Error("New returned a tunnel alongside an error")
	}
}

// TestWaitHandshakeTimeout is the fallback trigger: a peer that never answers has to
// surface as a bounded failure so the ladder can drop to the next tier, not as a
// tunnel that hangs.
func TestWaitHandshakeTimeout(t *testing.T) {
	t.Parallel()
	priv, pub := keypair(t)
	// A substrate whose peer socket exists but has no device behind it: packets go
	// somewhere and nothing ever answers.
	substrate, _ := substratePair(t)

	tun, err := newWGDevice(substrate, wgConfig{PrivateKey: priv, PeerPublicKey: pub, Initiate: true})
	if err != nil {
		t.Fatalf("build device: %v", err)
	}
	defer tun.Close()

	if err := tun.Up(); err != nil {
		t.Fatalf("Up: %v", err)
	}

	start := time.Now()
	err = tun.WaitHandshake(context.Background(), 300*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitHandshake error = %v, want it to wrap %v", err, context.DeadlineExceeded)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("WaitHandshake took %v to honour a 300ms timeout", elapsed)
	}
}

// TestWaitHandshakeHonoursContext covers the other way the wait ends: the session is
// being torn down, so the timeout is irrelevant and the wait must return anyway.
func TestWaitHandshakeHonoursContext(t *testing.T) {
	t.Parallel()
	priv, pub := keypair(t)
	substrate, _ := substratePair(t)

	tun, err := newWGDevice(substrate, wgConfig{PrivateKey: priv, PeerPublicKey: pub})
	if err != nil {
		t.Fatalf("build device: %v", err)
	}
	defer tun.Close()

	if err := tun.Up(); err != nil {
		t.Fatalf("Up: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	err = tun.WaitHandshake(ctx, time.Hour)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitHandshake error = %v, want it to wrap %v", err, context.Canceled)
	}
	if elapsed := time.Since(start); elapsed > 30*time.Second {
		t.Errorf("WaitHandshake ignored cancellation for %v", elapsed)
	}
}

// TestIpcConfigShape guards the two lines that are easy to get wrong and fail late:
// set= belongs to the UAPI socket protocol and IpcSet rejects it, and listen_port is
// meaningless to a bind that ignores ports.
//
// It also pins the keepalive to the initiator. That line is what makes device.Up
// speak, so rendering it on both sides is what caused two peers coming up together
// to collide and lose five seconds to a retransmit.
func TestIpcConfigShape(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		initiate bool
		want     []string
		unwanted []string
	}{
		{
			name:     "initiator",
			initiate: true,
			want:     []string{"persistent_keepalive_interval=25\n"},
		},
		{
			name: "responder",
			// Silence until spoken to is the whole point: a responder that sends a
			// keepalive on Up is a responder that initiates.
			unwanted: []string{"persistent_keepalive_interval="},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := wgConfig{
				PrivateKey:    [32]byte{1},
				PeerPublicKey: [32]byte{2},
				Initiate:      tt.initiate,
			}
			got := ipcConfig(cfg, newBind(newFakeConn()))

			want := append([]string{
				"private_key=0100000000000000000000000000000000000000000000000000000000000000\n",
				"public_key=0200000000000000000000000000000000000000000000000000000000000000\n",
				"allowed_ip=0.0.0.0/0\n",
				"endpoint=127.0.0.1:51820\n",
			}, tt.want...)
			for _, line := range want {
				if !strings.Contains(got, line) {
					t.Errorf("ipcConfig missing %q; got:\n%s", line, got)
				}
			}
			for _, line := range append([]string{"set=", "listen_port="}, tt.unwanted...) {
				if strings.Contains(got, line) {
					t.Errorf("ipcConfig contains %q, which IpcSet rejects or ignores; got:\n%s", line, got)
				}
			}

			// The real check that the shape is right: the device parser accepts it.
			substrate, _ := substratePair(t)
			if _, err := newWGDevice(substrate, cfg); err != nil {
				t.Fatalf("IpcSet rejected the rendered config: %v", err)
			}
		})
	}
}
