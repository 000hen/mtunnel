package carrier

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

const quicTestTimeout = 20 * time.Second

// udpLink presents one end of a real loopback UDP socket pair as a net.Conn.
//
// The tests deliberately use actual sockets rather than an in-memory fake. The whole
// package is written against the awkward parts of a punched substrate - message
// boundaries, working read deadlines, one fixed peer - and a fake would be free to be
// more accommodating than the real thing on exactly those points.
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

func udpPair(t *testing.T) (net.Conn, net.Conn) {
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
	return udpLink{a, b.LocalAddr().(*net.UDPAddr)}, udpLink{b, a.LocalAddr().(*net.UDPAddr)}
}

type quicPair struct {
	client, host       *quicPipe
	clientSub, hostSub net.Conn
}

// establish brings up both ends of a pipe over a fresh socket pair.
func establish(t *testing.T) quicPair {
	t.Helper()

	clientID, err := newQUICIdentity()
	if err != nil {
		t.Fatalf("client identity: %v", err)
	}
	hostID, err := newQUICIdentity()
	if err != nil {
		t.Fatalf("host identity: %v", err)
	}

	clientSub, hostSub := udpPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), quicTestTimeout)
	defer cancel()

	type result struct {
		pipe *quicPipe
		err  error
	}
	accepted := make(chan result, 1)
	go func() {
		pipe, err := quicAccept(ctx, hostSub, quicConfig{Identity: hostID, PeerFingerprint: clientID.fingerprint})
		accepted <- result{pipe, err}
	}()

	client, err := quicDial(ctx, clientSub, quicConfig{Identity: clientID, PeerFingerprint: hostID.fingerprint})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	got := <-accepted
	if got.err != nil {
		t.Fatalf("accept: %v", got.err)
	}
	t.Cleanup(func() { _ = got.pipe.Close() })

	return quicPair{client: client, host: got.pipe, clientSub: clientSub, hostSub: hostSub}
}

// TestPipeCarriesSessionMTU is what SessionMTU rests on: with path MTU discovery off, a
// DATAGRAM frame is bounded by quic-go's initial packet size, and a packet the netstack
// emits at the session MTU must fit in one rather than fail with DatagramTooLargeError.
func TestPipeCarriesSessionMTU(t *testing.T) {
	t.Parallel()

	p := establish(t)
	if p.client.MTU() < SessionMTU {
		t.Fatalf("MTU() = %d, below SessionMTU %d", p.client.MTU(), SessionMTU)
	}
	for _, tc := range []struct {
		name     string
		from, to *quicPipe
		size     int
	}{
		{"small client to host", p.client, p.host, 40},
		{"MTU client to host", p.client, p.host, p.client.MTU()},
		{"MTU host to client", p.host, p.client, p.host.MTU()},
	} {
		want := bytes.Repeat([]byte{byte(tc.size)}, tc.size)
		// Datagrams are unreliable even over loopback, so resend until one lands.
		got := make(chan []byte, 1)
		go func() {
			packet, _ := tc.to.Recv()
			got <- packet
		}()
		deadline := time.After(quicTestTimeout)
		ticker := time.NewTicker(100 * time.Millisecond)
	resend:
		for {
			if err := tc.from.Send(want); err != nil {
				ticker.Stop()
				t.Fatalf("%s: Send(%d bytes): %v", tc.name, tc.size, err)
			}
			select {
			case packet := <-got:
				if !bytes.Equal(packet, want) {
					t.Fatalf("%s: received %d bytes, want %d", tc.name, len(packet), len(want))
				}
				break resend
			case <-ticker.C:
			case <-deadline:
				ticker.Stop()
				t.Fatalf("%s: no datagram arrived", tc.name)
			}
		}
		ticker.Stop()
	}
}

// The pin is the QUIC tier's entire trust model, so a mismatch has to be fatal rather
// than merely logged. InsecureSkipVerify is set on both configs; if the callback were
// wrong this test is what notices that it now accepts anything.
func TestTunnelRejectsMismatchedFingerprint(t *testing.T) {
	t.Parallel()

	clientID, err := newQUICIdentity()
	if err != nil {
		t.Fatalf("client identity: %v", err)
	}
	hostID, err := newQUICIdentity()
	if err != nil {
		t.Fatalf("host identity: %v", err)
	}
	impostor, err := newQUICIdentity()
	if err != nil {
		t.Fatalf("impostor identity: %v", err)
	}

	clientSub, hostSub := udpPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), quicTestTimeout)
	defer cancel()

	// A rejected handshake never completes, so the host end can only give up on its
	// timeout. Shorten it rather than spend the production default on a test.
	const rejectTimeout = 1500 * time.Millisecond

	accepted := make(chan error, 1)
	go func() {
		pipe, err := quicAccept(ctx, hostSub, quicConfig{
			Identity:         hostID,
			PeerFingerprint:  clientID.fingerprint,
			HandshakeTimeout: rejectTimeout,
		})
		if pipe != nil {
			_ = pipe.Close()
		}
		accepted <- err
	}()

	// The client pins a certificate the host does not hold.
	pipe, err := quicDial(ctx, clientSub, quicConfig{
		Identity:         clientID,
		PeerFingerprint:  impostor.fingerprint,
		HandshakeTimeout: rejectTimeout,
	})
	if err == nil {
		_ = pipe.Close()
		t.Fatal("dial succeeded against an unpinned certificate")
	}
	if e := <-accepted; e == nil {
		t.Fatal("accept succeeded even though the client rejected the handshake")
	}
}

func TestTunnelRequiresPeerFingerprint(t *testing.T) {
	t.Parallel()

	id, err := newQUICIdentity()
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	clientSub, _ := udpPair(t)

	ctx, cancel := context.WithTimeout(context.Background(), quicTestTimeout)
	defer cancel()

	// An all-zero fingerprint is what a peer that never sent one decodes to. It must
	// be refused by name rather than becoming an unmatchable pin.
	if _, err := quicDial(ctx, clientSub, quicConfig{Identity: id}); err == nil {
		t.Fatal("dial accepted a zero peer fingerprint")
	}
	if _, err := quicDial(ctx, clientSub, quicConfig{PeerFingerprint: id.fingerprint}); err == nil {
		t.Fatal("dial accepted a missing local identity")
	}
}

// The cascade's defining constraint: a punch is expensive and one substrate has to
// survive a tier failing so the next rung can run on it. If closing the tunnel took
// the substrate with it, WireGuard failing would mean re-punching for QUIC.
func TestTunnelCloseLeavesSubstrateUsable(t *testing.T) {
	t.Parallel()

	p := establish(t)

	if err := p.client.Close(); err != nil {
		t.Fatalf("client close: %v", err)
	}
	if err := p.host.Close(); err != nil {
		t.Fatalf("host close: %v", err)
	}

	// A second close must be harmless: teardown paths call it from more than one
	// place and the substrate is shared.
	if err := p.client.Close(); err != nil {
		t.Fatalf("second client close: %v", err)
	}

	const sentinel = "substrate still ours"
	if _, err := p.clientSub.Write([]byte(sentinel)); err != nil {
		t.Fatalf("write on the substrate after close: %v", err)
	}

	// CONNECTION_CLOSE frames from the teardown may still be in flight, so read past
	// them rather than assuming the sentinel is first.
	if err := p.hostSub.SetReadDeadline(time.Now().Add(quicTestTimeout)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, 2048)
	for {
		n, err := p.hostSub.Read(buf)
		if err != nil {
			t.Fatalf("read on the substrate after close: %v", err)
		}
		if string(buf[:n]) == sentinel {
			return
		}
	}
}

// Closing the pipe must also release a parked Recv, or the session netstack's inbound
// pump would outlive the tier.
func TestPipeCloseReleasesRecv(t *testing.T) {
	t.Parallel()

	p := establish(t)
	blocked := make(chan error, 1)
	go func() {
		_, err := p.host.Recv()
		blocked <- err
	}()

	// Give Recv a moment to actually park before closing under it.
	time.Sleep(50 * time.Millisecond)
	if err := p.host.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	select {
	case err := <-blocked:
		if err == nil {
			t.Fatal("Recv returned a packet after Close")
		}
	case <-time.After(quicTestTimeout):
		t.Fatal("Recv never returned after Close")
	}
}
