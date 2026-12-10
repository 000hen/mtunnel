package carrier

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"slices"
	"testing"
	"time"
)

// udpLink is one end of a loopback UDP pair shaped like a substrate lease: one fixed peer,
// whole datagrams, and deadline setters that do nothing, as a lease's do.
type udpLink struct {
	*net.UDPConn
	remote *net.UDPAddr
}

func (u udpLink) Read(p []byte) (int, error) {
	for {
		n, addr, err := u.ReadFromUDP(p)
		// Loopback sockets are reachable by anything on the machine; a punched path is not.
		if err != nil || addr.Port == u.remote.Port {
			return n, err
		}
	}
}

func (u udpLink) Write(p []byte) (int, error)      { return u.WriteToUDP(p, u.remote) }
func (u udpLink) RemoteAddr() net.Addr             { return u.remote }
func (u udpLink) SetDeadline(time.Time) error      { return nil }
func (u udpLink) SetReadDeadline(time.Time) error  { return nil }
func (u udpLink) SetWriteDeadline(time.Time) error { return nil }

func udpPair(t testing.TB) (net.Conn, net.Conn) {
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

func testCarriers(t testing.TB, cfg Config) []Carrier {
	t.Helper()
	carriers, err := All(cfg)
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	return carriers
}

// pipePair brings up one carrier's pipe on both ends of a fresh substrate pair.
func pipePair(t testing.TB, id ID) (client, host Pipe) {
	t.Helper()
	pick := func() Carrier {
		for _, c := range testCarriers(t, Config{}) {
			if c.ID() == id {
				return c
			}
		}
		t.Fatalf("no %s carrier", id)
		return nil
	}
	clientCarrier, hostCarrier := pick(), pick()
	clientSub, hostSub := udpPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	type result struct {
		pipe Pipe
		err  error
	}
	served := make(chan result, 1)
	go func() {
		p, err := hostCarrier.Serve(ctx, hostSub, clientCarrier.Credential())
		served <- result{p, err}
	}()
	client, err := clientCarrier.Dial(ctx, clientSub, hostCarrier.Credential())
	if err != nil {
		t.Fatalf("%s Dial: %v", id, err)
	}
	t.Cleanup(func() { _ = client.Close() })
	got := <-served
	if got.err != nil {
		t.Fatalf("%s Serve: %v", id, got.err)
	}
	t.Cleanup(func() { _ = got.pipe.Close() })
	return client, got.pipe
}

// TestAllIsTheCascade pins the registry order, which is a wire contract: both sides
// walk it independently. The floor has no substrate, so it is never registered.
func TestAllIsTheCascade(t *testing.T) {
	t.Parallel()

	var got []ID
	for _, c := range testCarriers(t, Config{}) {
		got = append(got, c.ID())
	}
	if want := []ID{WireGuard, QUIC}; !slices.Equal(got, want) {
		t.Fatalf("All order = %v, want %v", got, want)
	}
	if !slices.Equal(IDs(), got) {
		t.Fatalf("IDs = %v, want the order All builds: %v", IDs(), got)
	}
}

// TestCredentialsAreFreshPerBuild pins "nothing is persisted": a restart is a new
// identity for every carrier, and no carrier advertises an empty credential, which its
// peer would refuse.
func TestCredentialsAreFreshPerBuild(t *testing.T) {
	t.Parallel()

	first, second := testCarriers(t, Config{}), testCarriers(t, Config{})
	for i, c := range first {
		if len(c.Credential()) == 0 || bytes.Equal(c.Credential(), make([]byte, len(c.Credential()))) {
			t.Errorf("%s credential is empty or zero", c.ID())
		}
		if bytes.Equal(c.Credential(), second[i].Credential()) {
			t.Errorf("two builds of %s produced the same credential", c.ID())
		}
	}
}

// TestQUICCredentialIsTheCertificatePin: the QUIC peer pins whatever this carrier
// advertises, so it must be the SHA-256 of the leaf it presents.
func TestQUICCredentialIsTheCertificatePin(t *testing.T) {
	t.Parallel()

	c, err := newQUIC(Config{})
	if err != nil {
		t.Fatalf("newQUIC: %v", err)
	}
	q := c.(*quicCarrier)
	if len(q.id.cert.Certificate) != 1 {
		t.Fatalf("certificate chain has %d entries, want 1", len(q.id.cert.Certificate))
	}
	if got := sha256.Sum256(q.id.cert.Certificate[0]); !bytes.Equal(c.Credential(), got[:]) {
		t.Errorf("Credential = %x, want the leaf's SHA-256 %x", c.Credential(), got)
	}
}

// TestCarriersRefuseMalformedPeerCredential: a credential arrives from the peer, so a
// wrong length must be refused before any handshake is attempted.
func TestCarriersRefuseMalformedPeerCredential(t *testing.T) {
	t.Parallel()

	for _, c := range testCarriers(t, Config{}) {
		for _, cred := range [][]byte{nil, make([]byte, 31), make([]byte, 33)} {
			for name, start := range map[string]func(context.Context, net.Conn, []byte) (Pipe, error){"Dial": c.Dial, "Serve": c.Serve} {
				if pipe, err := start(t.Context(), nil, cred); err == nil {
					_ = pipe.Close()
					t.Errorf("%s %s accepted a %d-byte peer credential", c.ID(), name, len(cred))
				}
			}
		}
	}
}

// A pipe owns its substrate: closing it, as often as teardown paths do, closes the substrate
// and releases a parked Recv, or the session netstack's inbound pump would outlive the tier.
func TestPipeCloseReleasesRecvAndSubstrate(t *testing.T) {
	t.Parallel()

	for _, id := range IDs() {
		t.Run(string(id), func(t *testing.T) {
			t.Parallel()
			_, host := pipePair(t, id)

			recvd := make(chan error, 1)
			go func() {
				_, err := host.Recv()
				recvd <- err
			}()
			time.Sleep(50 * time.Millisecond)
			closed := make(chan struct{})
			go func() {
				_ = host.Close()
				_ = host.Close()
				close(closed)
			}()
			select {
			case <-closed:
			case <-time.After(10 * time.Second):
				t.Fatal("Close hung")
			}
			select {
			case err := <-recvd:
				if err == nil {
					t.Fatal("Recv returned a packet after Close")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("Recv never returned after Close")
			}
			var substrate net.Conn
			switch p := host.(type) {
			case *wgDevice:
				substrate = p.bind.conn
				if err := p.Send(ipv4Packet(nil)); !errors.Is(err, net.ErrClosed) {
					t.Errorf("Send after Close = %v, want net.ErrClosed", err)
				}
			case *quicPipe:
				substrate = p.pc.Conn
			}
			if _, err := substrate.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
				t.Errorf("substrate Write after Close = %v, want net.ErrClosed", err)
			}
		})
	}
}
