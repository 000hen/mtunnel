package quicnet

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"mtunnel-libp2p/internal/endpoint"
)

const testTimeout = 20 * time.Second

// memLink is one direction of an in-memory path. It never blocks a sender: a full queue drops,
// as a network would. loss drops a seeded fraction of packets; jitter delays each packet by a
// random amount, which reorders them.
type memLink struct {
	mu     sync.Mutex
	rng    *mrand.Rand
	loss   float64
	jitter time.Duration
	queue  chan []byte
}

func (l *memLink) deliver(packet []byte) {
	l.mu.Lock()
	drop := l.loss > 0 && l.rng.Float64() < l.loss
	var delay time.Duration
	if l.jitter > 0 {
		delay = time.Duration(l.rng.Int64N(int64(l.jitter)))
	}
	l.mu.Unlock()
	if drop {
		return
	}
	push := func() {
		select {
		case l.queue <- packet:
		default:
		}
	}
	if delay == 0 {
		push()
		return
	}
	time.AfterFunc(delay, push)
}

type memPipe struct {
	in   chan []byte
	out  *memLink
	done chan struct{}
	once sync.Once
}

func (p *memPipe) Send(packet []byte) error {
	select {
	case <-p.done:
		return net.ErrClosed
	default:
	}
	p.out.deliver(append([]byte(nil), packet...))
	return nil
}

func (p *memPipe) Recv() ([]byte, error) {
	select {
	case packet := <-p.in:
		return packet, nil
	case <-p.done:
		return nil, net.ErrClosed
	}
}

func (p *memPipe) Close() error {
	p.once.Do(func() { close(p.done) })
	return nil
}

func (p *memPipe) closed() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

type linkOpts struct {
	loss   float64
	jitter time.Duration
}

func memPipePair(opts linkOpts) (client, host *memPipe) {
	newLink := func(seed uint64) *memLink {
		return &memLink{rng: mrand.New(mrand.NewPCG(seed, 0)), loss: opts.loss, jitter: opts.jitter, queue: make(chan []byte, 4096)}
	}
	toHost, toClient := newLink(1), newLink(2)
	client = &memPipe{in: toClient.queue, out: toHost, done: make(chan struct{})}
	host = &memPipe{in: toHost.queue, out: toClient, done: make(chan struct{})}
	return client, host
}

// udpLink is one end of a loopback UDP pair shaped like a punched path: one fixed peer and
// whole datagrams.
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

func (u udpLink) Write(p []byte) (int, error) { return u.WriteToUDP(p, u.remote) }
func (u udpLink) RemoteAddr() net.Addr        { return u.remote }

func udpPipePair(t testing.TB) (client, host Pipe) {
	t.Helper()
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		return c
	}
	a, b := listen(), listen()
	return ConnPipe(udpLink{a, b.LocalAddr().(*net.UDPAddr)}), ConnPipe(udpLink{b, a.LocalAddr().(*net.UDPAddr)})
}

type pipeKind struct {
	name string
	make func(t testing.TB) (client, host Pipe)
}

var pipeKinds = []pipeKind{
	{"memory", func(testing.TB) (Pipe, Pipe) { return memPipePair(linkOpts{}) }},
	{"udp", udpPipePair},
}

func newTestIdentity(t testing.TB) Identity {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	return id
}

// sessionPair brings up a session over the two pipe ends and closes both ends at cleanup.
func sessionPair(t testing.TB, clientPipe, hostPipe Pipe, network endpoint.Network, packetSize uint16) (*Client, *Host) {
	t.Helper()
	clientID, hostID := newTestIdentity(t), newTestIdentity(t)
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	type result struct {
		host *Host
		err  error
	}
	listened := make(chan result, 1)
	go func() {
		h, err := Listen(ctx, hostPipe, network, Config{Identity: hostID, PeerFingerprint: clientID.Fingerprint, PacketSize: packetSize})
		listened <- result{h, err}
	}()
	client, err := Dial(ctx, clientPipe, Config{Identity: clientID, PeerFingerprint: hostID.Fingerprint, PacketSize: packetSize})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	r := <-listened
	if r.err != nil {
		t.Fatalf("Listen: %v", r.err)
	}
	t.Cleanup(func() { _ = r.host.Close() })
	return client, r.host
}

func randomBytes(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return b
}

func dialTCP(t testing.TB, client *Client) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	c, err := client.Dial(ctx, endpoint.TCP)
	if err != nil {
		t.Fatalf("Dial tcp: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// acceptOne returns the host's next conn, or fails the test once testTimeout passes.
func acceptOne(t testing.TB, host *Host) net.Conn {
	t.Helper()
	type result struct {
		c   net.Conn
		err error
	}
	accepted := make(chan result, 1)
	go func() {
		c, err := host.Accept()
		accepted <- result{c, err}
	}()
	select {
	case r := <-accepted:
		if r.err != nil {
			t.Fatalf("Accept: %v", r.err)
		}
		t.Cleanup(func() { _ = r.c.Close() })
		return r.c
	case <-time.After(testTimeout):
		t.Fatal("Accept timed out")
		return nil
	}
}

// serveEcho echoes every conn the host accepts: a TCP conn until EOF, a UDP flow datagram by datagram.
func serveEcho(host *Host, network endpoint.Network) {
	go func() {
		for {
			c, err := host.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if network == endpoint.TCP {
					_, _ = io.Copy(c, c)
					_ = c.(interface{ CloseWrite() error }).CloseWrite()
					_, _ = io.Copy(io.Discard, c)
					return
				}
				buf := make([]byte, 1<<16)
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
		}
	}()
}

func readAllWithin(t testing.TB, r io.Reader) ([]byte, error) {
	t.Helper()
	type result struct {
		b   []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		b, err := io.ReadAll(r)
		done <- result{b, err}
	}()
	select {
	case res := <-done:
		return res.b, res.err
	case <-time.After(testTimeout):
		t.Fatal("read timed out")
		return nil, nil
	}
}

func TestTCPRoundTrip(t *testing.T) {
	t.Parallel()
	for _, kind := range pipeKinds {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			clientPipe, hostPipe := kind.make(t)
			client, host := sessionPair(t, clientPipe, hostPipe, endpoint.TCP, 1280)
			serveEcho(host, endpoint.TCP)

			c := dialTCP(t, client)
			want := randomBytes(t, 256<<10)
			go func() {
				_, _ = c.Write(want)
				_ = c.(interface{ CloseWrite() error }).CloseWrite()
			}()
			got, err := readAllWithin(t, c)
			if err != nil {
				t.Fatalf("read echo: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("echo returned %d bytes that differ from the %d sent", len(got), len(want))
			}
		})
	}
}

// A service that speaks first must reach a client that has written nothing.
func TestTCPServerSpeaksFirst(t *testing.T) {
	t.Parallel()
	clientPipe, hostPipe := memPipePair(linkOpts{})
	client, host := sessionPair(t, clientPipe, hostPipe, endpoint.TCP, 1280)

	c := dialTCP(t, client)
	h := acceptOne(t, host)
	banner := []byte("220 ready\r\n")
	if _, err := h.Write(banner); err != nil {
		t.Fatalf("host write: %v", err)
	}
	_ = h.(interface{ CloseWrite() error }).CloseWrite()
	got, err := readAllWithin(t, c)
	if err != nil || !bytes.Equal(got, banner) {
		t.Fatalf("client read %q, %v; want %q", got, err, banner)
	}
}

// Close straight after CloseWrite must still deliver everything written: aborting the send side
// after FIN would discard whatever the peer had not yet acknowledged.
func TestTCPHalfCloseDeliversTail(t *testing.T) {
	t.Parallel()
	clientPipe, hostPipe := memPipePair(linkOpts{loss: 0.02})
	client, host := sessionPair(t, clientPipe, hostPipe, endpoint.TCP, 1280)

	c := dialTCP(t, client)
	want := randomBytes(t, 1<<20)
	// The write outgrows the stream's flow-control window, so it finishes only while the host reads.
	written := make(chan error, 1)
	go func() {
		if _, err := c.Write(want); err != nil {
			written <- err
			return
		}
		if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			written <- err
			return
		}
		written <- c.Close()
	}()

	got, err := readAllWithin(t, acceptOne(t, host))
	if werr := <-written; werr != nil {
		t.Fatalf("write, CloseWrite, Close: %v", werr)
	}
	if err != nil {
		t.Fatalf("host read: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("host received %d bytes, want the %d written", len(got), len(want))
	}
}

// Close without CloseWrite aborts both directions, so the peer's reads and writes fail rather
// than see a clean EOF.
func TestTCPCloseAbortsBothDirections(t *testing.T) {
	t.Parallel()
	for _, closer := range []string{"client", "host"} {
		t.Run(closer+" closes", func(t *testing.T) {
			t.Parallel()
			clientPipe, hostPipe := memPipePair(linkOpts{})
			client, host := sessionPair(t, clientPipe, hostPipe, endpoint.TCP, 1280)
			c := dialTCP(t, client)
			if _, err := c.Write([]byte("x")); err != nil {
				t.Fatalf("client write: %v", err)
			}
			h := acceptOne(t, host)
			if _, err := io.ReadFull(h, make([]byte, 1)); err != nil {
				t.Fatalf("host read: %v", err)
			}

			closing, peer := c, h
			if closer == "host" {
				closing, peer = h, c
			}
			_ = closing.Close()

			if _, err := readAllWithin(t, peer); err == nil {
				t.Error("peer read ended in a clean EOF, want a reset")
			}
			deadline := time.Now().Add(testTimeout)
			for {
				if _, err := peer.Write(make([]byte, 1024)); err != nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("peer writes kept succeeding after the abort")
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

func TestTCPLossyPipeKeepsStreamIntact(t *testing.T) {
	t.Parallel()
	clientPipe, hostPipe := memPipePair(linkOpts{loss: 0.10})
	client, host := sessionPair(t, clientPipe, hostPipe, endpoint.TCP, 1280)
	serveEcho(host, endpoint.TCP)

	c := dialTCP(t, client)
	want := randomBytes(t, 256<<10)
	go func() {
		_, _ = c.Write(want)
		_ = c.(interface{ CloseWrite() error }).CloseWrite()
	}()
	got, err := readAllWithin(t, c)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("echo over a 10%% lossy pipe returned %d bytes that differ from the %d sent", len(got), len(want))
	}
}

// flowReader forwards a UDP conn's datagrams to a channel, so a test can wait with a timeout.
func flowReader(c net.Conn) <-chan []byte {
	out := make(chan []byte, 64)
	go func() {
		buf := make([]byte, 1<<16)
		for {
			n, err := c.Read(buf)
			if err != nil {
				close(out)
				return
			}
			out <- append([]byte(nil), buf[:n]...)
		}
	}()
	return out
}

// exchange sends msg until an identical echo arrives: datagrams are unreliable even without loss.
// Any other reply is the late echo of an earlier resend, so it is skipped; a corrupted echo
// therefore shows up as a timeout.
func exchange(t testing.TB, c net.Conn, replies <-chan []byte, msg []byte) {
	t.Helper()
	deadline := time.After(testTimeout)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	if _, err := c.Write(msg); err != nil {
		t.Fatalf("write %d bytes: %v", len(msg), err)
	}
	for {
		select {
		case got, ok := <-replies:
			if !ok {
				t.Fatal("flow closed while waiting for an echo")
			}
			if bytes.Equal(got, msg) {
				return
			}
		case <-ticker.C:
			if _, err := c.Write(msg); err != nil {
				t.Fatalf("write %d bytes: %v", len(msg), err)
			}
		case <-deadline:
			t.Fatalf("no echo of %d bytes arrived", len(msg))
		}
	}
}

// drainExpecting fails if any reply still queued lacks prefix.
func drainExpecting(t testing.TB, replies <-chan []byte, prefix string) {
	t.Helper()
	for {
		select {
		case got, ok := <-replies:
			if !ok {
				return
			}
			if !bytes.HasPrefix(got, []byte(prefix)) {
				t.Fatalf("flow expecting %q replies received %q", prefix, got)
			}
		default:
			return
		}
	}
}

func dialUDP(t testing.TB, client *Client) net.Conn {
	t.Helper()
	c, err := client.Dial(context.Background(), endpoint.UDP)
	if err != nil {
		t.Fatalf("Dial udp: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestUDPFlowsAreIndependent(t *testing.T) {
	t.Parallel()
	for _, kind := range pipeKinds {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			clientPipe, hostPipe := kind.make(t)
			client, host := sessionPair(t, clientPipe, hostPipe, endpoint.UDP, 1280)
			serveEcho(host, endpoint.UDP)

			a, b := dialUDP(t, client), dialUDP(t, client)
			aReplies, bReplies := flowReader(a), flowReader(b)
			exchange(t, a, aReplies, []byte("flow a"))
			exchange(t, b, bReplies, []byte("flow b"))

			drainExpecting(t, aReplies, "flow a")
			_ = a.Close()
			exchange(t, b, bReplies, []byte("flow b after a closed"))
			drainExpecting(t, bReplies, "flow b")
		})
	}
}

func TestUDPLargeDatagramsOverReorderingPipe(t *testing.T) {
	t.Parallel()
	clientPipe, hostPipe := memPipePair(linkOpts{jitter: 3 * time.Millisecond})
	client, host := sessionPair(t, clientPipe, hostPipe, endpoint.UDP, 1280)
	serveEcho(host, endpoint.UDP)

	c := dialUDP(t, client)
	replies := flowReader(c)
	for _, size := range []int{1200, 1400, 4000, maxUDPPayload} {
		exchange(t, c, replies, randomBytes(t, size))
	}
}

func TestDatagramLimit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		packetSize uint16
		atLeast    int
	}{
		{1280, 1200},
		{1452, 1400},
	} {
		clientPipe, hostPipe := memPipePair(linkOpts{})
		client, host := sessionPair(t, clientPipe, hostPipe, endpoint.UDP, tc.packetSize)
		for name, limit := range map[string]int{"client": client.sender.limit, "host": host.sender.limit} {
			if limit < tc.atLeast {
				t.Errorf("packet size %d: %s datagram limit %d, want at least %d", tc.packetSize, name, limit, tc.atLeast)
			}
		}
		t.Logf("packet size %d: datagram limit %d", tc.packetSize, client.sender.limit)

		// A frame of exactly the limit must arrive both ways, however late after the handshake:
		// an overstated limit makes quic-go discard such frames without an error.
		serveEcho(host, endpoint.UDP)
		c := dialUDP(t, client)
		replies := flowReader(c)
		time.Sleep(50 * time.Millisecond)
		exchange(t, c, replies, randomBytes(t, min(client.sender.limit, host.sender.limit)-2))
	}
}

func TestDoneOnPeerClose(t *testing.T) {
	t.Parallel()
	for _, closer := range []string{"client", "host"} {
		t.Run(closer+" closes", func(t *testing.T) {
			t.Parallel()
			clientPipe, hostPipe := memPipePair(linkOpts{})
			client, host := sessionPair(t, clientPipe, hostPipe, endpoint.TCP, 1280)
			var done <-chan struct{}
			if closer == "client" {
				_ = client.Close()
				done = host.Done()
			} else {
				_ = host.Close()
				done = client.Done()
			}
			select {
			case <-done:
			case <-time.After(testTimeout):
				t.Fatal("Done never closed after the peer closed")
			}
		})
	}
}

// Close must return even though the pipe's Recv blocks until the pipe closes, and must leave both
// the pipe and the transport closed.
func TestCloseReleasesPipeAndTransport(t *testing.T) {
	t.Parallel()
	for _, network := range []endpoint.Network{endpoint.TCP, endpoint.UDP} {
		t.Run(string(network), func(t *testing.T) {
			t.Parallel()
			clientPipe, hostPipe := memPipePair(linkOpts{})
			client, host := sessionPair(t, clientPipe, hostPipe, network, 1280)

			closed := make(chan struct{})
			go func() {
				_ = host.Close()
				_ = client.Close()
				close(closed)
			}()
			select {
			case <-closed:
			case <-time.After(testTimeout):
				t.Fatal("Close hung")
			}

			for name, s := range map[string]struct {
				sess *session
				pipe *memPipe
			}{"client": {client.session, clientPipe}, "host": {host.session, hostPipe}} {
				if !s.pipe.closed() {
					t.Errorf("%s pipe still open", name)
				}
				if _, err := s.sess.tr.Listen(&tls.Config{}, nil); !errors.Is(err, quic.ErrTransportClosed) {
					t.Errorf("%s transport: Listen after Close = %v, want ErrTransportClosed", name, err)
				}
			}
			if _, err := host.Accept(); !errors.Is(err, net.ErrClosed) {
				t.Errorf("Accept after Close = %v, want net.ErrClosed", err)
			}
		})
	}
}
