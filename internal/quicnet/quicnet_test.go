package quicnet

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync"
	"testing"
	"time"

	"mtunnel-libp2p/internal/endpoint"
)

const testTimeout = 20 * time.Second

// memPipe is one end of an in-memory path with seeded loss and reordering jitter.
type memPipe struct {
	in, out chan []byte
	mu      sync.Mutex
	rng     *mrand.Rand
	loss    float64
	jitter  time.Duration
	done    chan struct{}
	once    sync.Once
}

func (p *memPipe) Send(packet []byte) error {
	if p.closed() {
		return net.ErrClosed
	}
	p.mu.Lock()
	drop := p.rng.Float64() < p.loss
	var delay time.Duration
	if p.jitter > 0 {
		delay = time.Duration(p.rng.Int64N(int64(p.jitter)))
	}
	p.mu.Unlock()
	if drop {
		return nil
	}
	packet = bytes.Clone(packet)
	time.AfterFunc(delay, func() {
		select {
		case p.out <- packet:
		default:
		}
	})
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
	toHost, toClient := make(chan []byte, 4096), make(chan []byte, 4096)
	end := func(seed uint64, in, out chan []byte) *memPipe {
		return &memPipe{in: in, out: out, rng: mrand.New(mrand.NewPCG(seed, 0)), loss: opts.loss, jitter: opts.jitter, done: make(chan struct{})}
	}
	return end(1, toClient, toHost), end(2, toHost, toClient)
}

func newTestIdentity(t testing.TB) Identity {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	return id
}

func sessionPair(t testing.TB, clientPipe, hostPipe Pipe, network endpoint.Network, packetSize uint16) (*Client, *Host) {
	t.Helper()
	clientID, hostID := newTestIdentity(t), newTestIdentity(t)
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	var host *Host
	var listenErr error
	listened := make(chan struct{})
	go func() {
		defer close(listened)
		host, listenErr = Listen(ctx, hostPipe, network, Config{Identity: hostID, PeerFingerprint: clientID.Fingerprint, PacketSize: packetSize})
	}()
	client, err := Dial(ctx, clientPipe, Config{Identity: clientID, PeerFingerprint: hostID.Fingerprint, PacketSize: packetSize})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if <-listened; listenErr != nil {
		t.Fatalf("Listen: %v", listenErr)
	}
	t.Cleanup(func() { _ = host.Close() })
	return client, host
}

func randomBytes(_ testing.TB, n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails
	return b
}

type closeWriter interface{ CloseWrite() error }

func dialTCP(t testing.TB, client *Client) net.Conn {
	t.Helper()
	c, err := client.Dial(context.Background(), endpoint.TCP)
	if err != nil {
		t.Fatalf("Dial tcp: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func tcpConn(t *testing.T, clientPipe, hostPipe Pipe) (client, host net.Conn) {
	t.Helper()
	qc, qh := sessionPair(t, clientPipe, hostPipe, endpoint.TCP, 1280)
	client = dialTCP(t, qc)
	host, err := qh.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	t.Cleanup(func() { _ = host.Close() })
	return client, host
}

func readAll(c net.Conn) ([]byte, error) {
	_ = c.SetReadDeadline(time.Now().Add(testTimeout))
	return io.ReadAll(c)
}

// Aborting the send side after FIN would discard whatever the peer had not yet acknowledged.
func TestTCPCloseAfterHalfCloseDeliversEverythingOverALossyPipe(t *testing.T) {
	t.Parallel()
	clientPipe, hostPipe := memPipePair(linkOpts{loss: 0.10})
	c, h := tcpConn(t, clientPipe, hostPipe)
	want := randomBytes(t, 1<<20)
	written := make(chan error, 1)
	go func() {
		_, err := c.Write(want)
		if err == nil {
			err = c.(closeWriter).CloseWrite()
		}
		if err == nil {
			err = c.Close()
		}
		written <- err
	}()
	got, err := readAll(h)
	if werr := <-written; werr != nil {
		t.Fatalf("write, CloseWrite, Close: %v", werr)
	}
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("host received %d bytes, %v; want the %d written", len(got), err, len(want))
	}
}

// The client writes nothing before the banner, so only its open marker announces the stream.
func TestTCPServiceSpeaksFirstAndCloseAbortsBothDirections(t *testing.T) {
	t.Parallel()
	for _, closer := range []string{"client", "host"} {
		t.Run(closer+" closes", func(t *testing.T) {
			t.Parallel()
			clientPipe, hostPipe := memPipePair(linkOpts{})
			c, h := tcpConn(t, clientPipe, hostPipe)
			banner := make([]byte, 11)
			if _, err := h.Write([]byte("220 ready\r\n")); err != nil {
				t.Fatalf("host write: %v", err)
			}
			_ = c.SetReadDeadline(time.Now().Add(testTimeout))
			if _, err := io.ReadFull(c, banner); err != nil || string(banner) != "220 ready\r\n" {
				t.Fatalf("client read %q, %v; want the host's banner", banner, err)
			}
			closing, peer := c, h
			if closer == "host" {
				closing, peer = h, c
			}
			_ = closing.Close()
			if _, err := readAll(peer); err == nil {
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

func udpEcho(t *testing.T, opts linkOpts, packetSize uint16) *Client {
	t.Helper()
	clientPipe, hostPipe := memPipePair(opts)
	client, host := sessionPair(t, clientPipe, hostPipe, endpoint.UDP, packetSize)
	go func() {
		for {
			c, err := host.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.CopyBuffer(c, c, make([]byte, 1<<16)) }()
		}
	}()
	return client
}

func flow(t *testing.T, client *Client) (net.Conn, <-chan []byte) {
	t.Helper()
	c, err := client.Dial(context.Background(), endpoint.UDP)
	if err != nil {
		t.Fatalf("Dial udp: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	out := make(chan []byte, 64)
	go func() {
		defer close(out)
		buf := make([]byte, 1<<16)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			out <- bytes.Clone(buf[:n])
		}
	}()
	return c, out
}

// exchange resends msg until an identical echo arrives: datagrams are unreliable even without loss.
func exchange(t testing.TB, c net.Conn, replies <-chan []byte, msg []byte) {
	t.Helper()
	deadline := time.After(testTimeout)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for resend := true; ; {
		if resend {
			if _, err := c.Write(msg); err != nil {
				t.Fatalf("write %d bytes: %v", len(msg), err)
			}
			resend = false
		}
		select {
		case got, ok := <-replies:
			if !ok {
				t.Fatal("flow closed while waiting for an echo")
			}
			if bytes.Equal(got, msg) {
				return
			}
		case <-ticker.C:
			resend = true
		case <-deadline:
			t.Fatalf("no echo of %d bytes arrived", len(msg))
		}
	}
}

func TestUDPFlowsAreIndependent(t *testing.T) {
	t.Parallel()
	client := udpEcho(t, linkOpts{}, 1280)
	a, aReplies := flow(t, client)
	b, bReplies := flow(t, client)
	slow, _ := flow(t, client)
	// Nobody reads slow's echoes once its queue fills; the other flows must not wait behind it.
	for range 300 {
		if _, err := slow.Write([]byte("flood")); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	exchange(t, a, aReplies, []byte("flow a"))
	exchange(t, b, bReplies, []byte("flow b"))
	_ = a.Close()
	exchange(t, b, bReplies, []byte("flow b after a closed"))
	for range len(bReplies) {
		if reply := <-bReplies; !bytes.HasPrefix(reply, []byte("flow b")) {
			t.Fatalf("flow b received %q, another flow's datagram", reply)
		}
	}
}

// A datagram limit that overstates what fits one packet makes quic-go drop such frames silently.
func TestUDPDatagramsOfEverySizeArrive(t *testing.T) {
	t.Parallel()
	for _, packetSize := range []int{1280, 1452} {
		c, replies := flow(t, udpEcho(t, linkOpts{jitter: 3 * time.Millisecond}, uint16(packetSize)))
		time.Sleep(50 * time.Millisecond)
		for size := packetSize - 60; size <= packetSize; size++ {
			exchange(t, c, replies, randomBytes(t, size))
		}
		for _, size := range []int{4000, 65507} {
			exchange(t, c, replies, randomBytes(t, size))
		}
		if _, err := c.Write(make([]byte, 65508)); err == nil {
			t.Error("a datagram above UDP's maximum was accepted")
		}
	}
}

// The pipe's Recv blocks until the pipe closes, so Close must close the pipe to return.
func TestCloseReleasesPipeAndEndsPeer(t *testing.T) {
	t.Parallel()
	for _, closer := range []string{"client", "host"} {
		t.Run(closer, func(t *testing.T) {
			t.Parallel()
			clientPipe, hostPipe := memPipePair(linkOpts{})
			client, host := sessionPair(t, clientPipe, hostPipe, endpoint.UDP, 1280)
			closing, pipe, peerDone := io.Closer(client), clientPipe, host.Done()
			if closer == "host" {
				closing, pipe, peerDone = host, hostPipe, client.Done()
			}
			closed := make(chan struct{})
			go func() { _ = closing.Close(); close(closed) }()
			for what, ch := range map[string]<-chan struct{}{"Close": closed, "the peer's Done": peerDone} {
				select {
				case <-ch:
				case <-time.After(testTimeout):
					t.Fatalf("%s never returned", what)
				}
			}
			if !pipe.closed() {
				t.Error("Close left the pipe open")
			}
			if _, err := host.Accept(); closer == "host" && !errors.Is(err, net.ErrClosed) {
				t.Errorf("Accept after Close = %v, want net.ErrClosed", err)
			}
		})
	}
}

func TestBadConfigIsRefused(t *testing.T) {
	t.Parallel()
	id := newTestIdentity(t)
	dial := func(cfg Config) func(Pipe) error {
		return func(p Pipe) error { _, err := Dial(t.Context(), p, cfg); return err }
	}
	for name, start := range map[string]func(Pipe) error{
		"no identity":                         dial(Config{PacketSize: 1280}),
		"packet size below quic-go's minimum": dial(Config{Identity: id, PacketSize: 1199}),
		"packet size above quic-go's maximum": dial(Config{Identity: id, PacketSize: 1453}),
		"unsupported network": func(p Pipe) error {
			_, err := Listen(t.Context(), p, "unix", Config{Identity: id, PacketSize: 1280})
			return err
		},
	} {
		pipe, _ := memPipePair(linkOpts{})
		if err := start(pipe); err == nil || !pipe.closed() {
			t.Errorf("%s: err %v, pipe closed %v; want refused with its pipe released", name, err, pipe.closed())
		}
	}
}
