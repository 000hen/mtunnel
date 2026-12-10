package vnet

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mtunnel-libp2p/internal/carrier"
)

const testTimeout = 20 * time.Second

// memPipe is one end of an in-memory packet pipe. While the shared outage flag is set
// every packet is dropped, which is what a relay-to-direct migration looks like from here.
type memPipe struct {
	in     <-chan []byte
	out    chan<- []byte
	outage *atomic.Bool

	closed    chan struct{}
	closeOnce sync.Once
}

func memPipePair() (*memPipe, *memPipe, *atomic.Bool) {
	outage := new(atomic.Bool)
	ab, ba := make(chan []byte, 256), make(chan []byte, 256)
	a := &memPipe{in: ba, out: ab, outage: outage, closed: make(chan struct{})}
	b := &memPipe{in: ab, out: ba, outage: outage, closed: make(chan struct{})}
	return a, b, outage
}

func (p *memPipe) Send(packet []byte) error {
	select {
	case <-p.closed:
		return net.ErrClosed
	default:
	}
	if p.outage.Load() {
		return nil
	}
	select {
	case p.out <- append([]byte(nil), packet...):
	default:
	}
	return nil
}

func (p *memPipe) Recv() ([]byte, error) {
	select {
	case packet := <-p.in:
		return packet, nil
	case <-p.closed:
		return nil, net.ErrClosed
	}
}

func (p *memPipe) MTU() int { return carrier.SessionMTU }

func (p *memPipe) Close() error {
	p.closeOnce.Do(func() { close(p.closed) })
	return nil
}

type session struct {
	host   *Host
	client *Client
	outage *atomic.Bool
}

func newSession(t *testing.T, network string) session {
	t.Helper()
	hostPipe, clientPipe, outage := memPipePair()
	host, err := NewHost(hostPipe, network)
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	t.Cleanup(func() { _ = host.Close() })
	client, err := NewClient(clientPipe)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return session{host: host, client: client, outage: outage}
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	t.Cleanup(cancel)
	return ctx
}

// accept returns the host's next virtual connection, or fails the test.
func accept(t *testing.T, h *Host) net.Conn {
	t.Helper()
	got := make(chan net.Conn, 1)
	go func() {
		c, err := h.Accept()
		if err != nil {
			c = nil
		}
		got <- c
	}()
	select {
	case c := <-got:
		if c == nil {
			t.Fatal("Accept failed")
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	case <-time.After(testTimeout):
		t.Fatal("Accept never returned")
		return nil
	}
}

func readDatagram(t *testing.T, c net.Conn) []byte {
	t.Helper()
	got := make(chan []byte, 1)
	go func() {
		buf := make([]byte, maxDatagram)
		n, err := c.Read(buf)
		if err != nil {
			got <- nil
			return
		}
		got <- buf[:n]
	}()
	select {
	case b := <-got:
		if b == nil {
			t.Fatal("datagram read failed")
		}
		return b
	case <-time.After(testTimeout):
		t.Fatal("no datagram arrived")
		return nil
	}
}

func TestTCPRoundTrip(t *testing.T) {
	t.Parallel()
	s := newSession(t, "tcp")
	ctx := testContext(t)

	go func() {
		c, err := s.host.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	c, err := s.client.Dial(ctx, "tcp")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()
	// Several segments at the session MTU, so a size the stack and pipe disagree on shows.
	payload := bytes.Repeat([]byte("vnet tcp round trip."), 4000)
	go func() { _, _ = c.Write(payload) }()
	got := make([]byte, len(payload))
	_ = c.SetReadDeadline(time.Now().Add(testTimeout))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echo differs from the payload")
	}
}

// TestUDPFlowsKeepBoundariesAndIdentity covers the host's demultiplexer: each client conn
// is its own flow, and a datagram larger than the session MTU still arrives whole.
func TestUDPFlowsKeepBoundariesAndIdentity(t *testing.T) {
	t.Parallel()
	s := newSession(t, "udp")
	ctx := testContext(t)

	const flows = 3
	clients := make([]net.Conn, flows)
	hosts := make([]net.Conn, flows)
	for i := range flows {
		c, err := s.client.Dial(ctx, "udp")
		if err != nil {
			t.Fatalf("Dial %d: %v", i, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		clients[i] = c
		if _, err := c.Write([]byte{byte(i)}); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		hosts[i] = accept(t, s.host)
		if got := readDatagram(t, hosts[i]); !bytes.Equal(got, []byte{byte(i)}) {
			t.Fatalf("flow %d opened with %v", i, got)
		}
		if hosts[i].RemoteAddr().String() == "" {
			t.Fatalf("flow %d has no remote address", i)
		}
	}

	for i, c := range clients {
		want := bytes.Repeat([]byte{byte('a' + i)}, 8000)
		if _, err := c.Write(want); err != nil {
			t.Fatalf("flow %d large write: %v", i, err)
		}
		if got := readDatagram(t, hosts[i]); !bytes.Equal(got, want) {
			t.Fatalf("flow %d: host read %d bytes, want the %d-byte datagram", i, len(got), len(want))
		}
		reply := []byte{'r', byte(i)}
		if _, err := hosts[i].Write(reply); err != nil {
			t.Fatalf("flow %d reply: %v", i, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(testTimeout))
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], reply) {
			t.Fatalf("flow %d: client read %q, %v; want %q", i, buf[:n], err, reply)
		}
	}
}

// TestSessionSurvivesPipeOutage is why the netstack sits above the pipe: while every
// packet is dropped for a few seconds, a live TCP connection retransmits through it, and
// a UDP flow comes back on the same host-side conn instead of looking like a new client.
func TestSessionSurvivesPipeOutage(t *testing.T) {
	t.Parallel()
	ctx := testContext(t)

	tcp := newSession(t, "tcp")
	go func() {
		c, err := tcp.host.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	tc, err := tcp.client.Dial(ctx, "tcp")
	if err != nil {
		t.Fatalf("Dial tcp: %v", err)
	}
	defer tc.Close()
	_ = tc.SetReadDeadline(time.Now().Add(testTimeout))
	echo := func(payload string) {
		t.Helper()
		if _, err := tc.Write([]byte(payload)); err != nil {
			t.Fatalf("tcp write %q: %v", payload, err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(tc, got); err != nil || string(got) != payload {
			t.Fatalf("tcp echo = %q, %v; want %q", got, err, payload)
		}
	}
	echo("before")

	udp := newSession(t, "udp")
	uc, err := udp.client.Dial(ctx, "udp")
	if err != nil {
		t.Fatalf("Dial udp: %v", err)
	}
	defer uc.Close()
	if _, err := uc.Write([]byte("before")); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	flow := accept(t, udp.host)
	readDatagram(t, flow)

	tcp.outage.Store(true)
	udp.outage.Store(true)
	written := make(chan error, 1)
	go func() {
		_, err := tc.Write([]byte("during"))
		written <- err
	}()
	_, _ = uc.Write([]byte("lost"))
	time.Sleep(3 * time.Second)
	tcp.outage.Store(false)
	udp.outage.Store(false)

	if err := <-written; err != nil {
		t.Fatalf("tcp write during the outage: %v", err)
	}
	got := make([]byte, len("during"))
	if _, err := io.ReadFull(tc, got); err != nil || string(got) != "during" {
		t.Fatalf("tcp echo of the outage write = %q, %v", got, err)
	}
	echo("after")

	if _, err := uc.Write([]byte("after")); err != nil {
		t.Fatalf("udp write after the outage: %v", err)
	}
	if got := readDatagram(t, flow); string(got) != "after" {
		t.Fatalf("udp flow read %q after the outage, want %q", got, "after")
	}
	extra := make(chan net.Conn, 1)
	go func() {
		if c, err := udp.host.Accept(); err == nil {
			extra <- c
		}
	}()
	select {
	case c := <-extra:
		t.Fatalf("the outage produced a new host flow from %s", c.RemoteAddr())
	case <-time.After(200 * time.Millisecond):
	}
}

// TestFlowRemoveChecksIdentity is the ABA hazard: a reaped flow's late Close runs after
// a new flow registered under the same address, and must not evict it.
func TestFlowRemoveChecksIdentity(t *testing.T) {
	t.Parallel()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	l := newUDPListener(conn)
	t.Cleanup(func() { _ = l.Close() })
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000}

	stale, _ := l.flow(addr)
	stale.lastActivity.Store(0)
	l.closeIdle()
	live, isNew := l.flow(addr)
	if !isNew || live == stale {
		t.Fatal("reaped flow was handed out again")
	}
	_ = stale.Close()

	l.mu.Lock()
	registered := l.flows[addr.String()]
	l.mu.Unlock()
	if registered != live {
		t.Fatal("stale Close evicted the live flow")
	}
}

// TestHandedOutFlowIsNotReaped: a datagram arriving for a flow the reaper is about to expire
// must keep that flow alive, or the first request after an idle spell loses its response.
func TestHandedOutFlowIsNotReaped(t *testing.T) {
	t.Parallel()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	l := newUDPListener(conn)
	t.Cleanup(func() { _ = l.Close() })
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000}

	f, _ := l.flow(addr)
	f.lastActivity.Store(0)
	if again, isNew := l.flow(addr); isNew || again != f {
		t.Fatal("an existing flow was not handed out again")
	}
	l.closeIdle()

	select {
	case <-f.done:
		t.Fatal("reaper closed a flow that was just handed a datagram")
	default:
	}
	l.mu.Lock()
	registered := l.flows[addr.String()]
	l.mu.Unlock()
	if registered != f {
		t.Fatal("reaper removed a flow that was just handed a datagram")
	}
}

// TestDoneFollowsPipe: a pipe that dies under a session ends its data plane visibly
// rather than leaving virtual connections that can never carry a byte.
func TestDoneFollowsPipe(t *testing.T) {
	t.Parallel()
	hostPipe, _, _ := memPipePair()
	host, err := NewHost(hostPipe, "tcp")
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	defer host.Close()

	_ = hostPipe.Close()
	select {
	case <-host.Done():
	case <-time.After(testTimeout):
		t.Fatal("Done never closed after the pipe died")
	}
}

func TestCloseReleasesAccept(t *testing.T) {
	t.Parallel()
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			t.Parallel()
			s := newSession(t, network)
			accepted := make(chan error, 1)
			go func() {
				_, err := s.host.Accept()
				accepted <- err
			}()
			time.Sleep(50 * time.Millisecond)
			if err := s.host.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			select {
			case err := <-accepted:
				if err == nil {
					t.Fatal("Accept returned a conn after Close")
				}
			case <-time.After(testTimeout):
				t.Fatal("Accept never returned after Close")
			}
			select {
			case <-s.host.Done():
			default:
				t.Error("Done still open after Close")
			}
		})
	}
}

func TestRejectsSmallPipe(t *testing.T) {
	t.Parallel()
	if _, err := NewClient(&smallPipe{}); err == nil {
		t.Fatal("NewClient accepted a pipe below the session MTU")
	}
}

type smallPipe struct{ memPipe }

func (*smallPipe) MTU() int { return carrier.SessionMTU - 1 }

// failingPipe starts failing every Send on demand, either at once or by blocking until Close.
type failingPipe struct {
	*memPipe
	failing atomic.Bool
	block   bool
}

func (p *failingPipe) Send(packet []byte) error {
	if !p.failing.Load() {
		return p.memPipe.Send(packet)
	}
	if p.block {
		<-p.closed
	}
	return net.ErrClosed
}

// TestCloseAfterPipeDiesUnderTraffic: netstack hands packets over while holding endpoint locks,
// so a stack nobody drains, or one torn down before a blocked Send is released, never closes.
func TestCloseAfterPipeDiesUnderTraffic(t *testing.T) {
	t.Parallel()

	for _, block := range []bool{false, true} {
		name := "send errors"
		if block {
			name = "send blocks"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			hostPipe, clientPipe, _ := memPipePair()
			host, err := NewHost(hostPipe, "tcp")
			if err != nil {
				t.Fatalf("NewHost: %v", err)
			}
			t.Cleanup(func() { _ = host.Close() })
			pipe := &failingPipe{memPipe: clientPipe, block: block}
			client, err := NewClient(pipe)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}

			go func() {
				c, err := host.Accept()
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, c)
			}()
			c, err := client.Dial(testContext(t), "tcp")
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			for range 4 {
				go func() {
					buf := make([]byte, 32<<10)
					for {
						if _, err := c.Write(buf); err != nil {
							return
						}
					}
				}()
			}

			time.Sleep(300 * time.Millisecond)
			pipe.failing.Store(true)
			time.Sleep(time.Second)

			closed := make(chan struct{})
			go func() { _ = client.Close(); close(closed) }()
			select {
			case <-closed:
			case <-time.After(testTimeout):
				t.Fatal("Close hung after the pipe died under traffic")
			}
		})
	}
}

// TestAcceptAfterCloseRefusesQueuedFlow: a flow still queued when the listener closes is
// already shut, so handing it out would only start a forward that fails at once.
func TestAcceptAfterCloseRefusesQueuedFlow(t *testing.T) {
	t.Parallel()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	l := newUDPListener(conn)
	f, _ := l.flow(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000})
	l.accept <- f
	_ = l.Close()

	for range 20 {
		if c, err := l.Accept(); err == nil {
			t.Fatalf("Accept after Close returned flow %s", c.RemoteAddr())
		}
	}
}

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func icmpEchoToHost() []byte {
	p := make([]byte, 20+8+32)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8] = 64
	p[9] = 1
	copy(p[12:16], clientAddr.AsSlice())
	copy(p[16:20], hostAddr.AsSlice())
	binary.BigEndian.PutUint16(p[10:], ipChecksum(p[:20]))
	p[20] = 8
	binary.BigEndian.PutUint16(p[22:], ipChecksum(p[20:]))
	return p
}

// TestCloseUnderInboundReplies: a packet the inbound pump injects can make netstack reply from that
// same goroutine, so closing the device under it would send on a closed channel.
func TestCloseUnderInboundReplies(t *testing.T) {
	t.Parallel()
	echo := icmpEchoToHost()
	for range 300 {
		in, out := make(chan []byte, 256), make(chan []byte, 256)
		h, err := NewHost(&memPipe{in: in, out: out, outage: new(atomic.Bool), closed: make(chan struct{})}, "tcp")
		if err != nil {
			t.Fatalf("NewHost: %v", err)
		}
		stopFeed, fed := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(fed)
			for {
				select {
				case <-stopFeed:
					return
				case in <- echo:
				}
			}
		}()
		for range 5 {
			<-out
		}
		_ = h.Close()
		close(stopFeed)
		<-fed
	}
}
