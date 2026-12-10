package endpoint

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeConn is a virtual flow whose far end never answers.
type fakeConn struct {
	net.Conn
	once   sync.Once
	done   chan struct{}
	closes atomic.Int32
}

func newFakeConn() *fakeConn { return &fakeConn{done: make(chan struct{})} }

func (c *fakeConn) Read([]byte) (int, error)    { <-c.done; return 0, io.EOF }
func (c *fakeConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *fakeConn) Close() error                { c.closes.Add(1); c.once.Do(func() { close(c.done) }); return nil }

func recordingDialer(conns chan<- *fakeConn) Dialer {
	return func(context.Context) (net.Conn, error) {
		c := newFakeConn()
		conns <- c
		return c, nil
	}
}

func waitFlowConn(t *testing.T, conns <-chan *fakeConn) *fakeConn {
	t.Helper()
	select {
	case c := <-conns:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("flow never dialed")
		return nil
	}
}

// TestFlowRemoveChecksIdentity is the ABA hazard: a reaped flow's reverse pump
// removes it late, after a new flow was registered under the same source address.
// Keyed on the address alone, that stale remove would kill the live replacement.
func TestFlowRemoveChecksIdentity(t *testing.T) {
	t.Parallel()

	conns := make(chan *fakeConn, 2)
	table := newFlowTable(context.Background(), recordingDialer(conns), nil)
	t.Cleanup(table.closeAll)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000}

	stale := table.get(addr)
	waitFlowConn(t, conns)
	stale.lastActivity.Store(0)
	table.removeIdle()

	live := table.get(addr)
	liveConn := waitFlowConn(t, conns)
	if live == stale {
		t.Fatal("reaped flow was handed out again")
	}

	table.remove(stale)

	table.mu.Lock()
	registered := table.flows[addr.String()]
	table.mu.Unlock()
	if registered != live {
		t.Fatal("stale remove evicted the live flow")
	}
	if liveConn.closes.Load() != 0 {
		t.Fatal("stale remove closed the live flow's conn")
	}
}

// blockingDialer stands in for a virtual dial stalled by a pipe outage.
func blockingDialer(release <-chan struct{}, conns chan<- *fakeConn) Dialer {
	return func(ctx context.Context) (net.Conn, error) {
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		c := newFakeConn()
		conns <- c
		return c, nil
	}
}

// TestForwardDoesNotWaitForDial: the read loop is the only reader of the local socket,
// so a dial stalled by a pipe outage must not stall it.
func TestForwardDoesNotWaitForDial(t *testing.T) {
	t.Parallel()

	release, conns := make(chan struct{}), make(chan *fakeConn, 2)
	table := newFlowTable(context.Background(), blockingDialer(release, conns), nil)
	t.Cleanup(table.closeAll)

	forwarded := make(chan struct{})
	go func() {
		for port := range 2 {
			table.forward(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000 + port}, []byte("hi"))
		}
		close(forwarded)
	}()
	select {
	case <-forwarded:
	case <-time.After(5 * time.Second):
		t.Fatal("forward blocked on a pending dial")
	}

	close(release)
	waitFlowConn(t, conns)
	waitFlowConn(t, conns)
}

// TestCloseAllCancelsPendingDial: shutdown must not wait out a dial that may never finish.
func TestCloseAllCancelsPendingDial(t *testing.T) {
	t.Parallel()

	table := newFlowTable(context.Background(), blockingDialer(make(chan struct{}), make(chan *fakeConn, 1)), nil)
	table.forward(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000}, []byte("hi"))

	closed := make(chan struct{})
	go func() { table.closeAll(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("closeAll waited for a pending dial")
	}
}

// TestUDPServeReachesIPv4OnlyService: localhost resolves to ::1 first, and a UDP dial
// cannot fall back the way TCP does, so the host must dial IPv4 or the service gets nothing.
func TestUDPServeReachesIPv4OnlyService(t *testing.T) {
	t.Parallel()

	service, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = service.Close() })
	port := service.LocalAddr().(*net.UDPAddr).Port

	tunnelSide, hostSide := net.Pipe()
	t.Cleanup(func() { _ = tunnelSide.Close() })
	go udpEndpoint{}.Serve(context.Background(), hostSide, port)
	go func() { _, _ = tunnelSide.Write([]byte("ping")) }()

	_ = service.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, _, err := service.ReadFrom(buf)
	if err != nil {
		t.Fatalf("IPv4-only service received nothing: %v", err)
	}
	if string(buf[:n]) != "ping" {
		t.Fatalf("service received %q, want ping", buf[:n])
	}
}
