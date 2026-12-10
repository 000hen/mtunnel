package endpoint

import (
	"context"
	"net"
	"testing"
	"time"
)

const testTimeout = 5 * time.Second

func newFlowListener(t *testing.T) *flowListener {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	l := NewFlowListener(conn).(*flowListener)
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func registered(l *flowListener, addr net.Addr) *flow {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.flows[addr.String()]
}

// TestFlowRemoveChecksIdentity is the ABA hazard: a reaped flow's late Close runs after
// a new flow registered under the same address, and must not evict it.
func TestFlowRemoveChecksIdentity(t *testing.T) {
	t.Parallel()
	l := newFlowListener(t)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000}

	stale, _ := l.flow(addr)
	stale.lastActivity.Store(0)
	l.closeIdle()
	live, isNew := l.flow(addr)
	if !isNew || live == stale {
		t.Fatal("reaped flow was handed out again")
	}
	_ = stale.Close()

	if registered(l, addr) != live {
		t.Fatal("stale Close evicted the live flow")
	}
}

// TestHandedOutFlowIsNotReaped: a datagram arriving for a flow the reaper is about to expire
// must keep that flow alive, or the first request after an idle spell loses its response.
func TestHandedOutFlowIsNotReaped(t *testing.T) {
	t.Parallel()
	l := newFlowListener(t)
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
	if registered(l, addr) != f {
		t.Fatal("reaper removed a flow that was just handed a datagram")
	}
}

// TestAcceptAfterCloseRefusesQueuedFlow: a flow still queued when the listener closes is
// already shut, so handing it out would only start a forward that fails at once.
func TestAcceptAfterCloseRefusesQueuedFlow(t *testing.T) {
	t.Parallel()
	l := newFlowListener(t)
	f, _ := l.flow(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000})
	l.accept <- f
	_ = l.Close()

	for range 20 {
		if c, err := l.Accept(); err == nil {
			t.Fatalf("Accept after Close returned flow %s", c.RemoteAddr())
		}
	}
}

func sendFrom(t *testing.T, to net.Addr, payload string) net.PacketConn {
	t.Helper()
	src, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = src.Close() })
	if _, err := src.WriteTo([]byte(payload), to); err != nil {
		t.Fatalf("write: %v", err)
	}
	return src
}

func listenUDPLocal(t *testing.T, ctx context.Context, dial Dialer) *Listener {
	t.Helper()
	ln, err := endpoints[UDP].Listen(ctx, 0, dial)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	served := make(chan struct{})
	go func() { ln.Serve(); close(served) }()
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case <-served:
		case <-time.After(testTimeout):
			t.Error("Serve did not return after Close")
		}
	})
	return ln
}

// TestUDPListenCarriesEachFlow: each local source address gets its own virtual conn, and
// replies come back to the address that sent.
func TestUDPListenCarriesEachFlow(t *testing.T) {
	t.Parallel()
	dial := func(context.Context) (net.Conn, error) {
		virtual, far := net.Pipe()
		go func() {
			defer far.Close()
			buf := make([]byte, maxDatagramSize)
			for {
				n, err := far.Read(buf)
				if err != nil {
					return
				}
				if _, err := far.Write(append([]byte("echo "), buf[:n]...)); err != nil {
					return
				}
			}
		}()
		return virtual, nil
	}
	ln := listenUDPLocal(t, t.Context(), dial)

	for _, name := range []string{"a", "b"} {
		src := sendFrom(t, ln.Addr, name)
		_ = src.SetReadDeadline(time.Now().Add(testTimeout))
		buf := make([]byte, 64)
		n, _, err := src.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "echo "+name {
			t.Fatalf("flow %s got %q, %v", name, buf[:n], err)
		}
	}
}

// TestUDPListenDoesNotWaitForDial: the read loop is the only reader of the local socket,
// so a dial stalled by a pipe outage must not stall another flow's.
func TestUDPListenDoesNotWaitForDial(t *testing.T) {
	t.Parallel()
	dialing := make(chan struct{}, 2)
	dial := func(ctx context.Context) (net.Conn, error) {
		dialing <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ln := listenUDPLocal(t, ctx, dial)

	sendFrom(t, ln.Addr, "first")
	sendFrom(t, ln.Addr, "second")
	for range 2 {
		select {
		case <-dialing:
		case <-time.After(testTimeout):
			t.Fatal("a pending dial held up the next flow")
		}
	}
}

// TestUDPListenCancelsPendingDial: shutdown must not wait out a dial that may never finish;
// the session's ctx is what releases it.
func TestUDPListenCancelsPendingDial(t *testing.T) {
	t.Parallel()
	dialing := make(chan struct{}, 1)
	dial := func(ctx context.Context) (net.Conn, error) {
		dialing <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(t.Context())
	ln, err := endpoints[UDP].Listen(ctx, 0, dial)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	served := make(chan struct{})
	go func() { ln.Serve(); close(served) }()
	sendFrom(t, ln.Addr, "hi")
	select {
	case <-dialing:
	case <-time.After(testTimeout):
		t.Fatal("flow never dialed")
	}

	cancel()
	_ = ln.Close()
	select {
	case <-served:
	case <-time.After(testTimeout):
		t.Fatal("Serve waited for a pending dial")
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
	go endpoints[UDP].Serve(context.Background(), hostSide, port)
	go func() { _, _ = tunnelSide.Write([]byte("ping")) }()

	_ = service.SetReadDeadline(time.Now().Add(testTimeout))
	buf := make([]byte, 64)
	n, _, err := service.ReadFrom(buf)
	if err != nil {
		t.Fatalf("IPv4-only service received nothing: %v", err)
	}
	if string(buf[:n]) != "ping" {
		t.Fatalf("service received %q, want ping", buf[:n])
	}
}
