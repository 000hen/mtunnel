package endpoint

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

const testTimeout = 5 * time.Second

func parse(t *testing.T, network Network) Endpoint {
	t.Helper()
	ep, err := Parse(string(network))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return ep
}

func within[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(testTimeout):
		t.Fatalf("%s never happened", what)
		var zero T
		return zero
	}
}

func readAll(t *testing.T, c net.Conn) (string, error) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(testTimeout))
	b, err := io.ReadAll(c)
	return string(b), err
}

func serveTCP(t *testing.T) (peer, service *net.TCPConn, cancel context.CancelFunc, served <-chan struct{}) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accept := func() *net.TCPConn {
		c, err := ln.AcceptTCP()
		if err != nil {
			t.Fatalf("accept: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	if peer, err = net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr)); err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	virtual, ep := accept(), parse(t, TCP)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ep.Serve(ctx, virtual, ln.Addr().(*net.TCPAddr).Port)
	}()
	return peer, accept(), cancel, done
}

func TestTCPServe(t *testing.T) {
	t.Parallel()
	t.Run("EOF only half-closes", func(t *testing.T) {
		t.Parallel()
		peer, service, _, served := serveTCP(t)
		_, _ = peer.Write([]byte("ping"))
		_ = peer.CloseWrite()
		if got, err := readAll(t, service); err != nil || got != "ping" {
			t.Fatalf("service read %q, %v; want ping then EOF", got, err)
		}
		_, _ = service.Write([]byte("tail"))
		_ = service.CloseWrite()
		if got, err := readAll(t, peer); err != nil || got != "tail" {
			t.Fatalf("peer read %q, %v; want the service's tail after its half-close", got, err)
		}
		within(t, served, "Serve returning")
	})
	for name, end := range map[string]func(peer *net.TCPConn, cancel context.CancelFunc){
		"copy error closes both sides": func(peer *net.TCPConn, _ context.CancelFunc) { _ = peer.SetLinger(0); _ = peer.Close() },
		"cancel closes both sides":     func(_ *net.TCPConn, cancel context.CancelFunc) { cancel() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			peer, service, cancel, served := serveTCP(t)
			end(peer, cancel)
			within(t, served, "Serve returning")
			if _, err := readAll(t, service); errors.Is(err, os.ErrDeadlineExceeded) {
				t.Error("Serve left the service's conn open")
			}
		})
	}
	// After a half-close the other direction blocks reading a local conn that only closing releases.
	t.Run("cancel after half-close closes both sides", func(t *testing.T) {
		t.Parallel()
		peer, service, cancel, served := serveTCP(t)
		_ = peer.CloseWrite()
		if got, err := readAll(t, service); err != nil || got != "" {
			t.Fatalf("service read %q, %v; want EOF", got, err)
		}
		select {
		case <-served:
			t.Fatal("Serve returned while the service was still open")
		case <-time.After(100 * time.Millisecond):
		}
		cancel()
		within(t, served, "Serve returning")
	})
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

func listenUDP(t *testing.T, ctx context.Context, dial Dialer) (*Listener, <-chan struct{}) {
	t.Helper()
	ln, err := parse(t, UDP).Listen(ctx, 0, dial)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	served := make(chan struct{})
	go func() { ln.Serve(); close(served) }()
	t.Cleanup(func() { _ = ln.Close() })
	return ln, served
}

func TestUDPListenCarriesEachFlow(t *testing.T) {
	t.Parallel()
	dial := func(context.Context) (net.Conn, error) {
		virtual, far := net.Pipe()
		go func() { _, _ = io.Copy(far, far) }()
		return virtual, nil
	}
	ln, _ := listenUDP(t, t.Context(), dial)
	for _, name := range []string{"a", "b"} {
		src := sendFrom(t, ln.Addr, name)
		_ = src.SetReadDeadline(time.Now().Add(testTimeout))
		buf := make([]byte, 64)
		if n, _, err := src.ReadFrom(buf); err != nil || string(buf[:n]) != name {
			t.Fatalf("flow %s got %q, %v", name, buf[:n], err)
		}
	}
}

// The read loop is the socket's only reader, so neither another flow nor shutdown may wait on a dial.
func TestUDPListenNeverWaitsForADial(t *testing.T) {
	t.Parallel()
	dialing, cancelled := make(chan struct{}, 2), make(chan struct{}, 2)
	dial := func(ctx context.Context) (net.Conn, error) {
		dialing <- struct{}{}
		<-ctx.Done()
		cancelled <- struct{}{}
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(t.Context())
	ln, served := listenUDP(t, ctx, dial)
	sendFrom(t, ln.Addr, "first")
	sendFrom(t, ln.Addr, "second")
	for range 2 {
		within(t, dialing, "a dial while another is pending")
	}
	cancel()
	_ = ln.Close()
	within(t, served, "Serve returning with dials pending")
	within(t, cancelled, "the pending dial being cancelled")
}

// localhost resolves to ::1 first, and a UDP dial cannot fall back the way TCP does.
func TestUDPServeReachesIPv4OnlyService(t *testing.T) {
	t.Parallel()
	service, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = service.Close() })
	tunnelSide, hostSide := net.Pipe()
	t.Cleanup(func() { _ = tunnelSide.Close() })
	go parse(t, UDP).Serve(context.Background(), hostSide, service.LocalAddr().(*net.UDPAddr).Port)
	go func() { _, _ = tunnelSide.Write([]byte("ping")) }()

	_ = service.SetReadDeadline(time.Now().Add(testTimeout))
	buf := make([]byte, 64)
	if n, _, err := service.ReadFrom(buf); err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("IPv4-only service received %q, %v; want ping", buf[:n], err)
	}
}

// A closed flow's late Close must not evict the flow that replaced it on the same address.
func TestFlowCloseChecksIdentity(t *testing.T) {
	t.Parallel()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	l := NewFlowListener(conn)
	t.Cleanup(func() { _ = l.Close() })
	src := sendFrom(t, l.Addr(), "one")
	next := func(want string) net.Conn {
		t.Helper()
		accepted := make(chan net.Conn, 1)
		go func() { c, _ := l.Accept(); accepted <- c }()
		c := within(t, accepted, "accepting a flow")
		expectRead(t, c, want)
		return c
	}
	stale := next("one")
	_ = stale.Close()
	_, _ = src.WriteTo([]byte("two"), l.Addr())
	live := next("two")
	_ = stale.Close()
	_, _ = src.WriteTo([]byte("three"), l.Addr())
	expectRead(t, live, "three")
}

func expectRead(t *testing.T, c net.Conn, want string) {
	t.Helper()
	read := make(chan string, 1)
	go func() {
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		read <- string(buf[:n])
	}()
	if got := within(t, read, "a flow read"); got != want {
		t.Fatalf("flow read %q, want %q", got, want)
	}
}
