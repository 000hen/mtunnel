package tunnel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"mtunnel-libp2p/internal/p2p"
)

const (
	testTimeout = 15 * time.Second
	byeFrame    = "000000020102"
)

// connPair is a loopback TCP pair: buffered, unlike net.Pipe, since both sides of a swap send first.
func connPair(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	dialed, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	t.Cleanup(func() { _ = dialed.Close(); _ = accepted.Close() })
	return dialed, accepted
}

type testStream struct{ net.Conn }

func (s testStream) Reset() error { return s.Close() }

// udpLink is an unconnected UDP socket fixed to one peer, the shape of the conn ICE nominates.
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

func testNegotiator(t testing.TB, opts Options) negotiator {
	t.Helper()
	n, err := newNegotiator(opts)
	if err != nil {
		t.Fatalf("build negotiator: %v", err)
	}
	return n
}

func testHello(t *testing.T, mode p2p.TunnelMode) Hello {
	t.Helper()
	return testNegotiator(t, Options{P2P: p2p.Config{TunnelMode: mode}}).hello()
}

type events struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (e *events) Write(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.buf.Write(p)
}

func (e *events) decoded(t *testing.T) []Output {
	t.Helper()
	e.mu.Lock()
	dec := json.NewDecoder(bytes.NewReader(bytes.Clone(e.buf.Bytes())))
	e.mu.Unlock()
	var out []Output
	for {
		var o Output
		if err := dec.Decode(&o); err == io.EOF {
			return out
		} else if err != nil {
			t.Fatalf("decode emitted event: %v", err)
		}
		out = append(out, o)
	}
}

func (e *events) actions(t *testing.T) []Action {
	t.Helper()
	var got []Action
	for _, o := range e.decoded(t) {
		got = append(got, o.Action)
	}
	return got
}

func (e *events) await(t *testing.T, n int) {
	t.Helper()
	eventually(t, fmt.Sprintf("emitting %d events", n), func() bool { return len(e.decoded(t)) >= n })
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(testTimeout); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s never happened", what)
		}
	}
}

func echoService(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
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
