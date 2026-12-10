package nat

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// fakeConn stands in for the punched ice.Conn: reads block until the test feeds a datagram or
// closes it, writes are recorded.
type fakeConn struct {
	feed   chan []byte
	closed chan struct{}
	once   sync.Once

	mu      sync.Mutex
	writes  [][]byte
	closals int
}

func newFakeConn() *fakeConn {
	return &fakeConn{feed: make(chan []byte), closed: make(chan struct{})}
}

func (f *fakeConn) Read(p []byte) (int, error) {
	select {
	case msg := <-f.feed:
		return copy(p, msg), nil
	case <-f.closed:
		return 0, net.ErrClosed
	}
}

func (f *fakeConn) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, bytes.Clone(p))
	return len(p), nil
}

func (f *fakeConn) Close() error {
	f.mu.Lock()
	f.closals++
	f.mu.Unlock()
	f.once.Do(func() { close(f.closed) })
	return nil
}

func (f *fakeConn) sent() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.writes)
}

func (f *fakeConn) closeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closals
}

func (f *fakeConn) LocalAddr() net.Addr              { return nil }
func (f *fakeConn) RemoteAddr() net.Addr             { return nil }
func (f *fakeConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeConn) SetWriteDeadline(time.Time) error { return nil }

// send hands one datagram to the pump, failing the test rather than hanging forever.
func (f *fakeConn) send(t *testing.T, msg []byte) {
	t.Helper()
	select {
	case f.feed <- msg:
	case <-time.After(2 * time.Second):
		t.Fatalf("pump never read %q from the conn", msg)
	}
}

func readWithin(t *testing.T, c net.Conn, p []byte) (int, error) {
	t.Helper()
	type result struct {
		n   int
		err error
	}
	out := make(chan result, 1)
	go func() {
		n, err := c.Read(p)
		out <- result{n, err}
	}()
	select {
	case r := <-out:
		return r.n, r.err
	case <-time.After(10 * time.Second):
		t.Fatal("Read never returned")
		return 0, nil
	}
}

func readString(t *testing.T, c net.Conn, size int) string {
	t.Helper()
	buf := make([]byte, size)
	n, err := readWithin(t, c, buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	return string(buf[:n])
}

func newTestSubstrate(t *testing.T) (*fakeConn, *Substrate) {
	t.Helper()
	conn := newFakeConn()
	sub := NewSubstrate(conn)
	t.Cleanup(func() { _ = sub.Close() })
	return conn, sub
}

// A datagram larger than the caller's buffer is truncated and the rest discarded, as a UDP
// socket does: the next Read returns the next datagram, not the tail of the previous one.
func TestLeaseDeliversWholeDatagrams(t *testing.T) {
	t.Parallel()
	conn, sub := newTestSubstrate(t)
	l := sub.Lease()

	conn.send(t, []byte("first"))
	conn.send(t, []byte("0123456789"))
	conn.send(t, []byte("next"))

	if got := readString(t, l, 64); got != "first" {
		t.Fatalf("Read = %q, want first", got)
	}
	if got := readString(t, l, 4); got != "0123" {
		t.Fatalf("truncated Read = %q, want 0123", got)
	}
	if got := readString(t, l, 64); got != "next" {
		t.Fatalf("Read after truncation = %q, want next", got)
	}
}

// The hand-off between cascade rungs: closing a lease releases its parked Read without
// touching the conn, and the next lease reads on.
func TestLeaseCloseReleasesOnlyItsReads(t *testing.T) {
	t.Parallel()
	conn, sub := newTestSubstrate(t)
	first := sub.Lease()

	blocked := make(chan error, 1)
	go func() {
		_, err := first.Read(make([]byte, 64))
		blocked <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-blocked:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked Read = %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("closing the lease did not release its blocked Read")
	}
	if n := conn.closeCount(); n != 0 {
		t.Fatalf("conn closed %d times; closing a lease must not touch it", n)
	}

	next := sub.Lease()
	conn.send(t, []byte("for the next rung"))
	if got := readString(t, next, 64); got != "for the next rung" {
		t.Fatalf("next lease Read = %q", got)
	}
	if _, err := next.Write([]byte("out")); err != nil {
		t.Fatalf("next lease Write: %v", err)
	}
}

// A closed lease must never take a queued packet or send one: either would belong to the
// rung after it.
func TestClosedLeaseLeavesTrafficToTheNext(t *testing.T) {
	t.Parallel()
	conn, sub := newTestSubstrate(t)
	old := sub.Lease()
	_ = old.Close()

	conn.send(t, []byte("queued"))
	time.Sleep(20 * time.Millisecond)
	for range 10 {
		if _, err := old.Read(make([]byte, 64)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("closed lease Read = %v, want net.ErrClosed", err)
		}
	}
	if _, err := old.Write([]byte("stale")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed lease Write = %v, want net.ErrClosed", err)
	}
	if n := conn.sent(); n != 0 {
		t.Fatalf("closed lease wrote %d datagrams", n)
	}
	if got := readString(t, sub.Lease(), 64); got != "queued" {
		t.Fatalf("next lease Read = %q, want queued", got)
	}
}

// A conn that ends still owes its reader the datagrams the pump already accepted.
func TestLeaseDrainsBeforeReportingConnError(t *testing.T) {
	t.Parallel()
	conn, sub := newTestSubstrate(t)
	l := sub.Lease()

	conn.send(t, []byte("one"))
	conn.send(t, []byte("two"))
	_ = conn.Close()

	for _, want := range []string{"one", "two"} {
		if got := readString(t, l, 64); got != want {
			t.Fatalf("Read = %q, want %q", got, want)
		}
	}
	if _, err := readWithin(t, l, make([]byte, 64)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Read after draining = %v, want net.ErrClosed", err)
	}
}

// Closing the substrate ends a pump parked on a full queue and every lease's reads.
func TestSubstrateCloseEndsLeases(t *testing.T) {
	t.Parallel()
	conn, sub := newTestSubstrate(t)
	for range substrateQueue {
		conn.send(t, []byte("x"))
	}
	if err := sub.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-sub.stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("pump outlived Close")
	}
	if conn.closeCount() == 0 {
		t.Fatal("Close left the conn open")
	}
}

// More datagrams than the pool holds, each buffer handed back full-length: a lost buffer would
// wedge the pump and a truncated one would shrink what can arrive.
func TestLeaseRecyclesBuffers(t *testing.T) {
	t.Parallel()
	conn, sub := newTestSubstrate(t)
	l := sub.Lease()

	for i := range substrateQueue * 3 {
		conn.send(t, []byte{'a' + byte(i)})
		if got := readString(t, l, 64); got != string(rune('a'+i)) {
			t.Fatalf("Read %d = %q", i, got)
		}
	}
	conn.send(t, bytes.Repeat([]byte("z"), substrateMTU))
	n, err := readWithin(t, l, make([]byte, substrateMTU))
	if err != nil || n != substrateMTU {
		t.Fatalf("full-size Read = %d, %v; want %d bytes", n, err, substrateMTU)
	}
}
