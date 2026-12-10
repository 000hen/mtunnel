package carrier

import (
	"errors"
	"net"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

type received struct {
	pkt []byte
	err error
}

func receiveOnce(recv conn.ReceiveFunc) <-chan received {
	out := make(chan received, 1)
	go func() {
		packets, sizes, eps := [][]byte{make([]byte, 2048)}, []int{0}, []conn.Endpoint{nil}
		n, err := recv(packets, sizes, eps)
		if n == 1 {
			out <- received{pkt: packets[0][:sizes[0]], err: err}
			return
		}
		out <- received{err: err}
	}()
	return out
}

func await(t *testing.T, out <-chan received) received {
	t.Helper()
	select {
	case got := <-out:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("receive never returned")
		return received{}
	}
}

// device.Up closes the bind before opening it, so a Close before Open must leave the
// substrate working.
func TestBindCloseBeforeOpenIsNoOp(t *testing.T) {
	t.Parallel()
	substrate, peer := udpPair(t)
	b := &wgBind{conn: substrate}

	if err := b.Close(); err != nil {
		t.Fatalf("Close before Open: %v", err)
	}
	fns, _, err := b.Open(0)
	if err != nil || len(fns) != 1 {
		t.Fatalf("Open = %d receive functions, %v; want 1", len(fns), err)
	}
	out := receiveOnce(fns[0])
	if _, err := peer.Write([]byte("packet")); err != nil {
		t.Fatalf("peer write: %v", err)
	}
	if got := await(t, out); got.err != nil || string(got.pkt) != "packet" {
		t.Fatalf("receive after close-then-open = %q, %v", got.pkt, got.err)
	}
}

// device.Close closes the bind and then waits for the receive goroutines, so a receive parked
// in a substrate Read has to be released or shutdown hangs.
func TestBindCloseReleasesReceive(t *testing.T) {
	t.Parallel()
	substrate, _ := udpPair(t)
	b := &wgBind{conn: substrate}
	fns, _, _ := b.Open(0)

	out := receiveOnce(fns[0])
	time.Sleep(50 * time.Millisecond)
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := await(t, out); !errors.Is(got.err, net.ErrClosed) {
		t.Fatalf("receive after Close = %v, want net.ErrClosed", got.err)
	}
}

func TestBindSendWritesEveryPacket(t *testing.T) {
	t.Parallel()
	substrate, peer := udpPair(t)
	b := &wgBind{conn: substrate}

	if err := b.Send([][]byte{[]byte("one"), []byte("two")}, nil); err != nil {
		t.Fatalf("Send: %v", err)
	}
	for _, want := range []string{"one", "two"} {
		buf := make([]byte, 64)
		_ = peer.(udpLink).UDPConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := peer.Read(buf)
		if err != nil || string(buf[:n]) != want {
			t.Fatalf("peer read %q, %v; want %q", buf[:n], err, want)
		}
	}
}
