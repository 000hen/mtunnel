package endpoint

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Read buffers must hold the largest frame: a short UDP read silently truncates.
	maxDatagramSize = 65535
	flowIdleTimeout = 60 * time.Second
)

type udpEndpoint struct{}

func (udpEndpoint) Network() Network { return UDP }

func (udpEndpoint) Listen(ctx context.Context, port int, open Opener) (*Listener, error) {
	pc, err := net.ListenPacket("udp", fmt.Sprintf("localhost:%d", port))
	if err != nil {
		return nil, err
	}
	conn := pc.(*net.UDPConn)
	serve := func() { serveLocal(ctx, open, conn) }
	return &Listener{Addr: conn.LocalAddr(), serve: serve, close: conn.Close}, nil
}

func (udpEndpoint) Serve(ctx context.Context, s Stream, port int) {
	dialLocal(ctx, UDP, s, port, pipeDatagrams)
}

// One Write per frame, so a message-oriented stream carries one frame per message.
func writeDatagram(w io.Writer, payload []byte) error {
	if len(payload) > maxDatagramSize {
		return fmt.Errorf("datagram too large to forward: %d bytes", len(payload))
	}
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(payload)))
	copy(frame[2:], payload)
	_, err := w.Write(frame)
	return err
}

func readDatagram(r io.Reader, buf []byte) (int, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n > len(buf) {
		return 0, fmt.Errorf("datagram length %d exceeds buffer of %d", n, len(buf))
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

// A connected UDP socket never reaches EOF, so each direction closes the other to unblock it.
func pipeDatagrams(s Stream, conn net.Conn) {
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, maxDatagramSize)
		for {
			n, err := readDatagram(s, buf)
			if err != nil {
				break
			}
			if _, err := conn.Write(buf[:n]); err != nil {
				break
			}
		}
		_ = conn.Close()
	})
	wg.Go(func() {
		buf := make([]byte, maxDatagramSize)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			if err := writeDatagram(s, buf[:n]); err != nil {
				break
			}
		}
		_ = s.Reset()
	})
	wg.Wait()
}

func serveLocal(ctx context.Context, open Opener, conn *net.UDPConn) {
	flows := newFlowTable(open, conn)
	defer flows.closeAll()

	flows.wg.Go(func() { flows.reap(ctx) })

	buf := make([]byte, maxDatagramSize)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				log.Println("Local UDP socket closed, no longer forwarding datagrams")
				return
			}
			log.Printf("Failed to read from local UDP socket: %v", err)
			continue
		}

		f, err := flows.get(ctx, addr)
		if err != nil {
			log.Printf("Failed to open tunnel stream for %s: %v", addr, err)
			continue
		}
		if err := writeDatagram(f.stream, buf[:n]); err != nil {
			log.Printf("Failed to forward datagram from %s: %v", addr, err)
			flows.remove(f)
		}
	}
}

type flow struct {
	stream       Stream
	addr         net.Addr
	lastActivity atomic.Int64
}

func (f *flow) touch() { f.lastActivity.Store(time.Now().UnixNano()) }

type flowTable struct {
	open Opener
	conn *net.UDPConn

	mu     sync.Mutex
	flows  map[string]*flow
	closed bool

	done chan struct{}
	wg   sync.WaitGroup
}

func newFlowTable(open Opener, conn *net.UDPConn) *flowTable {
	return &flowTable{open: open, conn: conn, flows: make(map[string]*flow), done: make(chan struct{})}
}

// get touches the flow under the lock so the reaper cannot expire it before the caller writes.
func (t *flowTable) get(ctx context.Context, addr net.Addr) (*flow, error) {
	key := addr.String()

	t.mu.Lock()
	defer t.mu.Unlock()

	if f, ok := t.flows[key]; ok {
		f.touch()
		return f, nil
	}
	if t.closed {
		return nil, errors.New("udp forwarder is shutting down")
	}

	stream, err := t.open.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	f := &flow{stream: stream, addr: addr}
	f.touch()
	t.flows[key] = f
	log.Printf("Opened UDP flow for %s", addr)

	t.wg.Go(func() { t.pumpStreamToLocal(f) })
	return f, nil
}

func (t *flowTable) pumpStreamToLocal(f *flow) {
	defer t.remove(f)

	buf := make([]byte, maxDatagramSize)
	for {
		n, err := readDatagram(f.stream, buf)
		if err != nil {
			return
		}
		f.touch()
		if _, err := t.conn.WriteTo(buf[:n], f.addr); err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Printf("Failed to write datagram to %s: %v", f.addr, err)
			}
			return
		}
	}
}

// remove checks identity: a reaped flow's late remove must not evict a new flow on the same address.
func (t *flowTable) remove(f *flow) {
	key := f.addr.String()

	t.mu.Lock()
	if t.flows[key] != f {
		t.mu.Unlock()
		return
	}
	delete(t.flows, key)
	t.mu.Unlock()

	_ = f.stream.Reset()
}

func (t *flowTable) reap(ctx context.Context) {
	ticker := time.NewTicker(flowIdleTimeout / 2)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.done:
			return
		case <-ticker.C:
			t.removeIdle()
		}
	}
}

func (t *flowTable) removeIdle() {
	cutoff := time.Now().Add(-flowIdleTimeout).UnixNano()

	t.mu.Lock()
	var idle []*flow
	for key, f := range t.flows {
		if f.lastActivity.Load() < cutoff {
			delete(t.flows, key)
			idle = append(idle, f)
		}
	}
	t.mu.Unlock()

	for _, f := range idle {
		log.Printf("Closing idle UDP flow for %s", f.addr)
		_ = f.stream.Reset()
	}
}

// closed is set under the lock so no pump starts after the final Wait; resets run outside it to avoid deadlock.
func (t *flowTable) closeAll() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	close(t.done)
	remaining := make([]*flow, 0, len(t.flows))
	for _, f := range t.flows {
		remaining = append(remaining, f)
	}
	t.flows = make(map[string]*flow)
	t.mu.Unlock()

	for _, f := range remaining {
		_ = f.stream.Reset()
	}
	t.wg.Wait()
}
