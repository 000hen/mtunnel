package endpoint

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Read buffers must hold the largest datagram: a short UDP read silently truncates.
	maxDatagramSize = 65535
	flowIdleTimeout = 60 * time.Second
	// Datagrams wait here while the flow's virtual conn opens; overflow drops, as UDP would.
	flowSendQueue = 64
)

type udpEndpoint struct{}

func (udpEndpoint) Network() Network { return UDP }

func (udpEndpoint) Listen(ctx context.Context, port int, dial Dialer) (*Listener, error) {
	pc, err := net.ListenPacket("udp", fmt.Sprintf("localhost:%d", port))
	if err != nil {
		return nil, err
	}
	conn := pc.(*net.UDPConn)
	serve := func() { serveLocal(ctx, dial, conn) }
	return &Listener{Addr: conn.LocalAddr(), serve: serve, close: conn.Close}, nil
}

func (udpEndpoint) Serve(ctx context.Context, conn net.Conn, port int) {
	dialLocal(ctx, udpLocalNetwork, conn, port, pipeDatagrams)
}

// udpLocalNetwork is IPv4: localhost resolves to ::1 first, and a UDP dial, having no handshake,
// never falls back to 127.0.0.1 the way TCP does, so an IPv4-only service would get nothing.
const udpLocalNetwork = "udp4"

// Neither conn ever reaches EOF, so each direction closes the other to unblock it.
func pipeDatagrams(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Go(func() { copyDatagrams(b, a) })
	wg.Go(func() { copyDatagrams(a, b) })
	wg.Wait()
}

func copyDatagrams(dst, src net.Conn) {
	defer dst.Close()
	buf := make([]byte, maxDatagramSize)
	for {
		n, err := src.Read(buf)
		if err != nil {
			return
		}
		if _, err := dst.Write(buf[:n]); err != nil {
			return
		}
	}
}

func serveLocal(ctx context.Context, dial Dialer, conn *net.UDPConn) {
	flows := newFlowTable(ctx, dial, conn)
	defer flows.closeAll()

	flows.wg.Go(flows.reap)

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
		flows.forward(addr, buf[:n])
	}
}

type flow struct {
	addr         net.Addr
	out          chan []byte
	lastActivity atomic.Int64

	mu      sync.Mutex
	cancel  context.CancelFunc
	virtual net.Conn
	done    bool
}

func (f *flow) touch() { f.lastActivity.Store(time.Now().UnixNano()) }

func (f *flow) attach(c net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.done {
		_ = c.Close()
		return false
	}
	f.virtual = c
	return true
}

// shut cancels a pending dial and closes the virtual conn, which ends both of the flow's goroutines.
func (f *flow) shut() {
	f.mu.Lock()
	if f.done {
		f.mu.Unlock()
		return
	}
	f.done = true
	c := f.virtual
	f.mu.Unlock()

	f.cancel()
	if c != nil {
		_ = c.Close()
	}
}

type flowTable struct {
	ctx  context.Context
	dial Dialer
	conn *net.UDPConn

	mu     sync.Mutex
	flows  map[string]*flow
	closed bool

	done chan struct{}
	wg   sync.WaitGroup
}

func newFlowTable(ctx context.Context, dial Dialer, conn *net.UDPConn) *flowTable {
	return &flowTable{ctx: ctx, dial: dial, conn: conn, flows: make(map[string]*flow), done: make(chan struct{})}
}

// forward never blocks on the tunnel: this is the only reader of the local socket, so a flow
// waiting on its dial would stall every other flow behind it.
func (t *flowTable) forward(addr net.Addr, payload []byte) {
	f := t.get(addr)
	if f == nil {
		return
	}
	select {
	case f.out <- append([]byte(nil), payload...):
	default:
	}
}

// get touches the flow under the lock so the reaper cannot expire it before the caller queues.
func (t *flowTable) get(addr net.Addr) *flow {
	key := addr.String()

	t.mu.Lock()
	defer t.mu.Unlock()

	if f, ok := t.flows[key]; ok {
		f.touch()
		return f
	}
	if t.closed {
		return nil
	}

	ctx, cancel := context.WithCancel(t.ctx)
	f := &flow{addr: addr, out: make(chan []byte, flowSendQueue), cancel: cancel}
	f.touch()
	t.flows[key] = f
	log.Printf("Opened UDP flow for %s", addr)

	t.wg.Go(func() { t.run(ctx, f) })
	return f
}

func (t *flowTable) run(ctx context.Context, f *flow) {
	c, err := dialVirtual(ctx, t.dial)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("Failed to open tunnel flow for %s: %v", f.addr, err)
		}
		t.remove(f)
		return
	}
	if !f.attach(c) {
		return
	}
	t.wg.Go(func() { t.pumpVirtualToLocal(f, c) })

	for {
		select {
		case <-ctx.Done():
			return
		case payload := <-f.out:
			if _, err := c.Write(payload); err != nil {
				log.Printf("Failed to forward datagram from %s: %v", f.addr, err)
				t.remove(f)
				return
			}
		}
	}
}

func (t *flowTable) pumpVirtualToLocal(f *flow, c net.Conn) {
	defer t.remove(f)

	buf := make([]byte, maxDatagramSize)
	for {
		n, err := c.Read(buf)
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

	f.shut()
}

func (t *flowTable) reap() {
	ticker := time.NewTicker(flowIdleTimeout / 2)
	defer ticker.Stop()

	for {
		select {
		case <-t.ctx.Done():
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
		f.shut()
	}
}

// closed is set under the lock so no goroutine starts after the final Wait; shuts run outside it.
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
		f.shut()
	}
	t.wg.Wait()
}
