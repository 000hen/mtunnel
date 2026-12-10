package endpoint

import (
	"errors"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	flowIdleTimeout = 60 * time.Second
	// Overflow drops, as a full socket buffer would.
	flowQueue   = 64
	acceptQueue = 16
)

// NewFlowListener demultiplexes conn into one net.Conn per remote address: each Read returns
// one whole datagram and each Write sends one. Accept yields each new address's flow; a flow
// idle for flowIdleTimeout is closed. Closing the listener, or a read error on conn, closes
// conn and every flow.
func NewFlowListener(conn net.PacketConn) net.Listener {
	l := &flowListener{
		conn:   conn,
		accept: make(chan *flow, acceptQueue),
		flows:  make(map[string]*flow),
		done:   make(chan struct{}),
	}
	l.wg.Go(l.read)
	l.wg.Go(l.reap)
	return l
}

type flowListener struct {
	conn   net.PacketConn
	accept chan *flow
	done   chan struct{}
	wg     sync.WaitGroup

	mu    sync.Mutex
	flows map[string]*flow // nil once closed, so no flow registers after the flows are shut
}

// read never blocks on a consumer: it is the socket's only reader, so one slow flow would
// stall every other flow behind it.
func (l *flowListener) read() {
	defer l.shutdown()
	buf := make([]byte, maxDatagramSize)
	for {
		n, addr, err := l.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		f, isNew := l.flow(addr)
		if f == nil {
			return
		}
		if isNew {
			select {
			case l.accept <- f:
			default:
				log.Printf("Dropping UDP flow from %s: accept queue full", addr)
				_ = f.Close()
				continue
			}
		}
		select {
		case f.in <- append([]byte(nil), buf[:n]...):
		default:
		}
	}
}

// flow touches under the lock the reaper checks under, so a flow handed out here is never
// reaped before its datagram is queued.
func (l *flowListener) flow(addr net.Addr) (*flow, bool) {
	key := addr.String()
	l.mu.Lock()
	defer l.mu.Unlock()
	if f, ok := l.flows[key]; ok {
		f.touch()
		return f, false
	}
	if l.flows == nil {
		return nil, false
	}
	f := &flow{l: l, addr: addr, in: make(chan []byte, flowQueue), done: make(chan struct{})}
	f.touch()
	l.flows[key] = f
	return f, true
}

func (l *flowListener) reap() {
	ticker := time.NewTicker(flowIdleTimeout / 2)
	defer ticker.Stop()
	for {
		select {
		case <-l.done:
			return
		case <-ticker.C:
			l.closeIdle()
		}
	}
}

func (l *flowListener) closeIdle() {
	cutoff := time.Now().Add(-flowIdleTimeout).UnixNano()
	var idle []*flow
	l.mu.Lock()
	for key, f := range l.flows {
		if f.lastActivity.Load() < cutoff {
			delete(l.flows, key)
			idle = append(idle, f)
		}
	}
	l.mu.Unlock()
	for _, f := range idle {
		log.Printf("Closing idle UDP flow for %s", f.addr)
		f.shut()
	}
}

func (l *flowListener) Accept() (net.Conn, error) {
	// A flow still queued at close is already shut; checking done first never hands it out.
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case f := <-l.accept:
		return f, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *flowListener) Close() error {
	l.shutdown()
	l.wg.Wait()
	return nil
}

func (l *flowListener) shutdown() {
	l.mu.Lock()
	flows := l.flows
	l.flows = nil
	l.mu.Unlock()
	if flows == nil {
		return
	}
	close(l.done)
	_ = l.conn.Close()
	for _, f := range flows {
		f.shut()
	}
}

func (l *flowListener) Addr() net.Addr { return l.conn.LocalAddr() }

type flow struct {
	l            *flowListener
	addr         net.Addr
	in           chan []byte
	lastActivity atomic.Int64
	done         chan struct{}
	shutOnce     sync.Once
}

func (f *flow) touch() { f.lastActivity.Store(time.Now().UnixNano()) }

func (f *flow) Read(p []byte) (int, error) {
	select {
	case msg := <-f.in:
		return copy(p, msg), nil
	case <-f.done:
		return 0, net.ErrClosed
	}
}

func (f *flow) Write(p []byte) (int, error) {
	select {
	case <-f.done:
		return 0, net.ErrClosed
	default:
	}
	f.touch()
	return f.l.conn.WriteTo(p, f.addr)
}

// Close checks identity: a reaped flow's late Close must not evict a new flow on the same address.
func (f *flow) Close() error {
	key := f.addr.String()
	f.l.mu.Lock()
	if f.l.flows[key] == f {
		delete(f.l.flows, key)
	}
	f.l.mu.Unlock()
	f.shut()
	return nil
}

func (f *flow) shut() { f.shutOnce.Do(func() { close(f.done) }) }

func (f *flow) LocalAddr() net.Addr              { return f.l.conn.LocalAddr() }
func (f *flow) RemoteAddr() net.Addr             { return f.addr }
func (f *flow) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (f *flow) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (f *flow) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }
