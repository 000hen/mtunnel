package vnet

import (
	"errors"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Read buffers must hold the largest datagram: a short UDP read silently truncates.
	maxDatagram     = 65535
	flowIdleTimeout = 60 * time.Second
	// Overflow drops, as a full socket buffer would.
	flowQueue   = 64
	acceptQueue = 16
)

var errDeadlineUnsupported = errors.New("vnet: UDP flows do not support deadlines")

// udpListener demultiplexes the service's one virtual UDP socket into a net.Conn per remote
// address, so each client flow keeps its own host-side conn for as long as it is active.
type udpListener struct {
	conn   net.PacketConn
	accept chan *udpFlow

	mu     sync.Mutex
	flows  map[string]*udpFlow
	closed bool

	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func newUDPListener(conn net.PacketConn) *udpListener {
	l := &udpListener{
		conn:   conn,
		accept: make(chan *udpFlow, acceptQueue),
		flows:  make(map[string]*udpFlow),
		done:   make(chan struct{}),
	}
	l.wg.Go(l.read)
	l.wg.Go(l.reap)
	return l
}

func (l *udpListener) read() {
	buf := make([]byte, maxDatagram)
	for {
		n, addr, err := l.conn.ReadFrom(buf)
		if err != nil {
			l.shutdown()
			return
		}
		f, isNew := l.flow(addr)
		if f == nil {
			continue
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

// flow touches under the lock the reaper checks under, so a flow handed out here is never reaped
// before its datagram is queued.
func (l *udpListener) flow(addr net.Addr) (*udpFlow, bool) {
	key := addr.String()
	l.mu.Lock()
	defer l.mu.Unlock()
	if f, ok := l.flows[key]; ok {
		f.touch()
		return f, false
	}
	if l.closed {
		return nil, false
	}
	f := &udpFlow{l: l, addr: addr, in: make(chan []byte, flowQueue), done: make(chan struct{})}
	f.touch()
	l.flows[key] = f
	return f, true
}

// remove checks identity: a reaped flow's late Close must not evict a new flow on the same address.
func (l *udpListener) remove(f *udpFlow) {
	key := f.addr.String()
	l.mu.Lock()
	if l.flows[key] == f {
		delete(l.flows, key)
	}
	l.mu.Unlock()
}

func (l *udpListener) reap() {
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

func (l *udpListener) closeIdle() {
	cutoff := time.Now().Add(-flowIdleTimeout).UnixNano()
	l.mu.Lock()
	var idle []*udpFlow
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

func (l *udpListener) Accept() (net.Conn, error) {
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

func (l *udpListener) Close() error {
	l.shutdown()
	l.wg.Wait()
	return nil
}

// closed is set under the lock so no flow is registered after the flows are closed.
func (l *udpListener) shutdown() {
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closed = true
		flows := l.flows
		l.flows = make(map[string]*udpFlow)
		l.mu.Unlock()

		close(l.done)
		_ = l.conn.Close()
		for _, f := range flows {
			f.shut()
		}
	})
}

func (l *udpListener) Addr() net.Addr { return l.conn.LocalAddr() }

// udpFlow is one remote address's datagrams; each Read returns one whole datagram.
type udpFlow struct {
	l            *udpListener
	addr         net.Addr
	in           chan []byte
	lastActivity atomic.Int64

	done     chan struct{}
	shutOnce sync.Once
}

func (f *udpFlow) touch() { f.lastActivity.Store(time.Now().UnixNano()) }

func (f *udpFlow) Read(p []byte) (int, error) {
	select {
	case msg := <-f.in:
		return copy(p, msg), nil
	case <-f.done:
		return 0, net.ErrClosed
	}
}

func (f *udpFlow) Write(p []byte) (int, error) {
	select {
	case <-f.done:
		return 0, net.ErrClosed
	default:
	}
	f.touch()
	return f.l.conn.WriteTo(p, f.addr)
}

func (f *udpFlow) Close() error {
	f.l.remove(f)
	f.shut()
	return nil
}

func (f *udpFlow) shut() { f.shutOnce.Do(func() { close(f.done) }) }

func (f *udpFlow) LocalAddr() net.Addr              { return f.l.conn.LocalAddr() }
func (f *udpFlow) RemoteAddr() net.Addr             { return f.addr }
func (f *udpFlow) SetDeadline(time.Time) error      { return errDeadlineUnsupported }
func (f *udpFlow) SetReadDeadline(time.Time) error  { return errDeadlineUnsupported }
func (f *udpFlow) SetWriteDeadline(time.Time) error { return errDeadlineUnsupported }
