package nat

import (
	"net"
	"sync"
	"time"
)

const (
	// substrateMTU is pion's receiveMTU: nothing larger can reach a reader.
	substrateMTU   = 8192
	substrateQueue = 8
)

// Substrate is a punched conn that successive cascade rungs share, each through its own Lease.
// pion's deadline setters are stubs, so closing a lease is how a rung releases its blocked reads
// without closing the conn the next rung needs.
type Substrate struct {
	conn net.Conn

	packets chan []byte
	free    chan []byte

	stopped chan struct{} // closed once the pump has exited and set readErr
	readErr error

	done     chan struct{}
	doneOnce sync.Once
}

func NewSubstrate(conn net.Conn) *Substrate {
	s := &Substrate{
		conn:    conn,
		packets: make(chan []byte, substrateQueue),
		free:    make(chan []byte, substrateQueue),
		stopped: make(chan struct{}),
		done:    make(chan struct{}),
	}
	for range substrateQueue {
		s.free <- make([]byte, substrateMTU)
	}
	go s.pump()
	return s
}

func (s *Substrate) pump() {
	defer close(s.stopped)
	for {
		var buf []byte
		select {
		case buf = <-s.free:
		case <-s.done:
			s.readErr = net.ErrClosed
			return
		}
		n, err := s.conn.Read(buf)
		if err != nil {
			s.readErr = err
			return
		}
		select {
		case s.packets <- buf[:n]:
		case <-s.done:
			s.readErr = net.ErrClosed
			return
		}
	}
}

// Close ends every lease's reads and closes the conn.
func (s *Substrate) Close() error {
	s.doneOnce.Do(func() { close(s.done) })
	return s.conn.Close()
}

// Lease returns a view of the substrate whose Close releases only its own reads.
// Its deadline setters do nothing.
func (s *Substrate) Lease() net.Conn {
	return &lease{s: s, closed: make(chan struct{})}
}

type lease struct {
	s         *Substrate
	closed    chan struct{}
	closeOnce sync.Once
}

func (l *lease) Read(p []byte) (int, error) {
	// Checked before the select: with a packet also ready, select picks at random, and a closed
	// lease must leave packets to the next one.
	select {
	case <-l.closed:
		return 0, net.ErrClosed
	default:
	}
	select {
	case buf := <-l.s.packets:
		return l.consume(p, buf), nil
	case <-l.closed:
		return 0, net.ErrClosed
	case <-l.s.stopped:
		select {
		case buf := <-l.s.packets:
			return l.consume(p, buf), nil
		default:
			return 0, l.s.readErr
		}
	}
}

func (l *lease) consume(p, buf []byte) int {
	n := copy(p, buf)
	l.s.free <- buf[:substrateMTU]
	return n
}

func (l *lease) Write(p []byte) (int, error) {
	select {
	case <-l.closed:
		return 0, net.ErrClosed
	default:
	}
	return l.s.conn.Write(p)
}

func (l *lease) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *lease) LocalAddr() net.Addr              { return l.s.conn.LocalAddr() }
func (l *lease) RemoteAddr() net.Addr             { return l.s.conn.RemoteAddr() }
func (l *lease) SetDeadline(time.Time) error      { return nil }
func (l *lease) SetReadDeadline(time.Time) error  { return nil }
func (l *lease) SetWriteDeadline(time.Time) error { return nil }
