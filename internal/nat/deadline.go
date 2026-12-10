package nat

import (
	"net"
	"os"
	"sync"
	"time"
)

const (
	// substrateMTU is pion's receiveMTU: nothing larger can reach a reader.
	substrateMTU   = 8192
	substrateQueue = 8
)

// deadlineConn gives a punched conn real read deadlines: ice.Conn's are no-op stubs, carriers release
// a blocked read with a past deadline, and closing the agent would destroy the next rung's substrate.
type deadlineConn struct {
	net.Conn

	packets chan []byte
	free    chan []byte

	stopped chan struct{}
	readErr error

	done     chan struct{}
	stopOnce sync.Once

	mu    sync.Mutex
	read  deadline
	write deadline
}

// One expired channel is kept for Reads already parked on it; gen marks timers that lost a race as stale.
type deadline struct {
	expired chan struct{}
	timer   *time.Timer
	fired   bool
	gen     uint64
}

// WithDeadlines wraps a conn as Connect does, so tests run on the production substrate.
func WithDeadlines(substrate net.Conn) net.Conn { return withDeadlines(substrate) }

func withDeadlines(substrate net.Conn) *deadlineConn {
	c := &deadlineConn{
		Conn:    substrate,
		packets: make(chan []byte, substrateQueue),
		free:    make(chan []byte, substrateQueue),
		stopped: make(chan struct{}),
		done:    make(chan struct{}),
		read:    deadline{expired: make(chan struct{})},
		write:   deadline{expired: make(chan struct{})},
	}
	for range substrateQueue {
		c.free <- make([]byte, substrateMTU)
	}
	go c.pump()
	return c
}

func (c *deadlineConn) pump() {
	defer close(c.stopped)

	for {
		var buf []byte
		select {
		case buf = <-c.free:
		case <-c.done:
			c.readErr = net.ErrClosed
			return
		}

		n, err := c.Conn.Read(buf)
		if err != nil {
			c.readErr = err
			return
		}

		select {
		case c.packets <- buf[:n]:
		case <-c.done:
			c.readErr = net.ErrClosed
			return
		}
	}
}

func (c *deadlineConn) stop() {
	c.stopOnce.Do(func() { close(c.done) })
}

func (c *deadlineConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	expired := c.read.expired
	c.mu.Unlock()

	// Checked before the select: with a datagram also ready, select picks at random, so a past
	// deadline would release only some reads and a rung's teardown could outlast its grace.
	select {
	case <-expired:
		return 0, os.ErrDeadlineExceeded
	default:
	}

	select {
	case buf := <-c.packets:
		return c.consume(p, buf), nil
	case <-expired:
		return 0, os.ErrDeadlineExceeded
	case <-c.stopped:
		select {
		case buf := <-c.packets:
			return c.consume(p, buf), nil
		default:
			return 0, c.readErr
		}
	}
}

func (c *deadlineConn) consume(p, buf []byte) int {
	n := copy(p, buf)
	c.free <- buf[:substrateMTU]
	return n
}

func (c *deadlineConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	expired := c.write.expired
	c.mu.Unlock()

	select {
	case <-expired:
		return 0, os.ErrDeadlineExceeded
	default:
	}
	return c.Conn.Write(p)
}

func (c *deadlineConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.set(&c.read, t)
	c.set(&c.write, t)
	return nil
}

func (c *deadlineConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.set(&c.read, t)
	return nil
}

func (c *deadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.set(&c.write, t)
	return nil
}

// set reuses the current channel so a parked Read is released; the caller holds mu.
func (c *deadlineConn) set(d *deadline, t time.Time) {
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	// Bumped unconditionally: a callback already past Stop must see itself stale.
	d.gen++
	if d.expired == nil || d.fired {
		d.expired = make(chan struct{})
		d.fired = false
	}
	if t.IsZero() {
		return
	}
	gen := d.gen
	if remaining := time.Until(t); remaining > 0 {
		d.timer = time.AfterFunc(remaining, func() { c.expire(d, gen) })
		return
	}
	d.fired = true
	close(d.expired)
}

func (c *deadlineConn) expire(d *deadline, gen uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if d.gen != gen || d.fired {
		return
	}
	d.fired = true
	close(d.expired)
}
