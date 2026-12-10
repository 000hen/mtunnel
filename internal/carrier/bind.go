package carrier

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

type wgEndpoint struct{ dst netip.AddrPort }

func (e wgEndpoint) ClearSrc()           {}
func (e wgEndpoint) SrcToString() string { return "" }
func (e wgEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e wgEndpoint) DstToString() string { return e.dst.String() }
func (e wgEndpoint) DstIP() netip.Addr   { return e.dst.Addr() }

func (e wgEndpoint) DstToBytes() []byte {
	b, _ := e.dst.MarshalBinary()
	return b
}

// wgBind borrows the substrate. device.Close waits for the receive loop, so Close
// releases it with a past deadline and closes the substrate only after closeGrace.
type wgBind struct {
	conn net.Conn
	ep   wgEndpoint

	mu             sync.Mutex
	closed, exited chan struct{} // per Open, captured by its receive closure
	abandoned      bool          // device.Close discards Bind.Close's error
}

var (
	_ conn.Bind     = (*wgBind)(nil)
	_ conn.Endpoint = wgEndpoint{}
)

func newBind(substrate net.Conn) *wgBind {
	return &wgBind{conn: substrate, ep: wgEndpoint{dst: remoteAddrPort(substrate)}}
}

func (b *wgBind) Endpoint() conn.Endpoint { return b.ep }

func (b *wgBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	closed, exited := make(chan struct{}), make(chan struct{})
	b.closed, b.exited = closed, exited

	var once sync.Once
	recv := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, err := b.receive(closed, packets, sizes, eps)
		if errors.Is(err, net.ErrClosed) {
			once.Do(func() { close(exited) })
		}
		return n, err
	}
	return []conn.ReceiveFunc{recv}, port, nil
}

func (b *wgBind) receive(closed chan struct{}, packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	if len(packets) == 0 || len(sizes) == 0 || len(eps) == 0 {
		return 0, errors.New("wireguard: receive called with no buffers")
	}
	for {
		select {
		case <-closed:
			return 0, net.ErrClosed
		default:
		}
		n, err := b.conn.Read(packets[0])
		if err != nil {
			select {
			case <-closed:
				return 0, net.ErrClosed
			default:
			}
			// A deadline this bind did not set leaves the substrate healthy.
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				continue
			}
			return 0, fmt.Errorf("wireguard: read from substrate: %w", err)
		}
		sizes[0] = n
		eps[0] = b.ep
		return 1, nil
	}
}

// Close must be a no-op when not open: device.Up closes before the first Open.
func (b *wgBind) Close() error {
	b.mu.Lock()
	if b.closed == nil {
		b.mu.Unlock()
		return nil
	}
	close(b.closed)
	exited := b.exited
	b.closed, b.exited = nil, nil
	b.mu.Unlock()

	if err := b.conn.SetReadDeadline(time.Now()); err != nil {
		return b.abandon("substrate refused a read deadline", err)
	}
	timer := time.NewTimer(closeGrace)
	defer timer.Stop()
	select {
	case <-exited:
		// The next rung would otherwise inherit an expired deadline.
		_ = b.conn.SetReadDeadline(time.Time{})
		return nil
	case <-timer.C:
		return b.abandon("receive loop did not exit within the close grace", nil)
	}
}

func (b *wgBind) abandon(reason string, cause error) error {
	b.mu.Lock()
	b.abandoned = true
	b.mu.Unlock()
	logAbandoned("wireguard", reason, cause)
	_ = b.conn.Close()
	return fmt.Errorf("%w: wireguard: %s", ErrSubstrateAbandoned, reason)
}

func (b *wgBind) Abandoned() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.abandoned
}

func (b *wgBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	for _, buf := range bufs {
		if _, err := b.conn.Write(buf); err != nil {
			return fmt.Errorf("wireguard: write to substrate: %w", err)
		}
	}
	return nil
}

func (b *wgBind) ParseEndpoint(string) (conn.Endpoint, error) { return b.ep, nil }
func (b *wgBind) SetMark(uint32) error                        { return nil }
func (b *wgBind) BatchSize() int                              { return 1 }

func remoteAddrPort(c net.Conn) netip.AddrPort {
	if addr := c.RemoteAddr(); addr != nil {
		if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
			return ap
		}
	}
	return netip.AddrPort{}
}

func logAbandoned(carrier, reason string, cause error) {
	attrs := []any{"tier", carrier, "reason", reason, "grace_ms", closeGrace.Milliseconds()}
	if cause != nil {
		attrs = append(attrs, "error", cause.Error())
	}
	slog.Warn("tunnel_substrate_abandoned", attrs...)
}
