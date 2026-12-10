package carrier

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// packetConn borrows the substrate. ReadFrom returns errors unwrapped: quic-go asserts err.(net.Error).
type packetConn struct {
	substrate     net.Conn
	local, remote *net.UDPAddr

	reading chan struct{} // one-token semaphore Close can stop waiting on

	closeOnce sync.Once
	closed    chan struct{}
	closeErr  error
}

var _ net.PacketConn = (*packetConn)(nil)

func newPacketConn(substrate net.Conn) *packetConn {
	p := &packetConn{
		substrate: substrate,
		local:     pinAddr(substrate.LocalAddr(), 1),
		remote:    pinAddr(substrate.RemoteAddr(), 2),
		reading:   make(chan struct{}, 1),
		closed:    make(chan struct{}),
	}
	p.reading <- struct{}{}
	return p
}

// pinAddr captures addresses once; a change would look like migration to quic-go.
func pinAddr(addr net.Addr, seq byte) *net.UDPAddr {
	if udp, ok := addr.(*net.UDPAddr); ok && udp != nil {
		return udp
	}
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, seq), Port: 1}
}

func (p *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	<-p.reading
	defer func() { p.reading <- struct{}{} }()

	select {
	case <-p.closed:
		return 0, nil, net.ErrClosed
	default:
	}
	n, err := p.substrate.Read(b)
	if err != nil {
		select {
		case <-p.closed:
			return 0, nil, net.ErrClosed
		default:
		}
		return 0, nil, err
	}
	return n, p.remote, nil
}

func (p *packetConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-p.closed:
		return 0, net.ErrClosed
	default:
	}
	return p.substrate.Write(b)
}

// Close restores the zero deadline for the next rung, or closes the substrate after closeGrace.
func (p *packetConn) Close() error {
	p.closeOnce.Do(func() { p.closeErr = p.detach() })
	return p.closeErr
}

func (p *packetConn) detach() error {
	close(p.closed)
	_ = p.substrate.SetReadDeadline(time.Now())
	timer := time.NewTimer(closeGrace)
	defer timer.Stop()
	select {
	case <-p.reading:
		_ = p.substrate.SetReadDeadline(time.Time{})
		p.reading <- struct{}{}
		return nil
	case <-timer.C:
		const reason = "reader did not exit within the close grace"
		logAbandoned("quic", reason, nil)
		_ = p.substrate.Close()
		return fmt.Errorf("%w: quic: %s", ErrSubstrateAbandoned, reason)
	}
}

func (p *packetConn) LocalAddr() net.Addr                { return p.local }
func (p *packetConn) SetDeadline(t time.Time) error      { return p.substrate.SetDeadline(t) }
func (p *packetConn) SetReadDeadline(t time.Time) error  { return p.substrate.SetReadDeadline(t) }
func (p *packetConn) SetWriteDeadline(t time.Time) error { return p.substrate.SetWriteDeadline(t) }

// The buffer setters silence quic-go's UDP buffer warning; there is no socket.
func (p *packetConn) SetReadBuffer(int) error  { return nil }
func (p *packetConn) SetWriteBuffer(int) error { return nil }
