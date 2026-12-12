package quicnet

import (
	"net"
	"time"
)

// Pipe carries the session's QUIC packets to the peer. Delivery is unreliable: a packet may be
// dropped or reordered, never split or merged. Send does not retain packet, and returns an error
// only once the pipe is dead; a packet it cannot deliver it drops. The slice Recv returns is
// valid only until the next Recv. Send and Recv may run concurrently with each other and with
// Close, which must release both and be idempotent.
type Pipe interface {
	Send(packet []byte) error
	Recv() ([]byte, error)
	Close() error
}

// A path delivers whatever arrives on it, and on Windows a read into a buffer smaller than the
// datagram fails instead of truncating, which would kill the session on one stray packet.
const maxPacketRead = 64 << 10

// ConnPipe carries each packet as one Read or Write on c, which must keep message boundaries,
// as a punched UDP path does. Closing the pipe closes c.
func ConnPipe(c net.Conn) Pipe {
	return &connPipe{c: c, buf: make([]byte, maxPacketRead)}
}

type connPipe struct {
	c   net.Conn
	buf []byte
}

func (p *connPipe) Send(packet []byte) error {
	_, err := p.c.Write(packet)
	return err
}

func (p *connPipe) Recv() ([]byte, error) {
	n, err := p.c.Read(p.buf)
	if err != nil {
		return nil, err
	}
	return p.buf[:n], nil
}

func (p *connPipe) Close() error { return p.c.Close() }

// The addresses are fixed fakes: a pipe has exactly one peer, and an address that changed
// would look like connection migration to quic-go.
var (
	localAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	peerAddr  = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 1}
)

// pipePacketConn presents a Pipe as the net.PacketConn quic-go's Transport runs on.
type pipePacketConn struct {
	pipe Pipe
}

// ReadFrom skips a packet larger than b rather than truncating it into garbage.
func (p *pipePacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		packet, err := p.pipe.Recv()
		if err != nil {
			return 0, nil, err
		}
		if len(packet) <= len(b) {
			return copy(b, packet), peerAddr, nil
		}
	}
}

func (p *pipePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	if err := p.pipe.Send(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *pipePacketConn) Close() error        { return p.pipe.Close() }
func (p *pipePacketConn) LocalAddr() net.Addr { return localAddr }

// The deadline setters are no-ops: a pipe cannot honour one. Transport.Close relies on a read
// deadline to release its read loop, which is why a session closes the pipe before the transport.
func (p *pipePacketConn) SetDeadline(time.Time) error      { return nil }
func (p *pipePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (p *pipePacketConn) SetWriteDeadline(time.Time) error { return nil }

// The buffer setters silence quic-go's UDP buffer warning; there is no socket to size.
func (p *pipePacketConn) SetReadBuffer(int) error  { return nil }
func (p *pipePacketConn) SetWriteBuffer(int) error { return nil }
