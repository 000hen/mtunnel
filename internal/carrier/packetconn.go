package carrier

import "net"

// packetConn presents the substrate as the net.PacketConn quic-go runs on.
type packetConn struct {
	net.Conn
	local, remote *net.UDPAddr
}

func newPacketConn(substrate net.Conn) *packetConn {
	return &packetConn{
		Conn:   substrate,
		local:  pinAddr(substrate.LocalAddr(), 1),
		remote: pinAddr(substrate.RemoteAddr(), 2),
	}
}

// pinAddr captures addresses once; a change would look like migration to quic-go.
func pinAddr(addr net.Addr, seq byte) *net.UDPAddr {
	if udp, ok := addr.(*net.UDPAddr); ok && udp != nil {
		return udp
	}
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, seq), Port: 1}
}

func (p *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.remote, err
}

func (p *packetConn) WriteTo(b []byte, _ net.Addr) (int, error) { return p.Write(b) }
func (p *packetConn) LocalAddr() net.Addr                       { return p.local }

// The buffer setters silence quic-go's UDP buffer warning; there is no socket.
func (p *packetConn) SetReadBuffer(int) error  { return nil }
func (p *packetConn) SetWriteBuffer(int) error { return nil }
