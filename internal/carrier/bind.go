package carrier

import (
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/conn"
)

// wgEndpoint is the bind's only peer: whoever is at the other end of the substrate.
type wgEndpoint struct{}

func (wgEndpoint) ClearSrc()           {}
func (wgEndpoint) SrcToString() string { return "" }
func (wgEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (wgEndpoint) DstToString() string { return "substrate" }
func (wgEndpoint) DstIP() netip.Addr   { return netip.Addr{} }
func (wgEndpoint) DstToBytes() []byte  { return nil }

// wgBind runs WireGuard over the substrate. Closing it closes the substrate, which is what
// releases the receive loop device.Close waits for.
type wgBind struct {
	conn net.Conn
	open bool // guarded by the device's bind lock
}

func (b *wgBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.open = true
	return []conn.ReceiveFunc{b.receive}, port, nil
}

func (b *wgBind) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	n, err := b.conn.Read(packets[0])
	if err != nil {
		return 0, err
	}
	sizes[0], eps[0] = n, wgEndpoint{}
	return 1, nil
}

// device.Up closes the bind before its first Open, which must not close the substrate.
func (b *wgBind) Close() error {
	if !b.open {
		return nil
	}
	b.open = false
	return b.conn.Close()
}

func (b *wgBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	for _, buf := range bufs {
		if _, err := b.conn.Write(buf); err != nil {
			return err
		}
	}
	return nil
}

func (b *wgBind) ParseEndpoint(string) (conn.Endpoint, error) { return wgEndpoint{}, nil }
func (b *wgBind) SetMark(uint32) error                        { return nil }
func (b *wgBind) BatchSize() int                              { return 1 }
