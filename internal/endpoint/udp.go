package endpoint

import (
	"context"
	"fmt"
	"net"
)

// Read buffers must hold the largest datagram: a short UDP read silently truncates.
const maxDatagramSize = 65535

type udpEndpoint struct{}

func (udpEndpoint) Network() Network { return UDP }

// Listen accepts one flow per local source address (see NewFlowListener).
func (udpEndpoint) Listen(ctx context.Context, port int, dial Dialer) (*Listener, error) {
	conn, err := net.ListenPacket("udp", fmt.Sprintf("localhost:%d", port))
	if err != nil {
		return nil, err
	}
	return newListener(ctx, NewFlowListener(conn), dial, copyDatagrams), nil
}

// udp4: localhost resolves to ::1 first, and a UDP dial, having no handshake, never falls back to
// 127.0.0.1 the way TCP does, so an IPv4-only service would get nothing.
func (udpEndpoint) Serve(ctx context.Context, conn net.Conn, port int) {
	dialLocal(ctx, "udp4", conn, port, copyDatagrams)
}

// copyDatagrams closes dst when src ends: neither conn ever reaches EOF, so that is what unblocks
// the other direction.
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
