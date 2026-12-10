package endpoint

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
)

type tcpEndpoint struct{}

func (tcpEndpoint) Network() Network { return TCP }

func (tcpEndpoint) Listen(ctx context.Context, port int, dial Dialer) (*Listener, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("localhost:%d", port))
	if err != nil {
		return nil, err
	}
	return newListener(ctx, ln, dial, copyAndCloseWrite), nil
}

func (tcpEndpoint) Serve(ctx context.Context, conn net.Conn, port int) {
	dialLocal(ctx, "tcp", conn, port, copyAndCloseWrite)
}

// copyAndCloseWrite half-closes dst on EOF so the far end sees a clean close. Any error aborts
// both sides instead: the surviving direction could otherwise block forever writing to a peer
// that stopped reading because nothing drains it any more.
func copyAndCloseWrite(dst, src net.Conn) {
	if _, err := io.Copy(dst, src); err != nil {
		if !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			log.Printf("Forwarding error: %v", err)
		}
		_ = dst.Close()
		_ = src.Close()
		return
	}
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = dst.Close()
	}
}
