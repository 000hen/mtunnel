package endpoint

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
)

type tcpEndpoint struct{}

func (tcpEndpoint) Network() Network { return TCP }

func (tcpEndpoint) Listen(ctx context.Context, port int, dial Dialer) (*Listener, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("localhost:%d", port))
	if err != nil {
		return nil, err
	}
	serve := func() { acceptLocalConns(ctx, dial, ln) }
	return &Listener{Addr: ln.Addr(), serve: serve, close: ln.Close}, nil
}

func (tcpEndpoint) Serve(ctx context.Context, conn net.Conn, port int) {
	dialLocal(ctx, string(TCP), conn, port, func(virtual, local net.Conn) { pipe(ctx, virtual, local) })
}

func acceptLocalConns(ctx context.Context, dial Dialer, ln net.Listener) {
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				log.Println("Local listener closed, no longer accepting connections")
				return
			}
			log.Printf("Failed to accept local connection: %v", err)
			continue
		}
		wg.Go(func() { handleLocalConn(ctx, dial, conn) })
	}
}

func handleLocalConn(ctx context.Context, dial Dialer, conn net.Conn) {
	defer conn.Close()

	virtual, err := dialVirtual(ctx, dial)
	if err != nil {
		log.Printf("Failed to open tunnel connection: %v", err)
		return
	}
	defer virtual.Close()

	log.Println("Opened tunnel connection")
	pipe(ctx, virtual, conn)
	log.Println("Closed tunnel connection")
}

// pipe half-closes each destination on EOF so the far end sees a clean close. Any error aborts
// both sides instead: the surviving direction could otherwise block forever writing to a peer
// that stopped reading because nothing drains it any more. Cancelling ctx aborts both too: after
// a half-close, the other direction blocks reading a local conn that only closing releases.
func pipe(ctx context.Context, a, b io.ReadWriteCloser) {
	stop := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stop()
	var wg sync.WaitGroup
	wg.Go(func() { copyAndCloseWrite(a, b) })
	wg.Go(func() { copyAndCloseWrite(b, a) })
	wg.Wait()
}

func copyAndCloseWrite(dst, src io.ReadWriteCloser) {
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
