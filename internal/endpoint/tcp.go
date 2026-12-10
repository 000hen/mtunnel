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

func (tcpEndpoint) Listen(ctx context.Context, port int, open Opener) (*Listener, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("localhost:%d", port))
	if err != nil {
		return nil, err
	}
	serve := func() { acceptLocalConns(ctx, open, ln) }
	return &Listener{Addr: ln.Addr(), serve: serve, close: ln.Close}, nil
}

func (tcpEndpoint) Serve(ctx context.Context, s Stream, port int) {
	dialLocal(ctx, TCP, s, port, func(s Stream, conn net.Conn) { pipe(s, conn) })
}

func acceptLocalConns(ctx context.Context, open Opener, ln net.Listener) {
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
		wg.Go(func() { handleLocalConn(ctx, open, conn) })
	}
}

func handleLocalConn(ctx context.Context, open Opener, conn net.Conn) {
	defer conn.Close()

	s, err := open.OpenStream(ctx)
	if err != nil {
		log.Printf("Failed to open tunnel stream: %v", err)
		return
	}
	defer s.Close()

	log.Println("Opened tunnel stream")
	pipe(s, conn)
	log.Println("Closed tunnel stream")
}

// pipe half-closes each destination so the far end sees a clean EOF.
func pipe(a, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Go(func() { copyAndCloseWrite(a, b) })
	wg.Go(func() { copyAndCloseWrite(b, a) })
	wg.Wait()
}

func copyAndCloseWrite(dst, src io.ReadWriteCloser) {
	if _, err := io.Copy(dst, src); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
		log.Printf("Forwarding error: %v", err)
	}
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = dst.Close()
	}
}
