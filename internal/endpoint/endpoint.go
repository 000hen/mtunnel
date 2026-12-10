// Package endpoint carries a local TCP or UDP service over virtual connections, using only the stdlib.
package endpoint

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"
)

// Network travels in the gob token: it must stay a plain string kind with no marshal methods.
type Network string

const (
	TCP Network = "tcp"
	UDP Network = "udp"
)

// Dialer opens a virtual connection to the host's service. A UDP one keeps message
// boundaries: each Write is one datagram, each Read returns one.
type Dialer func(ctx context.Context) (net.Conn, error)

// Listen is the client's local side; Serve is the host's, piping a virtual conn to localhost:port.
type Endpoint interface {
	Network() Network
	Listen(ctx context.Context, port int, dial Dialer) (*Listener, error)
	Serve(ctx context.Context, conn net.Conn, port int)
}

var endpoints = map[Network]Endpoint{TCP: tcpEndpoint{}, UDP: udpEndpoint{}}

func Parse(name string) (Endpoint, error) {
	if ep, ok := endpoints[Network(name)]; ok {
		return ep, nil
	}
	return nil, fmt.Errorf("unsupported network type %q (want tcp or udp)", name)
}

type Listener struct {
	Addr  net.Addr
	serve func()
	close func() error
}

func (l *Listener) Serve()       { l.serve() }
func (l *Listener) Close() error { return l.close() }

func (l *Listener) Port() int {
	switch a := l.Addr.(type) {
	case *net.TCPAddr:
		return a.Port
	case *net.UDPAddr:
		return a.Port
	default:
		return 0
	}
}

const (
	localDialTimeout = 10 * time.Second
	// A virtual dial waits out a pipe outage; past this the session is not coming back for it.
	virtualDialTimeout = 30 * time.Second
)

// copyFunc moves src to dst until src ends, and decides how that end reaches the other direction.
type copyFunc func(dst, src net.Conn)

func newListener(ctx context.Context, ln net.Listener, dial Dialer, transfer copyFunc) *Listener {
	return &Listener{Addr: ln.Addr(), serve: func() { acceptLocalConns(ctx, ln, dial, transfer) }, close: ln.Close}
}

// acceptLocalConns gives each local conn its own virtual conn. Each dial runs in the conn's own
// goroutine, so a dial waiting out a pipe outage never holds up the next conn.
func acceptLocalConns(ctx context.Context, ln net.Listener, dial Dialer, transfer copyFunc) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			log.Printf("Failed to accept local connection: %v", err)
			continue
		}
		wg.Go(func() {
			defer conn.Close()
			dialCtx, cancel := context.WithTimeout(ctx, virtualDialTimeout)
			virtual, err := dial(dialCtx)
			cancel()
			if err != nil {
				log.Printf("Failed to open tunnel connection for %s: %v", conn.RemoteAddr(), err)
				return
			}
			defer virtual.Close()
			pipe(ctx, virtual, conn, transfer)
		})
	}
}

func dialLocal(ctx context.Context, network string, virtual net.Conn, port int, transfer copyFunc) {
	defer virtual.Close()
	addr := fmt.Sprintf("localhost:%d", port)
	local, err := (&net.Dialer{Timeout: localDialTimeout}).DialContext(ctx, network, addr)
	if err != nil {
		log.Printf("Failed to connect to local service on %s: %v", addr, err)
		return
	}
	defer local.Close()
	pipe(ctx, virtual, local, transfer)
}

// pipe copies both directions until both end. Cancelling ctx closes both sides: after a TCP
// half-close, the other direction blocks reading a local conn that only closing releases.
func pipe(ctx context.Context, a, b net.Conn, transfer copyFunc) {
	stop := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stop()
	var wg sync.WaitGroup
	wg.Go(func() { transfer(a, b) })
	wg.Go(func() { transfer(b, a) })
	wg.Wait()
}
