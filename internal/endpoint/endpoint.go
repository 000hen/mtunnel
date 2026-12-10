// Package endpoint carries a local TCP or UDP service over virtual connections, using only the stdlib.
package endpoint

import (
	"context"
	"fmt"
	"log"
	"net"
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

func dialVirtual(ctx context.Context, dial Dialer) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, virtualDialTimeout)
	defer cancel()
	return dial(ctx)
}

func dialLocal(ctx context.Context, network string, virtual net.Conn, port int, pipe func(virtual, local net.Conn)) {
	defer virtual.Close()

	addr := fmt.Sprintf("localhost:%d", port)
	dialer := net.Dialer{Timeout: localDialTimeout}
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		log.Printf("Failed to connect to local service on %s: %v", addr, err)
		return
	}
	defer conn.Close()

	log.Printf("Connected to local service on %s for %s", addr, virtual.RemoteAddr())
	pipe(virtual, conn)
}
