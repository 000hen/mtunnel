// Package endpoint carries a local TCP or UDP service over tunnel streams, using only the stdlib.
package endpoint

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"time"
)

// Stream is satisfied structurally by libp2p's network.Stream.
type Stream interface {
	io.ReadWriteCloser
	Reset() error
}

type Opener interface {
	OpenStream(ctx context.Context) (Stream, error)
}

type Acceptor interface {
	AcceptStream(ctx context.Context) (Stream, error)
}

// Network travels in the gob token: it must stay a plain string kind with no marshal methods.
type Network string

const (
	TCP Network = "tcp"
	UDP Network = "udp"
)

func (n Network) Datagram() bool { return n == UDP }

// Listen is the client's local side; Serve is the host's, piping s to localhost:port.
type Endpoint interface {
	Network() Network
	Listen(ctx context.Context, port int, open Opener) (*Listener, error)
	Serve(ctx context.Context, s Stream, port int)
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

const localDialTimeout = 10 * time.Second

func dialLocal(ctx context.Context, network Network, s Stream, port int, pipe func(Stream, net.Conn)) {
	defer s.Close()

	addr := fmt.Sprintf("localhost:%d", port)
	dialer := net.Dialer{Timeout: localDialTimeout}
	conn, err := dialer.DialContext(ctx, string(network), addr)
	if err != nil {
		log.Printf("Failed to connect to local service on %s: %v", addr, err)
		return
	}
	defer conn.Close()

	log.Printf("Connected to local service on %s", addr)
	pipe(s, conn)
}

// ConnStream adapts a net.Conn to Stream; with no separate abort, Reset closes.
type ConnStream struct {
	net.Conn
}

func (c ConnStream) Reset() error { return c.Conn.Close() }

func (c ConnStream) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return c.Conn.Close()
}
