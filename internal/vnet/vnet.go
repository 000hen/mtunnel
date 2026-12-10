// Package vnet runs one userspace TCP/IP stack per session over a carrier.Pipe. Virtual
// connections live in the stack, not the pipe, so they outlive whatever the pipe drops.
package vnet

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"mtunnel-libp2p/internal/carrier"
)

// The host serves its one forwarded service on a fixed virtual address and port.
const servicePort = 51820

var (
	hostAddr   = netip.MustParseAddr("10.64.0.1")
	clientAddr = netip.MustParseAddr("10.64.0.2")
	service    = netip.AddrPortFrom(hostAddr, servicePort)
)

type stack struct {
	dev  tun.Device
	tnet *netstack.Net
	pipe carrier.Pipe

	pumps        sync.WaitGroup
	inboundEnded chan struct{}
	done         chan struct{}
	// closing is closed before Close tears anything down, so the pump errors it causes go unreported.
	closing   chan struct{}
	doneOnce  sync.Once
	closeOnce sync.Once
	closeErr  error
}

func newStack(pipe carrier.Pipe, local netip.Addr) (*stack, error) {
	if pipe.MTU() < carrier.SessionMTU {
		return nil, fmt.Errorf("vnet: pipe MTU %d is below the session MTU %d", pipe.MTU(), carrier.SessionMTU)
	}
	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{local}, nil, carrier.SessionMTU)
	if err != nil {
		return nil, fmt.Errorf("vnet: create netstack: %w", err)
	}
	return &stack{dev: dev, tnet: tnet, pipe: pipe, inboundEnded: make(chan struct{}), done: make(chan struct{}), closing: make(chan struct{})}, nil
}

// start runs only once every listener exists: a packet the stack sees first would be answered with a reset.
func (s *stack) start() {
	s.pumps.Go(s.outbound)
	s.pumps.Go(s.inbound)
}

// outbound drains the stack until the device closes, even after the pipe died: netstack hands
// packets over while holding endpoint locks, so an undrained stack deadlocks its own Close.
func (s *stack) outbound() {
	bufs, sizes := [][]byte{make([]byte, carrier.SessionMTU)}, []int{0}
	pipeDead := false
	for {
		n, err := s.dev.Read(bufs, sizes, 0)
		if err != nil {
			s.stop(nil)
			return
		}
		if n == 0 || pipeDead {
			continue
		}
		if err := s.pipe.Send(bufs[0][:sizes[0]]); err != nil {
			s.stop(err)
			pipeDead = true
		}
	}
}

func (s *stack) inbound() {
	defer close(s.inboundEnded)
	for {
		packet, err := s.pipe.Recv()
		if err != nil {
			s.stop(err)
			return
		}
		if len(packet) == 0 {
			continue
		}
		// An unparseable packet is dropped, as a NIC would.
		_, _ = s.dev.Write([][]byte{packet}, 0)
	}
}

func (s *stack) stop(cause error) {
	s.doneOnce.Do(func() {
		select {
		case <-s.closing:
		default:
			if cause != nil {
				log.Printf("Session data plane stopped: %v", cause)
			}
		}
		close(s.done)
	})
}

// Done is closed once the pipe fails or the stack is closed; the session cannot carry data after it.
func (s *stack) Done() <-chan struct{} { return s.done }

// Close releases the pipe before the stack: a Send blocked on the pipe would otherwise stop
// outbound from draining the stack while the stack's teardown waits on it. inbound must be gone
// before the device closes: a packet it injects can make netstack send a reply on the channel
// the device's Close closes.
func (s *stack) Close() error {
	s.closeOnce.Do(func() {
		close(s.closing)
		s.closeErr = s.pipe.Close()
		<-s.inboundEnded
		_ = s.dev.Close()
		s.pumps.Wait()
	})
	return s.closeErr
}

// Host is the host's side of a session: it accepts virtual connections to the forwarded service.
type Host struct {
	*stack
	ln net.Listener
}

// NewHost listens on the service port for network ("tcp" or "udp"); on success it owns pipe.
func NewHost(pipe carrier.Pipe, network string) (*Host, error) {
	s, err := newStack(pipe, hostAddr)
	if err != nil {
		return nil, err
	}
	var ln net.Listener
	switch network {
	case "tcp":
		ln, err = s.tnet.ListenTCPAddrPort(service)
	case "udp":
		var conn net.PacketConn
		if conn, err = s.tnet.ListenUDPAddrPort(service); err == nil {
			ln = newUDPListener(conn)
		}
	default:
		err = fmt.Errorf("unsupported network %q", network)
	}
	if err != nil {
		_ = s.dev.Close()
		return nil, fmt.Errorf("vnet: listen on %s %s: %w", network, service, err)
	}
	s.start()
	return &Host{stack: s, ln: ln}, nil
}

// Accept returns the next virtual connection; a UDP one is one remote address's flow.
func (h *Host) Accept() (net.Conn, error) { return h.ln.Accept() }

func (h *Host) Close() error {
	_ = h.ln.Close()
	return h.stack.Close()
}

// Client is the client's side of a session: it dials the host's forwarded service.
type Client struct {
	*stack
}

// NewClient owns pipe on success.
func NewClient(pipe carrier.Pipe) (*Client, error) {
	s, err := newStack(pipe, clientAddr)
	if err != nil {
		return nil, err
	}
	s.start()
	return &Client{stack: s}, nil
}

// Dial opens a virtual connection to the service; each UDP conn is one flow with its own port.
func (c *Client) Dial(ctx context.Context, network string) (net.Conn, error) {
	switch network {
	case "tcp":
		return c.tnet.DialContextTCPAddrPort(ctx, service)
	case "udp":
		return c.tnet.DialUDPAddrPort(netip.AddrPortFrom(clientAddr, 0), service)
	default:
		return nil, errors.New("vnet: unsupported network " + network)
	}
}
