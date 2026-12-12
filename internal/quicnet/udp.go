package quicnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// Overflow drops, as a full socket buffer would.
const flowQueue = 64

// flowAddr names one UDP flow: the client numbers its flows, and the host answers each by number.
type flowAddr uint64

func (flowAddr) Network() string  { return "quicnet-flow" }
func (a flowAddr) String() string { return strconv.FormatUint(uint64(a), 10) }

// hostDatagrams is the host's datagram side as the net.PacketConn that endpoint.NewFlowListener
// demultiplexes, one flow per flowAddr. Only one goroutine may call ReadFrom.
type hostDatagrams struct {
	conn   *quic.Conn
	sender *datagramSender
	reasm  *reassembler
	ctx    context.Context
	cancel context.CancelFunc
}

func newHostDatagrams(conn *quic.Conn, sender *datagramSender) *hostDatagrams {
	ctx, cancel := context.WithCancel(conn.Context())
	return &hostDatagrams{conn: conn, sender: sender, reasm: newReassembler(), ctx: ctx, cancel: cancel}
}

func (h *hostDatagrams) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		datagram, err := h.conn.ReceiveDatagram(h.ctx)
		if err != nil {
			return 0, nil, err
		}
		if flow, payload, ok := h.reasm.accept(datagram, time.Now()); ok {
			return copy(b, payload), flowAddr(flow), nil
		}
	}
}

func (h *hostDatagrams) WriteTo(b []byte, addr net.Addr) (int, error) {
	flow, ok := addr.(flowAddr)
	if !ok {
		return 0, fmt.Errorf("quicnet: write to %v: %w", addr, errors.ErrUnsupported)
	}
	if err := h.sender.write(uint64(flow), b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Close releases ReadFrom; the connection itself belongs to the session.
func (h *hostDatagrams) Close() error {
	h.cancel()
	return nil
}

func (h *hostDatagrams) LocalAddr() net.Addr              { return h.conn.LocalAddr() }
func (h *hostDatagrams) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (h *hostDatagrams) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (h *hostDatagrams) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }

// clientFlows is the client's datagram side: one flow per dial, and one reader that hands each
// payload to its flow.
type clientFlows struct {
	conn   *quic.Conn
	sender *datagramSender
	next   atomic.Uint64

	mu    sync.Mutex
	flows map[uint64]*clientFlow // nil once the reader stopped, so no flow registers after
}

func newClientFlows(conn *quic.Conn, sender *datagramSender) *clientFlows {
	return &clientFlows{conn: conn, sender: sender, flows: make(map[uint64]*clientFlow)}
}

// read never blocks on a flow: it is the connection's only datagram reader, so one slow flow
// would stall every other flow behind it. It returns once the connection ends.
func (c *clientFlows) read() {
	defer c.shutdown()
	reasm := newReassembler()
	for {
		datagram, err := c.conn.ReceiveDatagram(c.conn.Context())
		if err != nil {
			return
		}
		id, payload, ok := reasm.accept(datagram, time.Now())
		if !ok {
			continue
		}
		c.mu.Lock()
		f := c.flows[id]
		c.mu.Unlock()
		if f == nil {
			continue
		}
		select {
		case f.in <- payload:
		default:
		}
	}
}

func (c *clientFlows) dial() (net.Conn, error) {
	f := &clientFlow{
		flows: c,
		id:    c.next.Add(1) - 1,
		in:    make(chan []byte, flowQueue),
		done:  make(chan struct{}),
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.flows == nil {
		return nil, net.ErrClosed
	}
	c.flows[f.id] = f
	return f, nil
}

func (c *clientFlows) shutdown() {
	c.mu.Lock()
	flows := c.flows
	c.flows = nil
	c.mu.Unlock()
	for _, f := range flows {
		f.shut()
	}
}

// clientFlow keeps message boundaries: each Write is one datagram, each Read returns one.
type clientFlow struct {
	flows    *clientFlows
	id       uint64
	in       chan []byte
	done     chan struct{}
	shutOnce sync.Once
}

func (f *clientFlow) Read(p []byte) (int, error) {
	select {
	case msg := <-f.in:
		return copy(p, msg), nil
	case <-f.done:
		return 0, net.ErrClosed
	}
}

func (f *clientFlow) Write(p []byte) (int, error) {
	select {
	case <-f.done:
		return 0, net.ErrClosed
	default:
	}
	if err := f.flows.sender.write(f.id, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (f *clientFlow) Close() error {
	f.flows.mu.Lock()
	if f.flows.flows[f.id] == f {
		delete(f.flows.flows, f.id)
	}
	f.flows.mu.Unlock()
	f.shut()
	return nil
}

func (f *clientFlow) shut() { f.shutOnce.Do(func() { close(f.done) }) }

func (f *clientFlow) LocalAddr() net.Addr              { return flowAddr(f.id) }
func (f *clientFlow) RemoteAddr() net.Addr             { return f.flows.conn.RemoteAddr() }
func (f *clientFlow) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (f *clientFlow) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (f *clientFlow) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }
