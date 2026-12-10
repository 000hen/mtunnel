package tunnel

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

const maxFloorPacket = 1<<16 - 1

type dataStream interface {
	io.ReadWriteCloser
	Reset() error
}

type floorStream struct {
	s dataStream
	r *bufio.Reader
}

// floorPipe is the libp2p floor: packets framed with a u16 length on one data stream. libp2p
// resets every stream when it migrates a session from a relay to a direct connection, so a
// lost stream is replaced rather than fatal: the client reopens one every reopenInterval, the
// host adopts whatever the client opens, and packets sent across the gap are dropped for the
// session netstack to retransmit.
type floorPipe struct {
	mu      sync.Mutex
	cur     *floorStream
	changed chan struct{} // closed and replaced on every adopt
	closed  bool
	done    chan struct{}

	// Client only: lost wakes the reopen loop, which cancel stops.
	lost   chan struct{}
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newFloorPipe() *floorPipe {
	return &floorPipe{changed: make(chan struct{}), done: make(chan struct{}), lost: make(chan struct{}, 1)}
}

func newClientFloorPipe(ctx context.Context, open func(context.Context) (dataStream, error)) *floorPipe {
	p := newFloorPipe()
	ctx, cancel := context.WithCancel(ctx)
	p.cancel = cancel
	p.lost <- struct{}{}
	p.wg.Go(func() { p.reopen(ctx, open) })
	return p
}

func (p *floorPipe) reopen(ctx context.Context, open func(context.Context) (dataStream, error)) {
	for {
		select {
		case <-p.lost:
		case <-ctx.Done():
			return
		}
		for {
			s, err := open(ctx)
			if err == nil {
				p.adopt(s)
			} else if ctx.Err() != nil {
				return
			} else {
				log.Printf("Failed to open floor data stream, retrying in %s: %v", reopenInterval, err)
			}
			// Paced even after a success: a host that accepts and drops the stream would otherwise spin us.
			select {
			case <-time.After(reopenInterval):
			case <-ctx.Done():
				return
			}
			if err == nil {
				break
			}
		}
	}
}

// adopt resets the stream s supersedes; a closed pipe resets s instead.
func (p *floorPipe) adopt(s dataStream) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = s.Reset()
		return
	}
	old := p.cur
	p.cur = &floorStream{s: s, r: bufio.NewReader(s)}
	close(p.changed)
	p.changed = make(chan struct{})
	p.mu.Unlock()
	if old != nil {
		_ = old.s.Reset()
	}
}

// lose retires fs only if it is still current: a late failure must not retire its replacement.
func (p *floorPipe) lose(fs *floorStream) {
	p.mu.Lock()
	if p.cur != fs {
		p.mu.Unlock()
		return
	}
	p.cur = nil
	p.mu.Unlock()
	_ = fs.s.Reset()
	log.Println("Floor data stream lost, waiting for a replacement")
	select {
	case p.lost <- struct{}{}:
	default:
	}
}

func (p *floorPipe) current() (*floorStream, error) {
	for {
		p.mu.Lock()
		cur, changed, closed := p.cur, p.changed, p.closed
		p.mu.Unlock()
		switch {
		case closed:
			return nil, net.ErrClosed
		case cur != nil:
			return cur, nil
		}
		select {
		case <-changed:
		case <-p.done:
		}
	}
}

// Send drops the packet while no stream is up.
func (p *floorPipe) Send(packet []byte) error {
	p.mu.Lock()
	cur, closed := p.cur, p.closed
	p.mu.Unlock()
	switch {
	case closed:
		return net.ErrClosed
	case cur == nil || len(packet) > maxFloorPacket:
		return nil
	}
	if _, err := cur.s.Write(appendFloorPacket(nil, packet)); err != nil {
		p.lose(cur)
	}
	return nil
}

// Recv waits out a lost stream; only Close ends it.
func (p *floorPipe) Recv() ([]byte, error) {
	for {
		cur, err := p.current()
		if err != nil {
			return nil, err
		}
		packet, err := readFloorPacket(cur.r)
		if err == nil {
			return packet, nil
		}
		p.lose(cur)
	}
}

func (p *floorPipe) MTU() int { return maxFloorPacket }

func (p *floorPipe) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	cur := p.cur
	p.cur = nil
	close(p.done)
	p.mu.Unlock()

	if p.cancel != nil {
		p.cancel()
	}
	if cur != nil {
		_ = cur.s.Reset()
	}
	p.wg.Wait()
	return nil
}

// One Write per packet, so a frame is never interleaved or split across writers.
func appendFloorPacket(b, packet []byte) []byte {
	return append(binary.BigEndian.AppendUint16(b, uint16(len(packet))), packet...)
}

func readFloorPacket(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	packet := make([]byte, binary.BigEndian.Uint16(header[:]))
	if _, err := io.ReadFull(r, packet); err != nil {
		return nil, err
	}
	return packet, nil
}
