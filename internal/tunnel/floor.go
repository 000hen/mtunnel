package tunnel

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
)

const (
	maxFloorPacket = 1<<16 - 1
	// Send blocks past this many queued bytes, so a stalled stream holds QUIC back as a blocking
	// write would, rather than queueing without bound.
	maxFloorQueue   = 256 << 10
	floorReadBuffer = 64 << 10
)

type floorStream struct {
	stream
	r *bufio.Reader
}

// floorPipe is the libp2p floor, a quicnet.Pipe: packets framed with a u16 length on one data
// stream. Packets sent while the stream is being replaced are dropped for QUIC to retransmit.
//
// One writer goroutine drains the packets queued since its last write in a single Write: a
// stream write per packet is a syscall per packet, the floor's main cost.
type floorPipe struct {
	streams *slot[*floorStream]
	stop    context.CancelFunc
	wg      sync.WaitGroup

	mu     sync.Mutex
	room   sync.Cond // signalled when the writer takes the queue, or on Close
	queued []byte    // whole frames only
	closed bool
	wake   chan struct{}
	done   chan struct{}

	recvBuf [maxFloorPacket]byte
}

func newFloorPipe() *floorPipe {
	p := &floorPipe{
		streams: newSlot(nil, func(fs *floorStream) { _ = fs.Reset() }),
		stop:    func() {},
		wake:    make(chan struct{}, 1),
		done:    make(chan struct{}),
	}
	p.room.L = &p.mu
	p.wg.Go(p.write)
	return p
}

// newClientFloorPipe opens the first stream at once and reopens a lost one.
func newClientFloorPipe(ctx context.Context, open func(context.Context) (stream, error)) *floorPipe {
	p := newFloorPipe()
	ctx, p.stop = context.WithCancel(ctx)
	p.streams.lost <- struct{}{}
	p.wg.Go(func() {
		keepOpen(ctx, p.streams, false, func(ctx context.Context) (*floorStream, error) {
			s, err := open(ctx)
			if err != nil {
				return nil, err
			}
			return &floorStream{s, bufio.NewReaderSize(s, floorReadBuffer)}, nil
		})
	})
	return p
}

func (p *floorPipe) adopt(s stream) {
	p.streams.adopt(&floorStream{s, bufio.NewReaderSize(s, floorReadBuffer)})
}

// up waits until a stream is up.
func (p *floorPipe) up(ctx context.Context) error {
	if _, ok := p.streams.wait(ctx.Done()); !ok {
		if err := ctx.Err(); err != nil {
			return err
		}
		return net.ErrClosed
	}
	return nil
}

// Send drops the packet while no stream is up.
func (p *floorPipe) Send(packet []byte) error {
	cur, closed := p.streams.peek()
	switch {
	case closed:
		return net.ErrClosed
	case cur == nil || len(packet) > maxFloorPacket:
		return nil
	}
	p.mu.Lock()
	for len(p.queued) >= maxFloorQueue && !p.closed {
		p.room.Wait()
	}
	if p.closed {
		p.mu.Unlock()
		return net.ErrClosed
	}
	p.queued = appendFloorPacket(p.queued, packet)
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
	return nil
}

// write sends each batch to whichever stream is current; a batch with no stream to take it is
// dropped like any other packet in a gap.
func (p *floorPipe) write() {
	var batch []byte
	for {
		select {
		case <-p.wake:
		case <-p.done:
			return
		}
		p.mu.Lock()
		batch, p.queued = p.queued, batch[:0]
		p.room.Broadcast()
		p.mu.Unlock()
		if cur, _ := p.streams.peek(); cur != nil {
			if _, err := cur.Write(batch); err != nil {
				p.streams.lose(cur)
			}
		}
	}
}

// Recv waits out a lost stream; only Close ends it.
func (p *floorPipe) Recv() ([]byte, error) {
	for {
		cur, ok := p.streams.wait(nil)
		if !ok {
			return nil, net.ErrClosed
		}
		packet, err := readFloorPacket(cur.r, p.recvBuf[:])
		if err == nil {
			return packet, nil
		}
		p.streams.lose(cur)
	}
}

func (p *floorPipe) Close() error {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.done)
		p.room.Broadcast()
	}
	p.mu.Unlock()
	p.streams.shut(nil)
	p.stop()
	p.wg.Wait()
	return nil
}

func appendFloorPacket(b, packet []byte) []byte {
	return append(binary.BigEndian.AppendUint16(b, uint16(len(packet))), packet...)
}

// readFloorPacket reads one packet into buf, which must hold maxFloorPacket bytes.
func readFloorPacket(r io.Reader, buf []byte) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	packet := buf[:binary.BigEndian.Uint16(header[:])]
	if _, err := io.ReadFull(r, packet); err != nil {
		return nil, err
	}
	return packet, nil
}
