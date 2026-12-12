package tunnel

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
)

const maxFloorPacket = 1<<16 - 1

type floorStream struct {
	stream
	r *bufio.Reader
}

// floorPipe is the libp2p floor, a quicnet.Pipe: packets framed with a u16 length on one data
// stream. Packets sent while the stream is being replaced are dropped for QUIC to retransmit.
type floorPipe struct {
	streams *slot[*floorStream]
	stop    context.CancelFunc
	wg      sync.WaitGroup
}

func newFloorPipe() *floorPipe {
	return &floorPipe{streams: newSlot(nil, func(fs *floorStream) { _ = fs.Reset() }), stop: func() {}}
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
			return &floorStream{s, bufio.NewReader(s)}, nil
		})
	})
	return p
}

func (p *floorPipe) adopt(s stream) { p.streams.adopt(&floorStream{s, bufio.NewReader(s)}) }

// up waits until a stream is up.
func (p *floorPipe) up(ctx context.Context) error {
	sl := p.streams
	for {
		sl.mu.Lock()
		cur, closed, changed := sl.cur, sl.closed, sl.changed
		sl.mu.Unlock()
		switch {
		case closed:
			return net.ErrClosed
		case cur != nil:
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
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
	if _, err := cur.Write(appendFloorPacket(nil, packet)); err != nil {
		p.streams.lose(cur)
	}
	return nil
}

// Recv waits out a lost stream; only Close ends it.
func (p *floorPipe) Recv() ([]byte, error) {
	for {
		cur, ok := p.streams.wait()
		if !ok {
			return nil, net.ErrClosed
		}
		packet, err := readFloorPacket(cur.r)
		if err == nil {
			return packet, nil
		}
		p.streams.lose(cur)
	}
}

func (p *floorPipe) Close() error {
	p.streams.shut(nil)
	p.stop()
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
