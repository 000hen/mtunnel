package tunnel

import (
	"context"
	"encoding/hex"
	"io"
	"testing"
	"time"
)

// A Send error would end the QUIC connection; a drop is only retransmitted.
func TestFloorPipeDropsPacketsWithoutStream(t *testing.T) {
	t.Parallel()
	p := newFloorPipe()
	defer p.Close()
	if err := p.Send([]byte("dropped")); err != nil {
		t.Fatalf("Send with no stream = %v, want a silent drop", err)
	}
	local, remote := connPair(t)
	p.adopt(testStream{local})
	if err := p.Send([]byte("hello")); err != nil {
		t.Fatalf("Send: %v", err)
	}
	frame := make([]byte, 7)
	_ = remote.SetReadDeadline(time.Now().Add(testTimeout))
	if _, err := io.ReadFull(remote, frame); err != nil || hex.EncodeToString(frame) != "000568656c6c6f" {
		t.Fatalf("stream carried %x, %v; want only the packet sent once it was up", frame, err)
	}
	if _, err := remote.Write(frame); err != nil {
		t.Fatalf("write: %v", err)
	}
	if packet, err := p.Recv(); err != nil || string(packet) != "hello" {
		t.Fatalf("Recv = %q, %v; want hello", packet, err)
	}
}

type eofStream struct{}

func (eofStream) Read([]byte) (int, error)         { return 0, io.EOF }
func (eofStream) Write(p []byte) (int, error)      { return len(p), nil }
func (eofStream) Close() error                     { return nil }
func (eofStream) Reset() error                     { return nil }
func (eofStream) SetWriteDeadline(time.Time) error { return nil }

// A peer that accepts streams and drops them at once must not spin the client.
func TestReopenIsPaced(t *testing.T) {
	t.Parallel()
	t.Run("floor", func(t *testing.T) {
		t.Parallel()
		opened := make(chan time.Time, 16)
		start := time.Now()
		p := newClientFloorPipe(context.Background(), func(context.Context) (stream, error) {
			opened <- time.Now()
			return eofStream{}, nil
		})
		go func() {
			for {
				if _, err := p.Recv(); err != nil {
					return
				}
			}
		}()
		time.Sleep(2 * reopenInterval)
		_ = p.Close()
		assertPaced(t, opened, start, 0)
	})
	t.Run("control link", func(t *testing.T) {
		t.Parallel()
		local, remote := connPair(t)
		l := newLink(testStream{local})
		defer l.close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		opened := make(chan time.Time, 16)
		go keepOpen(ctx, l.slot, true, func(context.Context) (stream, error) {
			opened <- time.Now()
			return eofStream{}, nil
		})
		go l.run()
		start := time.Now()
		_ = remote.Close()
		time.Sleep(2*reopenInterval + reopenInterval/2)
		cancel()
		assertPaced(t, opened, start, reopenInterval)
	})
}

func assertPaced(t *testing.T, opened <-chan time.Time, start time.Time, first time.Duration) {
	t.Helper()
	if len(opened) == 0 {
		t.Fatal("never reopened")
	}
	prev, lo, hi := start, first*9/10, first+reopenInterval/2
	for i := 1; len(opened) > 0; i++ {
		at := <-opened
		if gap := at.Sub(prev); gap < lo || gap > hi {
			t.Errorf("open %d came %v after the previous, want %v to %v", i, gap, lo, hi)
		}
		prev, lo, hi = at, reopenInterval*9/10, time.Hour
	}
}
