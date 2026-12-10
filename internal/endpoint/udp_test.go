package endpoint

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

func TestDatagramRoundTrip(t *testing.T) {
	cases := map[string][]byte{
		"empty":    {},
		"small":    []byte("hello udp"),
		"max size": bytes.Repeat([]byte{0xAB}, maxDatagramSize),
	}

	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := writeDatagram(&buf, payload); err != nil {
				t.Fatalf("writeDatagram: %v", err)
			}

			out := make([]byte, maxDatagramSize)
			n, err := readDatagram(&buf, out)
			if err != nil {
				t.Fatalf("readDatagram: %v", err)
			}
			if !bytes.Equal(out[:n], payload) {
				t.Fatalf("round trip mismatch: got %d bytes, want %d", n, len(payload))
			}
			if buf.Len() != 0 {
				t.Fatalf("expected stream fully consumed, %d bytes left", buf.Len())
			}
		})
	}
}

func TestDatagramFramingPreservesBoundaries(t *testing.T) {
	payloads := [][]byte{[]byte("first"), {}, []byte("third datagram"), {0x00, 0x01, 0x02}}

	var buf bytes.Buffer
	for _, p := range payloads {
		if err := writeDatagram(&buf, p); err != nil {
			t.Fatalf("writeDatagram: %v", err)
		}
	}

	out := make([]byte, maxDatagramSize)
	for i, want := range payloads {
		n, err := readDatagram(&buf, out)
		if err != nil {
			t.Fatalf("readDatagram #%d: %v", i, err)
		}
		if !bytes.Equal(out[:n], want) {
			t.Fatalf("datagram #%d mismatch: got %q, want %q", i, out[:n], want)
		}
	}
}

func TestWriteDatagramTooLarge(t *testing.T) {
	var buf bytes.Buffer
	if err := writeDatagram(&buf, make([]byte, maxDatagramSize+1)); err == nil {
		t.Fatal("expected error for oversized datagram, got nil")
	}
	if buf.Len() != 0 {
		t.Fatalf("expected nothing written on error, got %d bytes", buf.Len())
	}
}

func TestReadDatagramShortBuffer(t *testing.T) {
	var buf bytes.Buffer
	if err := writeDatagram(&buf, []byte("0123456789")); err != nil {
		t.Fatalf("writeDatagram: %v", err)
	}

	if _, err := readDatagram(&buf, make([]byte, 5)); err == nil {
		t.Fatal("expected error reading into undersized buffer, got nil")
	}
}

func TestReadDatagramTruncatedStream(t *testing.T) {
	// A 2-byte header announcing 10 bytes, but only 3 bytes of payload follow.
	truncated := []byte{0x00, 0x0A, 0x01, 0x02, 0x03}

	_, err := readDatagram(bytes.NewReader(truncated), make([]byte, maxDatagramSize))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF, got %v", err)
	}
}

type fakeStream struct {
	once   sync.Once
	done   chan struct{}
	resets atomic.Int32
}

func newFakeStream() *fakeStream { return &fakeStream{done: make(chan struct{})} }

func (s *fakeStream) Read([]byte) (int, error)    { <-s.done; return 0, io.EOF }
func (s *fakeStream) Write(p []byte) (int, error) { return len(p), nil }
func (s *fakeStream) Close() error                { s.once.Do(func() { close(s.done) }); return nil }
func (s *fakeStream) Reset() error                { s.resets.Add(1); return s.Close() }

type fakeOpener struct{ streams chan *fakeStream }

func (o fakeOpener) OpenStream(context.Context) (Stream, error) {
	s := newFakeStream()
	o.streams <- s
	return s, nil
}

// TestFlowRemoveChecksIdentity is the ABA hazard: a reaped flow's reverse pump
// removes it late, after a new flow was registered under the same source address.
// Keyed on the address alone, that stale remove would kill the live replacement.
func TestFlowRemoveChecksIdentity(t *testing.T) {
	t.Parallel()

	opener := fakeOpener{streams: make(chan *fakeStream, 2)}
	table := newFlowTable(opener, nil)
	t.Cleanup(table.closeAll)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000}
	ctx := context.Background()

	stale, err := table.get(ctx, addr)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	stale.lastActivity.Store(0)
	table.removeIdle()

	live, err := table.get(ctx, addr)
	if err != nil {
		t.Fatalf("get after reap: %v", err)
	}
	<-opener.streams
	liveStream := <-opener.streams
	t.Cleanup(func() { _ = liveStream.Close() })
	if live == stale {
		t.Fatal("reaped flow was handed out again")
	}

	table.remove(stale)

	table.mu.Lock()
	registered := table.flows[addr.String()]
	table.mu.Unlock()
	if registered != live {
		t.Fatal("stale remove evicted the live flow")
	}
	if liveStream.resets.Load() != 0 {
		t.Fatal("stale remove reset the live flow's stream")
	}
}

// TestDatagramFrameIsPinned fixes the UDP framing: a 2-byte big-endian length
// prefix and the payload, written as one call.
func TestDatagramFrameIsPinned(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	if err := writeDatagram(&buf, []byte("hello")); err != nil {
		t.Fatalf("writeDatagram: %v", err)
	}
	if got, want := hex.EncodeToString(buf.Bytes()), "000568656c6c6f"; got != want {
		t.Fatalf("frame = %s, want %s", got, want)
	}
}
