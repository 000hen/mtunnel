package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/p2p"

	"github.com/libp2p/go-libp2p/core/network"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
)

// floorStreamStub is a data stream whose reads come from a buffer and whose writes are recorded.
type floorStreamStub struct {
	r      io.Reader
	w      bytes.Buffer
	resets int
}

func (s *floorStreamStub) Read(p []byte) (int, error)       { return s.r.Read(p) }
func (s *floorStreamStub) Write(p []byte) (int, error)      { return s.w.Write(p) }
func (s *floorStreamStub) Close() error                     { return nil }
func (s *floorStreamStub) Reset() error                     { s.resets++; return nil }
func (s *floorStreamStub) SetWriteDeadline(time.Time) error { return nil }

// TestFloorPipeDropsWithoutStream: across the gap between a lost stream and its replacement
// the pipe drops packets rather than failing, so QUIC above retransmits through it.
func TestFloorPipeDropsWithoutStream(t *testing.T) {
	t.Parallel()
	p := newFloorPipe()
	defer p.Close()

	if err := p.Send([]byte("dropped")); err != nil {
		t.Fatalf("Send with no stream = %v, want a silent drop", err)
	}
	stub := &floorStreamStub{r: bytes.NewReader(appendFloorPacket(nil, []byte("in")))}
	p.adopt(stub)
	if err := p.Send([]byte("out")); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if got := stub.w.Bytes(); !bytes.Equal(got, appendFloorPacket(nil, []byte("out"))) {
		t.Fatalf("stream received %x, want one framed packet", got)
	}
	packet, err := p.Recv()
	if err != nil || string(packet) != "in" {
		t.Fatalf("Recv = %q, %v", packet, err)
	}

	// The stub is now at EOF: Recv must retire it and wait, not fail.
	recvd := make(chan error, 1)
	go func() {
		_, err := p.Recv()
		recvd <- err
	}()
	select {
	case err := <-recvd:
		t.Fatalf("Recv returned %v when its stream ended; want it to wait for a replacement", err)
	case <-time.After(100 * time.Millisecond):
	}
	_ = p.Close()
	select {
	case err := <-recvd:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Recv after Close = %v, want net.ErrClosed", err)
		}
	case <-time.After(linkTestTimeout):
		t.Fatal("Recv never returned after Close")
	}
	if stub.resets == 0 {
		t.Error("the ended stream was never reset")
	}
}

// TestFloorPipeUp: the client dials the floor only once a stream is up.
func TestFloorPipeUp(t *testing.T) {
	t.Parallel()

	t.Run("waits for the first stream", func(t *testing.T) {
		t.Parallel()
		p := newFloorPipe()
		defer p.Close()
		up := make(chan error, 1)
		go func() { up <- p.up(context.Background()) }()
		select {
		case err := <-up:
			t.Fatalf("up returned %v with no stream", err)
		case <-time.After(50 * time.Millisecond):
		}
		p.adopt(&floorStreamStub{r: bytes.NewReader(nil)})
		select {
		case err := <-up:
			if err != nil {
				t.Fatalf("up = %v once a stream was adopted", err)
			}
		case <-time.After(linkTestTimeout):
			t.Fatal("up never saw the adopted stream")
		}
	})
	t.Run("gives up with its context", func(t *testing.T) {
		t.Parallel()
		p := newFloorPipe()
		defer p.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		if err := p.up(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("up = %v, want context.DeadlineExceeded", err)
		}
	})
	t.Run("ends when closed", func(t *testing.T) {
		t.Parallel()
		p := newFloorPipe()
		_ = p.Close()
		if err := p.up(context.Background()); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("up = %v, want net.ErrClosed", err)
		}
	})
}

// TestFloorSurvivesDataStreamLoss runs the production host handlers and the client's
// floor, with its QUIC session, over mocknet, with a forwarded TCP connection open across the loss of the data
// stream. Both ways it is lost in the field are covered: a reset, and the connection
// carrying it closing while another remains, which is what a relay-to-direct migration
// looks like. The session and the TCP connection must both survive.
func TestFloorSurvivesDataStreamLoss(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("mocknet integration")
	}

	for _, tc := range []struct {
		name string
		lose func(t *testing.T, s network.Stream)
	}{
		{"reset", func(t *testing.T, s network.Stream) { _ = s.Reset() }},
		{"migration", func(t *testing.T, s network.Stream) {
			if err := s.Conn().Close(); err != nil {
				t.Fatalf("close the data stream's connection: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mn := mocknet.New()
			t.Cleanup(func() { _ = mn.Close() })
			clientH, hostH := doublyConnectedPair(t, mn)
			ctx, cancel := context.WithTimeout(context.Background(), 4*linkTestTimeout)
			defer cancel()

			cfg := p2p.Config{TunnelMode: p2p.TunnelLibp2p, ConnectionMode: p2p.ConnectionDirectFirst}
			ep, err := endpoint.Parse("tcp")
			if err != nil {
				t.Fatalf("endpoint: %v", err)
			}
			sessions := NewSessionManager(hostH.Network(), NewEmitter(io.Discard))
			setSessionHandlers(ctx, hostH, testNegotiator(t, Options{P2P: cfg}), sessions, ep, echoService(t))
			t.Cleanup(sessions.Shutdown)

			target := hostH.ID()
			s, err := p2p.OpenSignalStream(ctx, clientH, target, p2p.NegotiateProtocolID)
			if err != nil {
				t.Fatalf("open negotiate stream: %v", err)
			}
			path, plane, err := testNegotiator(t, Options{P2P: cfg}).negotiateClient(ctx, s, target.String(), func() *floorPipe {
				return newClientFloor(ctx, clientH, target, cfg)
			})
			if err != nil || path != PathLibp2p {
				t.Fatalf("negotiate = %q, %v; want the floor", path, err)
			}
			t.Cleanup(func() { _ = plane.Close() })
			control, ended := clientLink(ctx, clientH, target, s)
			defer control.close()

			forwarder, err := ep.Listen(ctx, 0, func(ctx context.Context) (net.Conn, error) { return plane.Dial(ctx, endpoint.TCP) })
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			t.Cleanup(func() { _ = forwarder.Close() })
			go forwarder.Serve()

			app, err := net.Dial("tcp", forwarder.Addr.String())
			if err != nil {
				t.Fatalf("dial forwarder: %v", err)
			}
			defer app.Close()
			_ = app.SetDeadline(time.Now().Add(4 * linkTestTimeout))
			echo := func(payload string) {
				t.Helper()
				if _, err := app.Write([]byte(payload)); err != nil {
					t.Fatalf("write %q: %v", payload, err)
				}
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(app, got); err != nil || string(got) != payload {
					t.Fatalf("echo = %q, %v; want %q", got, err, payload)
				}
			}
			echo("before")

			sess := waitSession(t, sessions, clientH)
			first := currentFloorStream(t, sess.floor)
			tc.lose(t, first.stream.(network.Stream))

			echo("after")
			if currentFloorStream(t, sess.floor) == first {
				t.Error("the host still holds the lost stream")
			}
			if got := waitSession(t, sessions, clientH); got != sess {
				t.Error("the loss replaced the host session")
			}
			select {
			case r := <-ended:
				t.Fatalf("client control link ended (bye=%v) across the loss", r)
			default:
			}
		})
	}
}

func currentFloorStream(t *testing.T, p *floorPipe) *floorStream {
	t.Helper()
	cur, ok := p.streams.wait()
	if !ok {
		t.Fatal("floor pipe closed")
	}
	return cur
}

// echoService is a local TCP echo server standing in for the forwarded service.
func echoService(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// TestReopenIsPaced: a host that accepts a stream and drops it at once (shutting down, or no
// session to adopt it) must not spin the client. The floor opens its first stream at once; the
// control link never reopens straight after a loss, which a relay-to-direct migration relies on.
func TestReopenIsPaced(t *testing.T) {
	t.Parallel()

	t.Run("floor", func(t *testing.T) {
		t.Parallel()
		var opens atomic.Int64
		p := newClientFloorPipe(context.Background(), func(context.Context) (stream, error) {
			opens.Add(1)
			return &floorStreamStub{r: bytes.NewReader(nil)}, nil
		})
		go func() {
			for {
				if _, err := p.Recv(); err != nil {
					return
				}
			}
		}()
		time.Sleep(reopenInterval / 2)
		if opens.Load() == 0 {
			t.Error("the floor's first open waited")
		}
		time.Sleep(2*reopenInterval - reopenInterval/2)
		_ = p.Close()

		if n := opens.Load(); n > 3 {
			t.Fatalf("opened %d data streams in %v, want one per reopenInterval", n, 2*reopenInterval)
		}
	})

	t.Run("floor after a quiet period", func(t *testing.T) {
		t.Parallel()
		pr, pw := io.Pipe()
		opened := make(chan time.Time, 8)
		p := newClientFloorPipe(context.Background(), func(context.Context) (stream, error) {
			opened <- time.Now()
			if len(opened) == 1 {
				return &floorStreamStub{r: pr}, nil
			}
			return &floorStreamStub{r: bytes.NewReader(nil)}, nil
		})
		defer p.Close()
		go func() {
			for {
				if _, err := p.Recv(); err != nil {
					return
				}
			}
		}()
		<-opened
		time.Sleep(reopenInterval * 3 / 2)
		lost := time.Now()
		_ = pw.Close()

		select {
		case at := <-opened:
			if waited := at.Sub(lost); waited > reopenInterval/2 {
				t.Fatalf("reopened %v after a loss long past the last open, want at once", waited)
			}
		case <-time.After(linkTestTimeout):
			t.Fatal("the floor never reopened")
		}
	})

	t.Run("link", func(t *testing.T) {
		t.Parallel()
		local, remote := streamPair(t)
		l := newLink(local)
		defer l.close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		opened := make(chan time.Time, 8)
		go keepOpen(ctx, l.slot, true, func(context.Context) (stream, error) {
			opened <- time.Now()
			return nopStream{}, nil
		})
		go l.run()
		lost := time.Now()
		_ = remote.Close()

		select {
		case at := <-opened:
			if waited := at.Sub(lost); waited < reopenInterval*9/10 {
				t.Fatalf("reopened %v after the loss, want at least %v", waited, reopenInterval)
			}
		case <-time.After(linkTestTimeout):
			t.Fatal("the link never reopened")
		}
		// nopStream reads EOF at once, so every reopen is lost again straight away.
		time.Sleep(2 * reopenInterval)
		if n := len(opened); n > 3 {
			t.Fatalf("reopened %d more times in %v, want one per reopenInterval", n, 2*reopenInterval)
		}
	})
}
