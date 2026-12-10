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

func (s *floorStreamStub) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *floorStreamStub) Write(p []byte) (int, error) { return s.w.Write(p) }
func (s *floorStreamStub) Close() error                { return nil }
func (s *floorStreamStub) Reset() error                { s.resets++; return nil }

// TestFloorPipeDropsWithoutStream: across the gap between a lost stream and its replacement
// the pipe drops packets rather than failing, so the netstack above retransmits through it.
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

// TestFloorSurvivesDataStreamLoss runs the production host handlers and the client's
// floor over mocknet, with a forwarded TCP connection open across the loss of the data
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
			setSessionHandlers(ctx, hostH, testEnv(t, Options{P2P: cfg}), sessions, ep, echoService(t))
			t.Cleanup(sessions.Shutdown)

			target := hostH.ID()
			s, err := p2p.OpenSignalStream(ctx, clientH, target, p2p.NegotiateProtocolID)
			if err != nil {
				t.Fatalf("open negotiate stream: %v", err)
			}
			p, err := testEnv(t, Options{P2P: cfg}).negotiateClient(ctx, s, target.String())
			if err != nil || p.id != floor.id {
				t.Fatalf("negotiate = %q, %v; want the floor", p.id, err)
			}
			stack, err := openDataPlane(ctx, clientH, target, cfg, &p)
			if err != nil {
				t.Fatalf("open data plane: %v", err)
			}
			t.Cleanup(func() { _ = stack.Close() })
			control := newLink(s)
			gone, stopGone := peerGone(clientH.Network(), target)
			defer stopGone()
			ended := make(chan string, 1)
			go func() { ended <- control.run(ctx, gone, reopenControl(clientH, target, p2p.ControlProtocolID)) }()

			forwarder, err := ep.Listen(ctx, 0, func(ctx context.Context) (net.Conn, error) { return stack.Dial(ctx, "tcp") })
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

			hp := waitHostPeer(t, sessions, clientH)
			first := currentFloorStream(t, hp.floor)
			tc.lose(t, first.s.(network.Stream))

			echo("after")
			if currentFloorStream(t, hp.floor) == first {
				t.Error("the host still holds the lost stream")
			}
			if got := waitHostPeer(t, sessions, clientH); got != hp {
				t.Error("the loss replaced the host session")
			}
			select {
			case r := <-ended:
				t.Fatalf("client control link ended with %q across the loss", r)
			default:
			}
		})
	}
}

func currentFloorStream(t *testing.T, p *floorPipe) *floorStream {
	t.Helper()
	cur, err := p.current()
	if err != nil {
		t.Fatalf("floor pipe: %v", err)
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

// TestFloorReopenIsPaced: a host that accepts the data stream and drops it at once (shutting
// down, or no session to adopt it) must not spin the client.
func TestFloorReopenIsPaced(t *testing.T) {
	t.Parallel()

	var opens atomic.Int64
	p := newClientFloorPipe(context.Background(), func(context.Context) (dataStream, error) {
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
	time.Sleep(2 * reopenInterval)
	_ = p.Close()

	if n := opens.Load(); n > 3 {
		t.Fatalf("opened %d data streams in %v, want one per reopenInterval", n, 2*reopenInterval)
	}
}
