package endpoint

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		value   string
		want    Network
		wantErr bool
	}{
		{value: "tcp", want: TCP},
		{value: "udp", want: UDP},
		// Rejected rather than folded: the value travels in the token and is passed
		// straight to net.Dial.
		{value: "TCP", wantErr: true},
		{value: "", wantErr: true},
		{value: " tcp", wantErr: true},
		{value: "unix", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			t.Parallel()

			got, err := Parse(tt.value)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("Parse(%q) = %v, want an error", tt.value, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse(%q): %v", tt.value, err)
			}
			if got.Network() != tt.want {
				t.Errorf("Parse(%q).Network() = %q, want %q", tt.value, got.Network(), tt.want)
			}
		})
	}
}

func TestListenerPortResolvesZero(t *testing.T) {
	t.Parallel()

	for _, network := range []Network{TCP, UDP} {
		ep, err := Parse(string(network))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		ln, err := ep.Listen(t.Context(), 0, nil)
		if err != nil {
			t.Fatalf("%s Listen: %v", network, err)
		}
		if ln.Port() == 0 {
			t.Errorf("%s Port() = 0 after listening on port 0", network)
		}
		_ = ln.Close()
	}
}

func TestServeDialsLocalService(t *testing.T) {
	t.Parallel()

	for _, network := range []Network{TCP, UDP} {
		t.Run(string(network), func(t *testing.T) {
			t.Parallel()

			port := startEcho(t, network)
			ep, err := Parse(string(network))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			tunnelEnd, appEnd := net.Pipe()
			_ = appEnd.SetDeadline(time.Now().Add(10 * time.Second))
			done := make(chan struct{})
			go func() {
				defer close(done)
				ep.Serve(t.Context(), tunnelEnd, port)
			}()

			// net.Pipe matches each Write to a Read, so it keeps datagram boundaries as a
			// virtual UDP conn does.
			payload := []byte("ping")
			if _, err := appEnd.Write(payload); err != nil {
				t.Fatalf("write: %v", err)
			}
			got := make([]byte, maxDatagramSize)
			n, err := io.ReadAtLeast(appEnd, got, len(payload))
			if err != nil || string(got[:n]) != "ping" {
				t.Fatalf("echo = %q, %v", got[:n], err)
			}
			_ = appEnd.Close()
			<-done
		})
	}
}

func startEcho(t *testing.T, network Network) int {
	t.Helper()

	if network == UDP {
		// Unspecified, not localhost: Serve dials "localhost", which may resolve to
		// either loopback family, and UDP gives no connection error to fall back on.
		pc, err := net.ListenPacket("udp", ":0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, maxDatagramSize)
			for {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(buf[:n], addr)
			}
		}()
		return pc.LocalAddr().(*net.UDPAddr).Port
	}
	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	dialed, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	t.Cleanup(func() { _ = dialed.Close(); _ = accepted.Close() })
	return dialed.(*net.TCPConn), accepted.(*net.TCPConn)
}

// TestPipeAbortsOnCancelAfterHalfClose: once one side half-closed, the other direction blocks
// reading a local conn that only closing releases, so session teardown must close it.
func TestPipeAbortsOnCancelAfterHalfClose(t *testing.T) {
	t.Parallel()
	virtual, peer := tcpPair(t)
	local, _ := tcpPair(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		pipe(ctx, virtual, local, copyAndCloseWrite)
		close(done)
	}()

	if err := peer.CloseWrite(); err != nil {
		t.Fatalf("half-close: %v", err)
	}
	select {
	case <-done:
		t.Fatal("pipe returned while the local side was still open")
	case <-time.After(100 * time.Millisecond):
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("pipe kept blocking after its context was cancelled")
	}
}
