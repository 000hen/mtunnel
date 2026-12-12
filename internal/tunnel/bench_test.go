package tunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/quicnet"
)

// Benchmarks compare the paths a session can settle on, measured through the session's QUIC
// connection as an application sees it. Every path runs over loopback: the punched path over a
// UDP pair, the floor's framing over a TCP pair standing in for its libp2p stream. Loopback has
// no loss or latency, so these rank per-packet overhead, not field performance.

var benchPaths = []Path{PathPunch, PathLibp2p}

// benchSession brings up both ends of a session on path, with the packet size production uses
// there, and closes them when the benchmark ends.
func benchSession(b *testing.B, path Path, network endpoint.Network) (*quicnet.Client, *quicnet.Host) {
	b.Helper()
	var clientPipe, hostPipe quicnet.Pipe
	var size uint16
	switch path {
	case PathPunch:
		clientConn, hostConn := udpPair(b)
		clientPipe, hostPipe, size = quicnet.ConnPipe(clientConn), quicnet.ConnPipe(hostConn), punchPacketSize
	case PathLibp2p:
		clientConn, hostConn := connPair(b)
		clientFloor, hostFloor := newFloorPipe(), newFloorPipe()
		clientFloor.adopt(testStream{clientConn})
		hostFloor.adopt(testStream{hostConn})
		clientPipe, hostPipe, size = clientFloor, hostFloor, floorPacketSize
	}
	client, host := testNegotiator(b, Options{}), testNegotiator(b, Options{})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	type listened struct {
		host *quicnet.Host
		err  error
	}
	listen := make(chan listened, 1)
	go func() {
		h, err := quicnet.Listen(ctx, hostPipe, network, host.quicConfig(client.identity.Fingerprint, size, 0))
		listen <- listened{h, err}
	}()
	qc, err := quicnet.Dial(ctx, clientPipe, client.quicConfig(host.identity.Fingerprint, size, 0))
	if err != nil {
		b.Fatalf("%s dial: %v", path, err)
	}
	b.Cleanup(func() { _ = qc.Close() })
	got := <-listen
	if got.err != nil {
		b.Fatalf("%s listen: %v", path, got.err)
	}
	b.Cleanup(func() { _ = got.host.Close() })
	return qc, got.host
}

// benchConn returns the client's end of one conn through the session, with the host's end
// handed to serve.
func benchConn(b *testing.B, path Path, network endpoint.Network, serve func(net.Conn)) net.Conn {
	b.Helper()
	client, host := benchSession(b, path, network)
	go func() {
		c, err := host.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		serve(c)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := client.Dial(ctx, network)
	if err != nil {
		b.Fatalf("dial %s: %v", network, err)
	}
	b.Cleanup(func() { _ = c.Close() })
	return c
}

// BenchmarkSessionTCPThroughput streams client → host over one TCP conn.
func BenchmarkSessionTCPThroughput(b *testing.B) {
	const chunk = 32 << 10
	for _, path := range benchPaths {
		b.Run(string(path), func(b *testing.B) {
			received := make(chan int64, 1)
			c := benchConn(b, path, endpoint.TCP, func(c net.Conn) {
				n, _ := io.Copy(io.Discard, c)
				received <- n
			})
			buf := make([]byte, chunk)

			b.SetBytes(chunk)
			b.ResetTimer()
			for range b.N {
				if _, err := c.Write(buf); err != nil {
					b.Fatalf("write: %v", err)
				}
			}
			_ = c.(interface{ CloseWrite() error }).CloseWrite()
			select {
			case n := <-received:
				if want := int64(b.N) * chunk; n != want {
					b.Fatalf("host received %d bytes, want %d", n, want)
				}
			case <-time.After(time.Minute):
				b.Fatal("host never drained the stream")
			}
		})
	}
}

// BenchmarkSessionTCPRoundTrip is one small request echoed back per op: the path's latency.
func BenchmarkSessionTCPRoundTrip(b *testing.B) {
	const size = 64
	for _, path := range benchPaths {
		b.Run(string(path), func(b *testing.B) {
			c := benchConn(b, path, endpoint.TCP, func(c net.Conn) { _, _ = io.Copy(c, c) })
			buf := make([]byte, size)

			b.ResetTimer()
			for range b.N {
				if _, err := c.Write(buf); err != nil {
					b.Fatalf("write: %v", err)
				}
				if _, err := io.ReadFull(c, buf); err != nil {
					b.Fatalf("read echo: %v", err)
				}
			}
		})
	}
}

// BenchmarkSessionUDPRoundTrip is one datagram echoed back per op. The sizes straddle one
// packet on each path: 1400 takes two fragments on the punched path and one on the floor.
// Loopback loses nothing, so an op that never returns is a bug, not loss.
func BenchmarkSessionUDPRoundTrip(b *testing.B) {
	for _, path := range benchPaths {
		for _, size := range []int{64, 1200, 1400, 4000} {
			b.Run(fmt.Sprintf("%s/%d", path, size), func(b *testing.B) {
				c := benchConn(b, path, endpoint.UDP, func(c net.Conn) {
					buf := make([]byte, 65535)
					for {
						n, err := c.Read(buf)
						if err != nil {
							return
						}
						if _, err := c.Write(buf[:n]); err != nil {
							return
						}
					}
				})
				out, in := make([]byte, size), make([]byte, 65535)

				b.SetBytes(int64(size))
				b.ResetTimer()
				for range b.N {
					if _, err := c.Write(out); err != nil {
						b.Fatalf("write: %v", err)
					}
					n, err := c.Read(in)
					if err != nil {
						b.Fatalf("read echo: %v", err)
					}
					if n != size {
						b.Fatalf("echo is %d bytes, want %d", n, size)
					}
				}
			})
		}
	}
}
