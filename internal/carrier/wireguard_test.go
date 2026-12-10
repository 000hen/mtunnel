package carrier

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

// ipv4Packet is the smallest packet the device forwards: it routes on the destination and
// trims to the header's total length, so both have to be real.
func ipv4Packet(payload []byte) []byte {
	p := make([]byte, 20+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8], p[9] = 64, 17
	copy(p[12:], []byte{10, 64, 0, 2})
	copy(p[16:], []byte{10, 64, 0, 1})
	copy(p[20:], payload)
	return p
}

func recvWithin(t *testing.T, p Pipe, timeout time.Duration) []byte {
	t.Helper()
	got := make(chan []byte, 1)
	go func() {
		packet, err := p.Recv()
		if err != nil {
			packet = nil
		}
		got <- packet
	}()
	select {
	case packet := <-got:
		if packet == nil {
			t.Fatal("Recv failed")
		}
		return packet
	case <-time.After(timeout):
		t.Fatal("no packet arrived")
		return nil
	}
}

// TestTunnelRoundTrip is the tier's end-to-end proof: two devices handshake over a real
// socket and carry whole IP packets both ways, which is all a session netstack asks of it.
func TestTunnelRoundTrip(t *testing.T) {
	t.Parallel()

	start := time.Now()
	client, host := pipePair(t, WireGuard)
	// Noise-IK is one round trip over loopback. If both sides initiated they would cancel each
	// other out and only wireguard-go's 5s retransmit would recover.
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("handshake took %v; a 1-RTT exchange this slow means it was retransmitted, not negotiated", elapsed)
	}

	for _, tc := range []struct {
		name     string
		from, to Pipe
		size     int
	}{
		{"client to host", client, host, 32},
		{"host to client", host, client, 32},
		{"session MTU", client, host, SessionMTU - 20},
	} {
		want := ipv4Packet(bytes.Repeat([]byte{'x'}, tc.size))
		if err := tc.from.Send(want); err != nil {
			t.Fatalf("%s: send: %v", tc.name, err)
		}
		if got := recvWithin(t, tc.to, 10*time.Second); !bytes.Equal(got, want) {
			t.Fatalf("%s: received %d bytes, want the %d-byte packet sent", tc.name, len(got), len(want))
		}
	}
}

// A peer that never answers has to surface as a bounded failure so the ladder can drop to the
// next tier, and a cancelled session must end the wait whatever the timeout.
func TestDialWaitsForHandshake(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		timeout time.Duration
		cancel  bool
		want    error
	}{
		{"timeout", 300 * time.Millisecond, false, context.DeadlineExceeded},
		{"cancelled", time.Hour, true, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := testCarriers(t, Config{HandshakeTimeout: tc.timeout})[0]
			peer := testCarriers(t, Config{})[0]
			// The peer socket exists but has no device behind it: nothing ever answers.
			substrate, _ := udpPair(t)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
				time.AfterFunc(50*time.Millisecond, cancel)
			}
			start := time.Now()
			pipe, err := c.Dial(ctx, substrate, peer.Credential())
			if pipe != nil {
				_ = pipe.Close()
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("Dial = %v, want it to wrap %v", err, tc.want)
			}
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Errorf("Dial took %v to give up", elapsed)
			}
		})
	}
}

// TestIpcConfigShape guards the lines that are easy to get wrong and fail late: set= belongs
// to the UAPI socket protocol and IpcSet rejects it, and listen_port is meaningless to a bind
// that ignores ports. It also pins the keepalive to the initiator: that line is what makes
// device.Up speak, so rendering it on both sides makes two peers coming up together collide.
func TestIpcConfigShape(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		initiate bool
		want     []string
		unwanted []string
	}{
		{name: "initiator", initiate: true, want: []string{"persistent_keepalive_interval=25\n"}},
		{name: "responder", unwanted: []string{"persistent_keepalive_interval="}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			private, peer := make([]byte, 32), make([]byte, 32)
			private[0], peer[0] = 1, 2
			got := ipcConfig(private, peer, tt.initiate)

			want := append([]string{
				"private_key=0100000000000000000000000000000000000000000000000000000000000000\n",
				"public_key=0200000000000000000000000000000000000000000000000000000000000000\n",
				"allowed_ip=0.0.0.0/0\n",
				"endpoint=",
			}, tt.want...)
			for _, line := range want {
				if !strings.Contains(got, line) {
					t.Errorf("ipcConfig missing %q; got:\n%s", line, got)
				}
			}
			for _, line := range append([]string{"set=", "listen_port="}, tt.unwanted...) {
				if strings.Contains(got, line) {
					t.Errorf("ipcConfig contains %q, which IpcSet rejects or ignores; got:\n%s", line, got)
				}
			}

			substrate, _ := udpPair(t)
			dev := device.NewDevice(newChanTUN(), &wgBind{conn: substrate}, newWGLogger(false))
			defer dev.Close()
			if err := dev.IpcSet(got); err != nil {
				t.Fatalf("IpcSet rejected the rendered config: %v", err)
			}
		})
	}
}
