package carrier

import (
	"bytes"
	"context"
	"testing"
	"time"
)

const quicTestTimeout = 20 * time.Second

// TestPipeCarriesSessionMTU is what SessionMTU rests on: with path MTU discovery off, a
// DATAGRAM frame is bounded by quic-go's initial packet size, and a packet the netstack
// emits at the session MTU must fit in one rather than fail with DatagramTooLargeError.
func TestPipeCarriesSessionMTU(t *testing.T) {
	t.Parallel()

	client, host := pipePair(t, QUIC)
	for _, tc := range []struct {
		name     string
		from, to Pipe
		size     int
	}{
		{"small client to host", client, host, 40},
		{"MTU client to host", client, host, SessionMTU},
		{"MTU host to client", host, client, SessionMTU},
	} {
		want := bytes.Repeat([]byte{byte(tc.size)}, tc.size)
		// Datagrams are unreliable even over loopback, so resend until one lands.
		got := make(chan []byte, 1)
		go func() {
			packet, _ := tc.to.Recv()
			got <- packet
		}()
		deadline := time.After(quicTestTimeout)
		ticker := time.NewTicker(100 * time.Millisecond)
	resend:
		for {
			if err := tc.from.Send(want); err != nil {
				ticker.Stop()
				t.Fatalf("%s: Send(%d bytes): %v", tc.name, tc.size, err)
			}
			select {
			case packet := <-got:
				if !bytes.Equal(packet, want) {
					t.Fatalf("%s: received %d bytes, want %d", tc.name, len(packet), len(want))
				}
				break resend
			case <-ticker.C:
			case <-deadline:
				ticker.Stop()
				t.Fatalf("%s: no datagram arrived", tc.name)
			}
		}
		ticker.Stop()
	}
}

// The pin is the QUIC tier's entire trust model, so a mismatch has to be fatal rather
// than merely logged. InsecureSkipVerify is set on both configs; if the callback were
// wrong this test is what notices that it now accepts anything.
func TestTunnelRejectsMismatchedFingerprint(t *testing.T) {
	t.Parallel()

	// A rejected handshake never completes, so the host end can only give up on its timeout.
	cfg := Config{HandshakeTimeout: 1500 * time.Millisecond}
	client, host, impostor := testCarriers(t, cfg)[1], testCarriers(t, cfg)[1], testCarriers(t, cfg)[1]
	clientSub, hostSub := udpPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), quicTestTimeout)
	defer cancel()

	accepted := make(chan error, 1)
	go func() {
		pipe, err := host.Serve(ctx, hostSub, client.Credential())
		if pipe != nil {
			_ = pipe.Close()
		}
		accepted <- err
	}()

	// The client pins a certificate the host does not hold.
	pipe, err := client.Dial(ctx, clientSub, impostor.Credential())
	if err == nil {
		_ = pipe.Close()
		t.Fatal("dial succeeded against an unpinned certificate")
	}
	if e := <-accepted; e == nil {
		t.Fatal("accept succeeded even though the client rejected the handshake")
	}
}
