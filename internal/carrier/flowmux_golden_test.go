package carrier

import (
	"encoding/hex"
	"testing"
)

// TestFramesArePinned fixes the frames a Mux puts on the wire: the flow-ID
// namespaces of both roles and all three frame kinds. A difference here is a wire
// break, never a test to update.
func TestFramesArePinned(t *testing.T) {
	t.Parallel()

	dialChan, _ := newChannelPair()
	acceptChan, _ := newChannelPair()
	dialer := newFlowMux(muxConfig{Send: dialChan.send, Recv: dialChan.recv, Dialing: true})
	accepter := newFlowMux(muxConfig{Send: acceptChan.send, Recv: acceptChan.recv})
	t.Cleanup(func() {
		close(dialChan.closed)
		close(acceptChan.closed)
		_ = dialer.Close()
		_ = accepter.Close()
	})
	ctx := testCtx(t)

	first, err := dialer.OpenStream(ctx)
	if err != nil {
		t.Fatalf("dialer open: %v", err)
	}
	second, err := dialer.OpenStream(ctx)
	if err != nil {
		t.Fatalf("dialer open: %v", err)
	}
	if _, err := first.Write([]byte("hi")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := second.Write([]byte("x")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	accepted, err := accepter.OpenStream(ctx)
	if err != nil {
		t.Fatalf("accepter open: %v", err)
	}
	if _, err := accepted.Write([]byte("y")); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Neither channel has a reader, so calling handle directly is the only thing
	// that delivers the FIN, and the FIN_ACK it sends is recorded synchronously.
	accepter.handle(controlFrame(2, frameFIN))

	check := func(name string, c *channel, want ...string) {
		t.Helper()
		sent := c.messages()
		if len(sent) != len(want) {
			t.Fatalf("%s sent %d frames, want %d", name, len(sent), len(want))
		}
		for i := range want {
			if got := hex.EncodeToString(sent[i]); got != want[i] {
				t.Errorf("%s frame %d = %s, want %s", name, i, got, want[i])
			}
		}
	}
	check("dialer", dialChan, "00000000006869", "000000020078", "0000000201")
	check("accepter", acceptChan, "000000010079", "0000000202")
}
