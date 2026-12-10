package carrier

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"slices"
	"testing"
)

// TestFragmentHeadersArePinned fixes the datagram fragment layout: a 2500-byte
// message is three fragments of at most 1000 payload bytes behind a 16-byte header.
func TestFragmentHeadersArePinned(t *testing.T) {
	t.Parallel()

	var sent [][]byte
	codec := newDatagramCodec(func(b []byte) error {
		sent = append(sent, bytes.Clone(b))
		return nil
	}, nil)
	message := make([]byte, 2500)
	for i := range message {
		message[i] = byte(i)
	}
	if err := codec.Send(message); err != nil {
		t.Fatalf("Send: %v", err)
	}

	want := []struct {
		header  string
		payload int
	}{
		{header: "4d5401000000000100000003000009c4", payload: 1000},
		{header: "4d5401000000000100010003000009c4", payload: 1000},
		{header: "4d5401000000000100020003000009c4", payload: 500},
	}
	if len(sent) != len(want) {
		t.Fatalf("sent %d fragments, want %d", len(sent), len(want))
	}
	for i, w := range want {
		if got := hex.EncodeToString(sent[i][:datagramHeaderSize]); got != w.header {
			t.Errorf("fragment %d header = %s, want %s", i, got, w.header)
		}
		if got := len(sent[i]) - datagramHeaderSize; got != w.payload {
			t.Errorf("fragment %d payload = %d bytes, want %d", i, got, w.payload)
		}
	}
	if got := slices.Concat(sent[0][16:], sent[1][16:], sent[2][16:]); !bytes.Equal(got, message) {
		t.Error("fragment payloads do not concatenate to the message")
	}
}

// TestHandshakeParametersArePinned fixes what both peers must agree on for the QUIC
// handshake to complete: the ALPN, TLS 1.3, and mutual certificate presentation.
func TestHandshakeParametersArePinned(t *testing.T) {
	t.Parallel()

	id, err := NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	client, server := id.clientTLS(id.Fingerprint), id.serverTLS(id.Fingerprint)
	for name, cfg := range map[string]*tls.Config{"client": client, "server": server} {
		if !slices.Equal(cfg.NextProtos, []string{"mtunnel/2"}) {
			t.Errorf("%s NextProtos = %q, want [mtunnel/2]", name, cfg.NextProtos)
		}
		if cfg.MinVersion != tls.VersionTLS13 {
			t.Errorf("%s MinVersion = %#x, want TLS 1.3", name, cfg.MinVersion)
		}
		if cfg.VerifyPeerCertificate == nil {
			t.Errorf("%s has no pinning callback", name)
		}
	}
	if server.ClientAuth != tls.RequireAnyClientCert {
		t.Errorf("server ClientAuth = %v, want RequireAnyClientCert", server.ClientAuth)
	}
}
