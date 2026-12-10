package carrier

import (
	"crypto/tls"
	"slices"
	"testing"
)

// TestHandshakeParametersArePinned fixes what both peers must agree on for the QUIC
// handshake to complete: the ALPN, TLS 1.3, and mutual certificate presentation.
func TestHandshakeParametersArePinned(t *testing.T) {
	t.Parallel()

	id, err := newQUICIdentity()
	if err != nil {
		t.Fatalf("newQUICIdentity: %v", err)
	}
	client, server := id.clientTLS(id.fingerprint), id.serverTLS(id.fingerprint)
	for name, cfg := range map[string]*tls.Config{"client": client, "server": server} {
		if !slices.Equal(cfg.NextProtos, []string{"mtunnel/3"}) {
			t.Errorf("%s NextProtos = %q, want [mtunnel/3]", name, cfg.NextProtos)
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
