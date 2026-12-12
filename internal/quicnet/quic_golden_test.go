package quicnet

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"mtunnel-libp2p/internal/endpoint"
)

// TestTLSParametersArePinned fixes what both peers must agree on for the handshake to complete,
// and the key exchange the data plane's post-quantum protection rests on.
func TestTLSParametersArePinned(t *testing.T) {
	t.Parallel()
	id, peer := newTestIdentity(t), newTestIdentity(t)
	for _, tc := range []struct {
		name       string
		host       bool
		clientAuth tls.ClientAuthType
	}{
		{"client", false, tls.NoClientCert},
		{"host", true, tls.RequireAnyClientCert},
	} {
		cfg := id.tlsConfig(peer.Fingerprint, tc.host)
		if !slices.Equal(cfg.NextProtos, []string{"mtunnel/4"}) {
			t.Errorf("%s NextProtos = %q, want [mtunnel/4]", tc.name, cfg.NextProtos)
		}
		if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
			t.Errorf("%s versions = %#x..%#x, want TLS 1.3 only", tc.name, cfg.MinVersion, cfg.MaxVersion)
		}
		if !slices.Equal(cfg.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) {
			t.Errorf("%s CurvePreferences = %v, want exactly [X25519MLKEM768]", tc.name, cfg.CurvePreferences)
		}
		if cfg.ClientAuth != tc.clientAuth {
			t.Errorf("%s ClientAuth = %v, want %v", tc.name, cfg.ClientAuth, tc.clientAuth)
		}
		if len(cfg.Certificates) != 1 || sha256.Sum256(cfg.Certificates[0].Certificate[0]) != id.Fingerprint {
			t.Errorf("%s does not present the identity's certificate", tc.name)
		}
		// InsecureSkipVerify is safe only while the pin replaces the chain check.
		if !cfg.InsecureSkipVerify || cfg.VerifyPeerCertificate == nil {
			t.Fatalf("%s: InsecureSkipVerify = %v with pin %v", tc.name, cfg.InsecureSkipVerify, cfg.VerifyPeerCertificate != nil)
		}
		if err := cfg.VerifyPeerCertificate([][]byte{peer.cert.Certificate[0]}, nil); err != nil {
			t.Errorf("%s pin rejected the pinned certificate: %v", tc.name, err)
		}
		if err := cfg.VerifyPeerCertificate([][]byte{id.cert.Certificate[0]}, nil); err == nil {
			t.Errorf("%s pin accepted an unpinned certificate", tc.name)
		}
		if err := cfg.VerifyPeerCertificate(nil, nil); err == nil {
			t.Errorf("%s pin accepted no certificate", tc.name)
		}
	}
}

func TestQUICParametersArePinned(t *testing.T) {
	t.Parallel()
	cfg := Config{PacketSize: 1452, HandshakeTimeout: 3 * time.Second}
	for _, tc := range []struct {
		name string
		host bool
		want quic.Config
	}{
		{"client", false, quic.Config{
			HandshakeIdleTimeout:    3 * time.Second,
			MaxIdleTimeout:          60 * time.Second,
			KeepAlivePeriod:         15 * time.Second,
			MaxIncomingStreams:      -1,
			MaxIncomingUniStreams:   -1,
			InitialPacketSize:       1452,
			DisablePathMTUDiscovery: true,
			EnableDatagrams:         true,
		}},
		{"host", true, quic.Config{
			HandshakeIdleTimeout:    3 * time.Second,
			MaxIdleTimeout:          60 * time.Second,
			KeepAlivePeriod:         15 * time.Second,
			MaxIncomingStreams:      1024,
			MaxIncomingUniStreams:   -1,
			InitialPacketSize:       1452,
			DisablePathMTUDiscovery: true,
			EnableDatagrams:         true,
		}},
	} {
		if got := quicConfig(cfg, tc.host); !reflect.DeepEqual(*got, tc.want) {
			t.Errorf("%s quic.Config = %+v, want %+v", tc.name, *got, tc.want)
		}
	}
}

// A client's TCP stream starts with the open marker, before any of the conn's own bytes.
func TestStreamOpenMarkerIsPinned(t *testing.T) {
	t.Parallel()
	clientPipe, hostPipe := memPipePair(linkOpts{})
	// A UDP host never accepts streams itself, which leaves the raw stream to the test.
	client, host := sessionPair(t, clientPipe, hostPipe, endpoint.UDP, 1280)

	c := dialTCP(t, client)
	if _, err := c.Write([]byte("hi")); err != nil {
		t.Fatalf("write: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	s, err := host.conn.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("AcceptStream: %v", err)
	}
	got := make([]byte, 3)
	if _, err := io.ReadFull(s, got); err != nil {
		t.Fatalf("read raw stream: %v", err)
	}
	if want := []byte{0x00, 'h', 'i'}; !slices.Equal(got, want) {
		t.Fatalf("raw stream = %x, want %x", got, want)
	}
}
