package carrier

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"
)

func testCarriers(t *testing.T) []Carrier {
	t.Helper()
	carriers, err := All(Config{})
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	return carriers
}

// TestAllIsTheCascade pins the registry order, which is a wire contract: both sides
// walk it independently. The floor has no substrate, so it is never registered.
func TestAllIsTheCascade(t *testing.T) {
	t.Parallel()

	var got []ID
	for _, c := range testCarriers(t) {
		got = append(got, c.ID())
	}
	if want := []ID{WireGuard, QUIC}; !slices.Equal(got, want) {
		t.Fatalf("All order = %v, want %v", got, want)
	}
	if !slices.Equal(IDs(), got) {
		t.Fatalf("IDs = %v, want the order All builds: %v", IDs(), got)
	}
	if slices.Contains(got, Libp2p) {
		t.Error("the libp2p floor is registered as a carrier")
	}
}

// TestCredentialsAreFreshPerBuild pins "nothing is persisted": a restart is a new
// identity for every carrier, and no carrier advertises an empty credential, which its
// peer would refuse.
func TestCredentialsAreFreshPerBuild(t *testing.T) {
	t.Parallel()

	first, second := testCarriers(t), testCarriers(t)
	for i, c := range first {
		if len(c.Credential()) == 0 || bytes.Equal(c.Credential(), make([]byte, len(c.Credential()))) {
			t.Errorf("%s credential is empty or zero", c.ID())
		}
		if bytes.Equal(c.Credential(), second[i].Credential()) {
			t.Errorf("two builds of %s produced the same credential", c.ID())
		}
	}
}

// TestQUICCredentialIsTheCertificatePin: the QUIC peer pins whatever this carrier
// advertises, so it must be the SHA-256 of the leaf it presents.
func TestQUICCredentialIsTheCertificatePin(t *testing.T) {
	t.Parallel()

	c, err := newQUIC(Config{})
	if err != nil {
		t.Fatalf("newQUIC: %v", err)
	}
	q := c.(*quicCarrier)
	if len(q.id.cert.Certificate) != 1 {
		t.Fatalf("certificate chain has %d entries, want 1", len(q.id.cert.Certificate))
	}
	if got := sha256.Sum256(q.id.cert.Certificate[0]); !bytes.Equal(c.Credential(), got[:]) {
		t.Errorf("Credential = %x, want the leaf's SHA-256 %x", c.Credential(), got)
	}
}

// TestCarriersRefuseMalformedPeerCredential: a credential arrives from the peer, so a
// wrong length must be refused by name before any handshake is attempted.
func TestCarriersRefuseMalformedPeerCredential(t *testing.T) {
	t.Parallel()

	for _, c := range testCarriers(t) {
		for _, cred := range [][]byte{nil, make([]byte, 31), make([]byte, 33)} {
			if pipe, err := c.Serve(t.Context(), nil, cred); err == nil {
				_ = pipe.Close()
				t.Errorf("%s Serve accepted a %d-byte peer credential", c.ID(), len(cred))
			}
		}
	}
}
