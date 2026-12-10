package carrier

import (
	"crypto/sha256"
	"slices"
	"testing"
)

func testIdentity(t *testing.T) Identity {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	return id
}

// TestAllIsTheCascade pins the registry order, which is a wire contract: both sides
// walk it independently. The floor has no substrate, so it is never registered.
func TestAllIsTheCascade(t *testing.T) {
	t.Parallel()

	var got []ID
	for _, c := range All(testIdentity(t), Config{}) {
		got = append(got, c.ID())
	}
	if want := []ID{WireGuard, QUIC}; !slices.Equal(got, want) {
		t.Fatalf("All order = %v, want %v", got, want)
	}
	seen := map[ID]bool{}
	for _, id := range got {
		if seen[id] {
			t.Errorf("%q registered twice", id)
		}
		seen[id] = true
	}
	if seen[Libp2p] {
		t.Error("the libp2p floor is registered as a carrier")
	}
}

// TestIdentityIsComplete guards the failure a missing credential causes: a carrier
// built over a zero key negotiates and then never completes its handshake.
func TestIdentityIsComplete(t *testing.T) {
	t.Parallel()

	id := testIdentity(t)
	if id.WireGuardPrivate == ([32]byte{}) || id.WireGuardPublic == ([32]byte{}) {
		t.Error("WireGuard keypair has a zero half")
	}
	if len(id.cert.Certificate) != 1 {
		t.Fatalf("QUIC certificate chain has %d entries, want 1", len(id.cert.Certificate))
	}
	if got := sha256.Sum256(id.cert.Certificate[0]); got != id.Fingerprint {
		t.Errorf("Fingerprint = %x, want the leaf's SHA-256 %x", id.Fingerprint, got)
	}
}

// TestIdentityIsFreshPerCall pins "nothing is persisted": a restart is a new
// identity on every axis.
func TestIdentityIsFreshPerCall(t *testing.T) {
	t.Parallel()

	first, second := testIdentity(t), testIdentity(t)
	if first.WireGuardPublic == second.WireGuardPublic {
		t.Error("two NewIdentity calls produced the same WireGuard key")
	}
	if first.Fingerprint == second.Fingerprint {
		t.Error("two NewIdentity calls produced the same QUIC certificate")
	}
}
