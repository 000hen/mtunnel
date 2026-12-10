package carrier

import "testing"

// TestTunnelParametersArePinned fixes the values both devices must share for a
// session to carry traffic; none of them is negotiated.
func TestTunnelParametersArePinned(t *testing.T) {
	t.Parallel()

	if wgHostAddr.String() != "10.64.0.1" || wgClientAddr.String() != "10.64.0.2" {
		t.Errorf("addresses = %s/%s, want 10.64.0.1/10.64.0.2", wgHostAddr, wgClientAddr)
	}
	if wgPort != 51820 {
		t.Errorf("wgPort = %d, want 51820", wgPort)
	}
	if wgMTU != 1420 {
		t.Errorf("wgMTU = %d, want 1420", wgMTU)
	}
	if wgKeepalive != 25 {
		t.Errorf("wgKeepalive = %d, want 25", wgKeepalive)
	}
}
