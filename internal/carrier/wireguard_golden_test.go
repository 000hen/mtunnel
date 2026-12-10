package carrier

import "testing"

// TestTunnelParametersArePinned fixes the values both devices must share for a
// session to carry traffic; none of them is negotiated.
func TestTunnelParametersArePinned(t *testing.T) {
	t.Parallel()

	if wgMTU != 1420 {
		t.Errorf("wgMTU = %d, want 1420", wgMTU)
	}
	if wgKeepalive != 25 {
		t.Errorf("wgKeepalive = %d, want 25", wgKeepalive)
	}
	if SessionMTU > wgMTU {
		t.Errorf("SessionMTU %d exceeds the WireGuard MTU %d", SessionMTU, wgMTU)
	}
}
