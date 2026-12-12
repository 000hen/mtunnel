package p2p

import "testing"

func TestParseModes(t *testing.T) {
	t.Parallel()
	type parser func(string) (string, error)
	connection := func(v string) (string, error) { got, err := ParseConnectionMode(v); return string(got), err }
	transport := func(v string) (string, error) { got, err := ParseTransportMode(v); return string(got), err }
	dht := func(v string) (string, error) { got, err := ParseDHTMode(v); return string(got), err }
	tunnel := func(v string) (string, error) { got, err := ParseTunnelMode(v); return string(got), err }
	for _, tc := range []struct {
		parse   parser
		value   string
		want    string // empty: refused
		wantErr string // checked when set
	}{
		{parse: connection, value: "direct-only", want: "direct-only"},
		{parse: connection, value: "DIRECT-FIRST", want: "direct-first"},
		{parse: connection, value: "relay-only", want: "relay-only"},
		{parse: connection, value: "automatic", wantErr: `unsupported connection mode "automatic" (want direct-only, direct-first, or relay-only)`},
		{parse: transport, value: "default", want: "default"},
		{parse: transport, value: "quic", want: "quic"},
		{parse: transport, value: "tcp", want: "tcp"},
		{parse: transport, value: "webrtc"},
		{parse: transport, value: "webtransport"},
		{parse: dht, value: "close-after-connect", want: "close-after-connect"},
		{parse: dht, value: "no-refresh", want: "no-refresh"},
		{parse: dht, value: "current", want: "current"},
		{parse: tunnel, value: "auto", want: "auto"},
		{parse: tunnel, value: "LIBP2P", want: "libp2p"},
		{parse: tunnel, value: "Punch", want: "punch"},
		{parse: tunnel, value: "wireguard"},
		{parse: tunnel, value: "quic"},
	} {
		got, err := tc.parse(tc.value)
		switch {
		case tc.want != "" && (err != nil || got != tc.want):
			t.Errorf("parse(%q) = %q, %v; want %q", tc.value, got, err, tc.want)
		case tc.want == "" && err == nil:
			t.Errorf("parse(%q) = %q, want an error", tc.value, got)
		case tc.wantErr != "" && err.Error() != tc.wantErr:
			t.Errorf("parse(%q) error = %q, want %q", tc.value, err, tc.wantErr)
		}
	}
}
