package tunnel

import (
	"bytes"
	"strings"
	"testing"
)

func TestEmitterWritesCompactJSONLines(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		out  Output
		want string
	}{
		{Output{Action: TOKEN, Token: "abc"}, `{"action":"TOKEN","token":"abc"}`},
		{Output{Action: CONNECTED, Port: 5555, Tier: PathLibp2p}, `{"action":"CONNECTED","port":5555,"tier":"libp2p"}`},
	} {
		var buf bytes.Buffer
		NewEmitter(&buf).Emit(tc.out)
		if got := buf.String(); got != tc.want+"\n" {
			t.Errorf("Emit(%+v) wrote %q, want %q", tc.out, got, tc.want+"\n")
		}
	}
}

func TestHandleControlInClientModeIgnoresSessionActions(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	shutdowns := 0
	in := `{"action":"LIST"}{"action":"DISCONNECT","session_id":"12D3KooWGRUMDGgZgHqZzHqf4dcNBHKPHqXhz9YsHKGHwHhkYFHb"}{"action":"SHUTDOWN"}`
	handleControl(strings.NewReader(in), NewEmitter(&buf), nil, func() { shutdowns++ })
	if buf.Len() != 0 || shutdowns != 1 {
		t.Errorf("client mode emitted %q and shut down %d times, want nothing and once", buf.String(), shutdowns)
	}
}
