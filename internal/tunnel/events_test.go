package tunnel

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"mtunnel-libp2p/internal/carrier"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/test"
)

func TestOutputMarshalOmitsEmptyFields(t *testing.T) {
	t.Parallel()

	data, err := json.Marshal(Output{Action: TOKEN, Token: "abc"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if got, want := string(data), `{"action":"TOKEN","token":"abc"}`; got != want {
		t.Fatalf("marshal = %s, want %s", got, want)
	}
}

func TestOutputTierRoundTrip(t *testing.T) {
	t.Parallel()

	id := test.RandPeerIDFatal(t)
	out := Output{
		Action:    CONNECTED,
		SessionId: id,
		Addr:      "/ip4/127.0.0.1/tcp/1234",
		Port:      5555,
		Tier:      carrier.Libp2p,
	}

	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(out); err != nil {
		t.Fatalf("encode: %v", err)
	}
	// The supervisor reads the tier as a plain string.
	if !strings.Contains(buf.String(), `"tier":"libp2p"`) {
		t.Fatalf("expected tier field in output, got %s", buf.String())
	}

	var got Output
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !reflect.DeepEqual(got, out) {
		t.Errorf("round trip = %+v, want %+v", got, out)
	}
}

func TestHandleControl(t *testing.T) {
	t.Parallel()
	sm, _, ev := newTestManager(t)
	id := testPeer(t)
	sess := begin(t, sm, id)
	sm.attach(id, sess)
	defer sm.end(id, sess)

	shutdowns := 0
	in := strings.NewReader(`{"action":"LIST"}{"action":"NOPE"}{"action":"SHUTDOWN"}{"action":"LIST"}`)
	handleControl(in, NewEmitter(ev), sm, func() { shutdowns++ })

	if shutdowns != 1 {
		t.Errorf("shutdown requested %d times, want 1", shutdowns)
	}
	emitted := ev.decoded(t)
	if got := ev.actions(t); !slices.Equal(got, []Action{CONNECTED, LIST}) {
		t.Fatalf("emitted %v, want CONNECTED then one LIST: input after SHUTDOWN is not read", got)
	}
	if !slices.Equal(emitted[1].Sessions, []peer.ID{id}) {
		t.Errorf("LIST = %v, want [%s]", emitted[1].Sessions, id)
	}
}

func TestHandleControlWithoutSessions(t *testing.T) {
	t.Parallel()
	ev := &events{}
	handleControl(strings.NewReader(`{"action":"LIST"}{"action":"DISCONNECT","session_id":"12D3KooWGRUMDGgZgHqZzHqf4dcNBHKPHqXhz9YsHKGHwHhkYFHb"}`), NewEmitter(ev), nil, func() {
		t.Error("shutdown requested")
	})
	if got := ev.decoded(t); len(got) != 0 {
		t.Errorf("client mode emitted %+v, want nothing", got)
	}
}
