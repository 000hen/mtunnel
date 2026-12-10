package tunnel

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"mtunnel-libp2p/internal/carrier"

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
