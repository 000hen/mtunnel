package p2p

import (
	"bytes"
	"encoding/base64"
	"encoding/gob"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"mtunnel-libp2p/internal/endpoint"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/test"
)

// legacyToken is the token as the original build declares it.
type legacyToken struct {
	Network         string
	ID              peer.ID
	WireGuardPubKey [32]byte
}

type futureToken struct {
	Version         TokenVersion
	Network         endpoint.Network
	ID              peer.ID
	WireGuardPubKey [32]byte
}

func encodeShadow(t *testing.T, v any) string {
	t.Helper()
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(v); err != nil {
		t.Fatalf("encode shadow token: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

const (
	pinnedPeerID   = "12D3KooWGRUMDGgZgHqZzHqf4dcNBHKPHqXhz9YsHKGHwHhkYFHb"
	pinnedTCPToken = "Mn8DAQEFVG9rZW4B/4AAAQMBB1ZlcnNpb24BBgABB05ldHdvcmsBDAABAklEAf+CAAAADv+BBgEBAklEAf+CAAAAMv+AAQMBA3RjcAEmACQIARIgYiRwK845Z6ZhQe/CT4vn9+pNNMi7NNjAp7d9slJaEkIA"
	pinnedUDPToken = "Mn8DAQEFVG9rZW4B/4AAAQMBB1ZlcnNpb24BBgABB05ldHdvcmsBDAABAklEAf+CAAAADv+BBgEBAklEAf+CAAAAMv+AAQMBA3VkcAEmACQIARIgYiRwK845Z6ZhQe/CT4vn9+pNNMi7NNjAp7d9slJaEkIA"
	// generation2TCPToken is what a generation 2 build wrote for the same peer: version 1, with a WireGuard key.
	generation2TCPToken = "R38DAQEFVG9rZW4B/4AAAQQBB1ZlcnNpb24BBgABB05ldHdvcmsBDAABAklEAf+CAAEPV2lyZUd1YXJkUHViS2V5Af+EAAAADv+BBgEBAklEAf+CAAAAGf+DAQEBCVszMl11aW50OAH/hAABBgFAAABU/4ABAQEDdGNwASYAJAgBEiBiJHArzjlnpmFB78JPi+f36k00yLs02MCnt32yUloSQgEgAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8A"
	// generation3TCPToken and generation3UDPToken are what a generation 3 build wrote for the same peer: version 2.
	generation3TCPToken = "Mn8DAQEFVG9rZW4B/4AAAQMBB1ZlcnNpb24BBgABB05ldHdvcmsBDAABAklEAf+CAAAADv+BBgEBAklEAf+CAAAAMv+AAQIBA3RjcAEmACQIARIgYiRwK845Z6ZhQe/CT4vn9+pNNMi7NNjAp7d9slJaEkIA"
	generation3UDPToken = "Mn8DAQEFVG9rZW4B/4AAAQMBB1ZlcnNpb24BBgABB05ldHdvcmsBDAABAklEAf+CAAAADv+BBgEBAklEAf+CAAAAMv+AAQIBA3VkcAEmACQIARIgYiRwK845Z6ZhQe/CT4vn9+pNNMi7NNjAp7d9slJaEkIA"
)

// gob allocates type IDs process-wide on first use, so only encoding before any test is deterministic.
var pinnedEncodings = func() map[endpoint.Network]string {
	id, err := peer.Decode(pinnedPeerID)
	if err != nil {
		panic(err)
	}
	out := make(map[endpoint.Network]string)
	for _, network := range []endpoint.Network{endpoint.TCP, endpoint.UDP} {
		encoded, err := Token{Network: network, ID: id}.Encode()
		if err != nil {
			panic(err)
		}
		out[network] = encoded
	}
	return out
}()

// Tokens already handed to operators must keep decoding: a change here is a wire break.
func TestTokenEncodingIsPinned(t *testing.T) {
	t.Parallel()
	id, err := peer.Decode(pinnedPeerID)
	if err != nil {
		t.Fatalf("peer.Decode: %v", err)
	}
	for _, tt := range []struct {
		network endpoint.Network
		want    string
	}{
		{network: endpoint.TCP, want: pinnedTCPToken},
		{network: endpoint.UDP, want: pinnedUDPToken},
	} {
		if got := pinnedEncodings[tt.network]; got != tt.want {
			t.Errorf("Encode() =\n%s\nwant\n%s", got, tt.want)
		}
		// Encode stamps the build's version whatever the caller set.
		stamped, err := Token{Version: TokenVersionCurrent + 1, Network: tt.network, ID: id}.Encode()
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		if got, err := DecodeToken(stamped); err != nil || got.Version != TokenVersionCurrent {
			t.Errorf("Encode with a stale Version decoded as %+v, %v; want version %d", got, err, TokenVersionCurrent)
		}
		decoded, err := DecodeToken(tt.want)
		if want := (Token{Version: TokenVersionCurrent, Network: tt.network, ID: id}); err != nil || decoded != want {
			t.Errorf("DecodeToken(golden) = %+v, %v; want %+v", decoded, err, want)
		}
	}
}

// The operator learns which side to upgrade here, not later at a protocol nobody serves.
func TestDecodeTokenRejectsOtherVersions(t *testing.T) {
	t.Parallel()
	id, err := peer.Decode(pinnedPeerID)
	if err != nil {
		t.Fatalf("peer.Decode: %v", err)
	}
	for _, tt := range []struct {
		name    string
		token   string
		network endpoint.Network
		names   []string
	}{
		// gob omits the absent field, so nothing but the version check says the token is unusable.
		{"legacy", encodeShadow(t, legacyToken{Network: "tcp", ID: id}), endpoint.TCP, []string{"upgrade the host"}},
		{"generation 2 tcp", generation2TCPToken, endpoint.TCP, []string{"generation 2", "upgrade the host"}},
		{"generation 3 tcp", generation3TCPToken, endpoint.TCP, []string{"generation 3", "upgrade the host"}},
		{"generation 3 udp", generation3UDPToken, endpoint.UDP, []string{"generation 3", "upgrade the host"}},
		{"future", encodeShadow(t, futureToken{Version: TokenVersionCurrent + 1, Network: endpoint.TCP, ID: id}), endpoint.TCP, []string{"upgrade the client"}},
	} {
		// Every older token still reads into today's Token, so the version check is the only break.
		data, err := base64.StdEncoding.DecodeString(tt.token)
		if err != nil {
			t.Fatalf("%s: decode base64: %v", tt.name, err)
		}
		var raw Token
		if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&raw); err != nil || raw.Network != tt.network || raw.ID != id {
			t.Errorf("%s: gob decode = %+v, %v; want network %q and the pinned ID", tt.name, raw, err, tt.network)
		}
		_, err = DecodeToken(tt.token)
		if !errors.Is(err, ErrTokenVersionUnsupported) {
			t.Errorf("%s: DecodeToken error = %v, want ErrTokenVersionUnsupported", tt.name, err)
			continue
		}
		for _, name := range tt.names {
			if !strings.Contains(err.Error(), name) {
				t.Errorf("%s: DecodeToken error = %v, want it to name %q", tt.name, err, name)
			}
		}
	}
}

// The original build ignores Version and fails at the protocol rather than at the token.
func TestLegacyBuildCanReadCurrentToken(t *testing.T) {
	t.Parallel()
	id := test.RandPeerIDFatal(t)
	encoded, err := Token{Network: endpoint.UDP, ID: id}.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}
	var got legacyToken
	if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&got); err != nil {
		t.Fatalf("original build could not decode this token: %v", err)
	}
	if got.Network != "udp" || got.ID != id {
		t.Errorf("original build read %+v, want network udp and peer %s", got, id)
	}
}

// A token that is not a token at all must not send the operator to upgrade something over a typo.
func TestDecodeTokenRejectsUnreadableInput(t *testing.T) {
	t.Parallel()
	for _, encoded := range []string{"!!!not base64!!!", base64.StdEncoding.EncodeToString([]byte("hello")), ""} {
		_, err := DecodeToken(encoded)
		if err == nil || errors.Is(err, ErrTokenVersionUnsupported) {
			t.Errorf("DecodeToken(%q) = %v, want an encoding failure rather than a version one", encoded, err)
		}
	}
}

var earlierProtocols = []protocol.ID{
	"/mtunnel/1.0.0",
	"/mtunnel/negotiate/1.0.0",
	"/mtunnel/2.0.0",
	"/mtunnel/negotiate/2.0.0",
	"/mtunnel/control/2.0.0",
	"/mtunnel/data/3.0.0",
	"/mtunnel/negotiate/3.0.0",
	"/mtunnel/control/3.0.0",
}

// Builds of different generations must fail at first contact, not half-way through negotiating.
func TestProtocolsDoNotCollideWithEarlierGenerations(t *testing.T) {
	t.Parallel()
	ids := []protocol.ID{DataProtocolID, NegotiateProtocolID, ControlProtocolID}
	for _, id := range ids {
		if slices.Contains(earlierProtocols, id) {
			t.Errorf("protocol %q belongs to an earlier generation", id)
		}
	}
	if DataProtocolID == NegotiateProtocolID || DataProtocolID == ControlProtocolID || NegotiateProtocolID == ControlProtocolID {
		t.Errorf("protocol IDs are not distinct: %v", ids)
	}
	version := fmt.Sprintf("/%d.0.0", ProtocolGeneration)
	for _, id := range ids {
		if !strings.HasSuffix(string(id), version) {
			t.Errorf("protocol %q does not carry generation %d", id, ProtocolGeneration)
		}
	}
}
