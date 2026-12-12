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

// legacyToken is the token exactly as the original build declares it: no Version
// field, and Network as a plain string. Encoding one produces the bytes that build
// produces, which is the only way to test against it without keeping a copy of the
// binary - and the direction that matters most, since an operator holding an old
// token is the case the version exists to diagnose.
type legacyToken struct {
	Network         string
	ID              peer.ID
	WireGuardPubKey [32]byte
}

// futureToken is a token from a build newer than this one. Token.Encode always
// stamps TokenVersionCurrent, so a shadow struct is the only way to write any other
// version - which is the same reason the legacy shape needs one.
type futureToken struct {
	Version         TokenVersion
	Network         endpoint.Network
	ID              peer.ID
	WireGuardPubKey [32]byte
}

// encodeShadow serialises one of the shadow shapes the way Token.Encode would, so
// what is under test is the decoder's judgement rather than a second encoding.
func encodeShadow(t *testing.T, v any) string {
	t.Helper()

	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(v); err != nil {
		t.Fatalf("encode shadow token: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func randPeerID(t *testing.T) peer.ID {
	t.Helper()

	id, err := test.RandPeerID()
	if err != nil {
		t.Fatalf("RandPeerID: %v", err)
	}
	return id
}

func TestTokenRoundTrip(t *testing.T) {
	t.Parallel()

	id := randPeerID(t)

	tests := []struct {
		name  string
		token Token
	}{
		{name: "tcp", token: Token{Network: endpoint.TCP, ID: id}},
		{name: "udp", token: Token{Network: endpoint.UDP, ID: id}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			encoded, err := tt.token.Encode()
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			got, err := DecodeToken(encoded)
			if err != nil {
				t.Fatalf("DecodeToken: %v", err)
			}
			if got.Version != TokenVersionCurrent {
				t.Errorf("Version = %d, want %d", got.Version, TokenVersionCurrent)
			}
			if got.Network != tt.token.Network {
				t.Errorf("Network = %q, want %q", got.Network, tt.token.Network)
			}
			if got.ID != tt.token.ID {
				t.Errorf("ID = %s, want %s", got.ID, tt.token.ID)
			}
		})
	}
}

// TestEncodeStampsCurrentVersion pins the reason Encode takes a value receiver and
// overwrites the field: the emitted version is a property of the build, not of what
// each call site remembered to set, and a caller cannot pin an old one by accident.
func TestEncodeStampsCurrentVersion(t *testing.T) {
	t.Parallel()

	token := Token{Version: 99, Network: endpoint.TCP, ID: randPeerID(t)}
	encoded, err := token.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got := decodeUnchecked(t, encoded)
	if got.Version != TokenVersionCurrent {
		t.Errorf("encoded version = %d, want %d", got.Version, TokenVersionCurrent)
	}
	if token.Version != 99 {
		t.Errorf("Encode mutated the caller's token: Version = %d, want 99", token.Version)
	}
}

// TestDecodeTokenRejectsLegacyToken is the whole point of the version field. An
// unversioned token decodes cleanly - gob simply has nothing to put in the field -
// so nothing about the bytes says it is unusable. Only the version check does, and
// it has to happen here rather than several round trips later at a protocol nothing
// is listening on.
func TestDecodeTokenRejectsLegacyToken(t *testing.T) {
	t.Parallel()

	id := randPeerID(t)
	encoded := encodeShadow(t, legacyToken{Network: "tcp", ID: id})

	// The encoding half still succeeds, and reports the legacy version rather than
	// an error: "unversioned" is a value, and the judgement is separate.
	decoded := decodeUnchecked(t, encoded)
	if decoded.Version != TokenVersionLegacy {
		t.Errorf("Version = %d, want %d", decoded.Version, TokenVersionLegacy)
	}
	// Network survives the string -> endpoint.Network change, because gob matches
	// on the underlying kind. This is what makes adding the version field the only
	// incompatibility between the two generations.
	if decoded.Network != endpoint.TCP {
		t.Errorf("Network = %q, want %q", decoded.Network, endpoint.TCP)
	}
	if decoded.ID != id {
		t.Errorf("ID = %s, want %s", decoded.ID, id)
	}

	if _, err := DecodeToken(encoded); !errors.Is(err, ErrTokenVersionUnsupported) {
		t.Fatalf("DecodeToken error = %v, want it to wrap ErrTokenVersionUnsupported", err)
	}
}

// TestDecodeTokenRejectsFutureVersion covers the other side of the same check: a
// token this build can read the bytes of but cannot act on.
func TestDecodeTokenRejectsFutureVersion(t *testing.T) {
	t.Parallel()

	encoded := encodeShadow(t, futureToken{
		Version: TokenVersionCurrent + 1,
		Network: endpoint.TCP,
		ID:      randPeerID(t),
	})

	if _, err := DecodeToken(encoded); !errors.Is(err, ErrTokenVersionUnsupported) {
		t.Fatalf("DecodeToken error = %v, want it to wrap ErrTokenVersionUnsupported", err)
	}
}

// TestLegacyBuildCanReadCurrentToken checks the compatibility claim in the other
// direction, which nothing else exercises: the original build decodes a token from
// this one into a struct with no Version field, drops the field it does not know,
// and reads the rest exactly as it always did. It then fails at the protocol, which
// is the intended failure - but not at the token, which would be the confusing one.
func TestLegacyBuildCanReadCurrentToken(t *testing.T) {
	t.Parallel()

	id := randPeerID(t)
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
	if got.Network != "udp" {
		t.Errorf("Network = %q, want %q", got.Network, "udp")
	}
	if got.ID != id {
		t.Errorf("ID = %s, want %s", got.ID, id)
	}
}

// TestDecodeTokenRejectsUnreadableInput keeps the two failure modes distinct: a
// token that is not a token at all must not be reported as a version problem, or
// the operator is told to upgrade something over a typo.
func TestDecodeTokenRejectsUnreadableInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		encoded string
	}{
		{name: "not base64", encoded: "!!!not base64!!!"},
		{name: "not gob", encoded: base64.StdEncoding.EncodeToString([]byte("hello"))},
		{name: "empty", encoded: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := DecodeToken(tt.encoded)
			if err == nil {
				t.Fatal("DecodeToken succeeded, want an error")
			}
			if errors.Is(err, ErrTokenVersionUnsupported) {
				t.Errorf("error = %v, want an encoding failure rather than a version one", err)
			}
		})
	}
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

// gob allocates wire type IDs process-wide on first use, so a token encoded after
// another gob type (the shadow tokens above) carries different IDs. Encoding at
// package init, before any test runs, is what makes the comparison deterministic.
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

// TestDecodeTokenRejectsEarlierGenerationTokens: an operator holding a token from an earlier
// generation must be told which build made it, not sent to a protocol nobody serves.
func TestDecodeTokenRejectsEarlierGenerationTokens(t *testing.T) {
	t.Parallel()

	id, err := peer.Decode(pinnedPeerID)
	if err != nil {
		t.Fatalf("peer.Decode: %v", err)
	}
	tests := []struct {
		name       string
		token      string
		version    TokenVersion
		network    endpoint.Network
		generation string
	}{
		{"generation 2 tcp", generation2TCPToken, TokenVersionGeneration2, endpoint.TCP, "generation 2"},
		{"generation 3 tcp", generation3TCPToken, TokenVersionGeneration3, endpoint.TCP, "generation 3"},
		{"generation 3 udp", generation3UDPToken, TokenVersionGeneration3, endpoint.UDP, "generation 3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			decoded := decodeUnchecked(t, tt.token)
			if decoded.Version != tt.version || decoded.Network != tt.network || decoded.ID != id {
				t.Errorf("decoded = %+v, want version %d, network %q, peer %s", decoded, tt.version, tt.network, id)
			}
			_, err := DecodeToken(tt.token)
			if !errors.Is(err, ErrTokenVersionUnsupported) || !strings.Contains(err.Error(), tt.generation) {
				t.Fatalf("DecodeToken error = %v, want an unsupported-version error naming %s", err, tt.generation)
			}
		})
	}
}

// TestTokenEncodingIsPinned fixes the exact bytes a token encodes to. Every token
// already handed to an operator has to keep decoding, so a change here is a wire
// break, never a test to update.
func TestTokenEncodingIsPinned(t *testing.T) {
	t.Parallel()

	id, err := peer.Decode(pinnedPeerID)
	if err != nil {
		t.Fatalf("peer.Decode: %v", err)
	}

	tests := []struct {
		network endpoint.Network
		want    string
	}{
		{network: endpoint.TCP, want: pinnedTCPToken},
		{network: endpoint.UDP, want: pinnedUDPToken},
	}
	for _, tt := range tests {
		t.Run(string(tt.network), func(t *testing.T) {
			t.Parallel()

			if got := pinnedEncodings[tt.network]; got != tt.want {
				t.Errorf("Encode() =\n%s\nwant\n%s", got, tt.want)
			}
			decoded, err := DecodeToken(tt.want)
			if err != nil {
				t.Fatalf("DecodeToken(golden): %v", err)
			}
			want := Token{Version: TokenVersionCurrent, Network: tt.network, ID: id}
			if decoded != want {
				t.Errorf("DecodeToken(golden) = %+v, want %+v", decoded, want)
			}
		})
	}
}

// Earlier generations' protocol IDs, kept here as literals because that is precisely
// the point: they are not constants this build has any other use for, and the test is
// that nothing in it collides with them.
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

// TestProtocolsDoNotCollideWithEarlierGenerations is the regression test for why each
// generation exists at all. Builds of different generations cannot interoperate, so they
// must not meet on a shared protocol ID and half-negotiate before failing somewhere that
// says nothing about the cause. A peer finding nothing registered fails immediately,
// which is the diagnosable outcome.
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

	// The IDs and the generation constant are written independently, so the check
	// is that they still agree - a bumped constant with an unbumped ID would put
	// this build back on an earlier generation's channel.
	version := fmt.Sprintf("/%d.0.0", ProtocolGeneration)
	for _, id := range ids {
		if !strings.HasSuffix(string(id), version) {
			t.Errorf("protocol %q does not carry generation %d", id, ProtocolGeneration)
		}
	}
}

func TestCheckVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		version TokenVersion
		wantErr bool
	}{
		{name: "current", version: TokenVersionCurrent},
		// The unversioned original. It is an error rather than a fallback to
		// /mtunnel/1.0.0 because this build cannot speak that generation, only name it.
		{name: "legacy is unsupported", version: TokenVersionLegacy, wantErr: true},
		{name: "generation 2 is unsupported", version: TokenVersionGeneration2, wantErr: true},
		{name: "generation 3 is unsupported", version: TokenVersionGeneration3, wantErr: true},
		{name: "future is unsupported", version: TokenVersionCurrent + 1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := checkVersion(tt.version)
			if tt.wantErr && !errors.Is(err, ErrTokenVersionUnsupported) {
				t.Fatalf("error = %v, want it to wrap ErrTokenVersionUnsupported", err)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("checkVersion(%d): %v", tt.version, err)
			}
		})
	}
}

// TestCheckVersionNamesBothSides checks the errors are actionable rather than
// merely correct: each names which side is behind, since the operator's next move
// differs entirely between the two.
func TestCheckVersionNamesBothSides(t *testing.T) {
	t.Parallel()

	for _, v := range []TokenVersion{TokenVersionLegacy, TokenVersionGeneration2, TokenVersionGeneration3} {
		err := checkVersion(v)
		if err == nil || !strings.Contains(err.Error(), "upgrade the host") {
			t.Errorf("version %d error = %v, want it to name the host as the side to upgrade", v, err)
		}
	}
	for v, generation := range map[TokenVersion]string{TokenVersionGeneration2: "generation 2", TokenVersionGeneration3: "generation 3"} {
		if err := checkVersion(v); err == nil || !strings.Contains(err.Error(), generation) {
			t.Errorf("version %d error = %v, want it to name %s, the generation that produced the token", v, err, generation)
		}
	}

	err := checkVersion(TokenVersionCurrent + 1)
	if err == nil || !strings.Contains(err.Error(), "upgrade the client") {
		t.Errorf("future error = %v, want it to name the client as the side to upgrade", err)
	}
}

// decodeUnchecked decodes a token without DecodeToken's version check.
func decodeUnchecked(t *testing.T, encoded string) Token {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}
	var token Token
	if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&token); err != nil {
		t.Fatalf("decode gob: %v", err)
	}
	return token
}
