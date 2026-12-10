package p2p

import (
	"bytes"
	"encoding/base64"
	"encoding/gob"
	"errors"
	"fmt"

	"mtunnel-libp2p/internal/endpoint"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// The token version (how the token is written) and the protocol generation (what streams speak)
// move independently; ProtocolsFor is the only place they meet.
type TokenVersion uint16

const (
	// gob omits the absent field, so an unversioned original token decodes as Legacy.
	TokenVersionLegacy TokenVersion = 0
	// TokenVersionGeneration2 tokens come from builds speaking protocol generation 2.
	TokenVersionGeneration2 TokenVersion = 1
	TokenVersionCurrent     TokenVersion = 2
)

const ProtocolGeneration = 3

const (
	DataProtocolID      protocol.ID = "/mtunnel/data/3.0.0"
	NegotiateProtocolID protocol.ID = "/mtunnel/negotiate/3.0.0"
	ControlProtocolID   protocol.ID = "/mtunnel/control/3.0.0"
)

var ErrTokenVersionUnsupported = errors.New("unsupported token version")

type Protocols struct {
	Data      protocol.ID
	Negotiate protocol.ID
	Control   protocol.ID
}

func CurrentProtocols() Protocols {
	return Protocols{Data: DataProtocolID, Negotiate: NegotiateProtocolID, Control: ControlProtocolID}
}

func ProtocolsFor(v TokenVersion) (Protocols, error) {
	switch v {
	case TokenVersionCurrent:
		return CurrentProtocols(), nil
	case TokenVersionGeneration2:
		return Protocols{}, fmt.Errorf("%w: token version %d was produced by a protocol generation 2 build; this build speaks generation %d and cannot reach it - upgrade the host", ErrTokenVersionUnsupported, v, ProtocolGeneration)
	case TokenVersionLegacy:
		return Protocols{}, fmt.Errorf("%w: the token carries no version, so it was produced by an original build speaking /mtunnel/1.0.0; this build speaks generation %d and cannot reach it - upgrade the host", ErrTokenVersionUnsupported, ProtocolGeneration)
	default:
		return Protocols{}, fmt.Errorf("%w: token version %d is newer than this build's %d - upgrade the client", ErrTokenVersionUnsupported, v, TokenVersionCurrent)
	}
}

// Token's gob bytes depend on the struct name and each field's name, order and kind: gob omits
// zero values, ignores unknown fields and matches kinds, which keeps old and new tokens readable.
// Changing a kind, reusing a name or adding marshal methods needs a new TokenVersion; token_test.go pins the bytes.
type Token struct {
	Version TokenVersion
	Network endpoint.Network
	ID      peer.ID
}

func (t Token) Encode() (string, error) {
	t.Version = TokenVersionCurrent

	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(t); err != nil {
		return "", fmt.Errorf("encode token: %w", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// DecodeToken rejects an unreachable version here rather than several round trips later.
func DecodeToken(encoded string) (Token, error) {
	token, err := decodeToken(encoded)
	if err != nil {
		return Token{}, err
	}
	if _, err := ProtocolsFor(token.Version); err != nil {
		return Token{}, err
	}
	return token, nil
}

func decodeToken(encoded string) (Token, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return Token{}, fmt.Errorf("decode token base64: %w", err)
	}
	var token Token
	if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&token); err != nil {
		return Token{}, fmt.Errorf("decode token data: %w", err)
	}
	return token, nil
}
