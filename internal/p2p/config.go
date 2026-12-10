package p2p

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// ConnectionMode is applied per stream: a stream stays on the connection it opened on.
type ConnectionMode string

const (
	ConnectionDirectOnly  ConnectionMode = "direct-only"
	ConnectionDirectFirst ConnectionMode = "direct-first"
	ConnectionRelayOnly   ConnectionMode = "relay-only"
)

type TransportMode string

const (
	TransportDefault TransportMode = "default"
	TransportQUIC    TransportMode = "quic"
	TransportTCP     TransportMode = "tcp"
	TransportWebRTC  TransportMode = "webrtc"
)

type DHTMode string

const (
	DHTCloseAfterConnect DHTMode = "close-after-connect"
	DHTNoRefresh         DHTMode = "no-refresh"
	DHTCurrent           DHTMode = "current"
)

// TunnelMode auto walks the cascade; wireguard and quic force one tier and never fall back.
type TunnelMode string

const (
	TunnelAuto      TunnelMode = "auto"
	TunnelWireGuard TunnelMode = "wireguard"
	TunnelQUIC      TunnelMode = "quic"
	TunnelLibp2p    TunnelMode = "libp2p"
)

func ParseConnectionMode(value string) (ConnectionMode, error) {
	return parseEnum("connection mode", value, ConnectionDirectOnly, ConnectionDirectFirst, ConnectionRelayOnly)
}

func ParseTransportMode(value string) (TransportMode, error) {
	return parseEnum("transport", value, TransportDefault, TransportQUIC, TransportTCP, TransportWebRTC)
}

func ParseDHTMode(value string) (DHTMode, error) {
	return parseEnum("DHT mode", value, DHTCloseAfterConnect, DHTNoRefresh, DHTCurrent)
}

func ParseTunnelMode(value string) (TunnelMode, error) {
	return parseEnum("tunnel mode", value, TunnelAuto, TunnelWireGuard, TunnelQUIC, TunnelLibp2p)
}

func parseEnum[T ~string](kind, value string, valid ...T) (T, error) {
	if v := T(strings.ToLower(value)); slices.Contains(valid, v) {
		return v, nil
	}
	names := make([]string, len(valid))
	for i, v := range valid {
		names[i] = string(v)
	}
	last := len(names) - 1
	return "", fmt.Errorf("unsupported %s %q (want %s, or %s)", kind, value, strings.Join(names[:last], ", "), names[last])
}

type Config struct {
	ConnectionMode    ConnectionMode
	Transport         TransportMode
	DHTMode           DHTMode
	TunnelMode        TunnelMode
	DirectDialTimeout time.Duration
	Diagnostic        bool
	RelayAddrs        []string

	// Protocols is derived from the token on the client; the zero value means CurrentProtocols.
	Protocols Protocols
}

func (c Config) protocols() Protocols {
	if c.Protocols == (Protocols{}) {
		return CurrentProtocols()
	}
	return c.Protocols
}
