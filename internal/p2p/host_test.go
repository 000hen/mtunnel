package p2p

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	libp2ptcp "github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ma "github.com/multiformats/go-multiaddr"
)

func TestSelectAddresses(t *testing.T) {
	t.Parallel()
	tcp := ma.StringCast("/ip4/203.0.113.1/tcp/4001")
	quic := ma.StringCast("/ip4/203.0.113.1/udp/4001/quic-v1")
	relay := ma.StringCast("/ip4/198.51.100.1/tcp/4001/p2p-circuit")
	all := []ma.Multiaddr{tcp, quic, relay}
	for _, tc := range []struct {
		connection ConnectionMode
		transport  TransportMode
		addrs      []ma.Multiaddr
		want       []ma.Multiaddr // nil: refused
	}{
		{ConnectionDirectFirst, TransportDefault, all, all},
		{ConnectionDirectOnly, TransportQUIC, all, []ma.Multiaddr{quic}},
		{ConnectionDirectFirst, TransportTCP, all, []ma.Multiaddr{tcp}},
		{ConnectionRelayOnly, TransportDefault, all, []ma.Multiaddr{relay}},
		{ConnectionRelayOnly, TransportDefault, []ma.Multiaddr{tcp, quic}, nil},
	} {
		got, err := selectAddresses(peer.AddrInfo{ID: "12D3KooWTarget", Addrs: tc.addrs}, tc.connection, tc.transport)
		if tc.want == nil {
			if err == nil {
				t.Errorf("%s/%s over %v = %v, want an error", tc.connection, tc.transport, tc.addrs, got.Addrs)
			}
			continue
		}
		if err != nil || !slices.EqualFunc(got.Addrs, tc.want, ma.Multiaddr.Equal) {
			t.Errorf("%s/%s = %v, %v; want %v", tc.connection, tc.transport, got.Addrs, err, tc.want)
		}
	}
}

func TestRelayAddressNeedsPeerID(t *testing.T) {
	t.Parallel()
	if _, err := relayCandidates([]string{"/ip4/198.51.100.1/tcp/4001"}); err == nil {
		t.Fatal("a relay address without /p2p was accepted")
	}
}

// Noise was dropped, so a Noise-only peer must not connect.
func TestDefaultTransportIsTLSOnlyOverTCPAndQUIC(t *testing.T) {
	t.Parallel()
	listener := newLoopbackHost(t)
	for _, addr := range listener.Addrs() {
		if got := transportOf(addr); got != "tcp" && got != "udp/quic-v1" {
			t.Errorf("host advertises %s, want only tcp or quic-v1", addr)
		}
	}
	noiseOnly, err := libp2p.New(libp2p.NoTransports, libp2p.Transport(libp2ptcp.NewTCPTransport), libp2p.Security(noise.ID, noise.New), libp2p.NoListenAddrs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { noiseOnly.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	target := peer.AddrInfo{ID: listener.ID(), Addrs: tcpAddrs(listener)}
	if err := noiseOnly.Connect(ctx, target); err == nil {
		t.Error("Noise-only peer connected to the default host")
	}
	dialer := newLoopbackHost(t)
	if err := dialer.Connect(ctx, target); err != nil {
		t.Fatal(err)
	}
	for _, conn := range dialer.Network().ConnsToPeer(listener.ID()) {
		if got := conn.ConnState().Security; got != libp2ptls.ID {
			t.Errorf("connection security = %q, want %q", got, libp2ptls.ID)
		}
	}
}

func newLoopbackHost(t *testing.T) host.Host {
	t.Helper()
	toLoopback := strings.NewReplacer("/ip4/0.0.0.0/", "/ip4/127.0.0.1/", "/ip6/::/", "/ip6/::1/")
	loopback := func(cfg *libp2p.Config) error {
		for i, addr := range cfg.ListenAddrs {
			cfg.ListenAddrs[i] = ma.StringCast(toLoopback.Replace(addr.String()))
		}
		return nil
	}
	h, err := newHost("test", Config{Transport: TransportDefault}, []libp2p.Option{loopback})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

func transportOf(addr ma.Multiaddr) string {
	var names []string
	for _, p := range addr.Protocols()[1:] {
		names = append(names, p.Name)
	}
	return strings.Join(names, "/")
}

func tcpAddrs(h host.Host) []ma.Multiaddr {
	var addrs []ma.Multiaddr
	for _, addr := range h.Addrs() {
		if transportOf(addr) == "tcp" {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}
