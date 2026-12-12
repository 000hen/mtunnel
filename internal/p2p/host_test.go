package p2p

import (
	"context"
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
	direct := ma.StringCast("/ip4/203.0.113.1/tcp/4001")
	relay := ma.StringCast("/ip4/198.51.100.1/tcp/4001/p2p-circuit")
	info := peer.AddrInfo{ID: "12D3KooWTarget", Addrs: []ma.Multiaddr{direct, relay}}

	t.Run("direct modes preserve all discovered addresses", func(t *testing.T) {
		t.Parallel()
		got, err := selectAddresses(info, ConnectionDirectFirst, TransportDefault)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Addrs) != 2 {
			t.Fatalf("got %d addresses, want 2", len(got.Addrs))
		}
	})

	t.Run("relay only filters direct addresses", func(t *testing.T) {
		t.Parallel()
		got, err := selectAddresses(info, ConnectionRelayOnly, TransportDefault)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Addrs) != 1 || !got.Addrs[0].Equal(relay) {
			t.Fatalf("got %v, want only %s", got.Addrs, relay)
		}
	})

	t.Run("relay only fails clearly without relay address", func(t *testing.T) {
		t.Parallel()
		_, err := selectAddresses(peer.AddrInfo{ID: info.ID, Addrs: []ma.Multiaddr{direct}}, ConnectionRelayOnly, TransportDefault)
		if err == nil {
			t.Fatal("selectAddresses unexpectedly succeeded")
		}
	})
}

func TestRelayCandidatesRejectsIncompleteAddress(t *testing.T) {
	t.Parallel()
	if _, err := relayCandidates([]string{"/ip4/198.51.100.1/tcp/4001"}); err == nil {
		t.Fatal("relayCandidates unexpectedly accepted an address without a peer ID")
	}
}

func TestDefaultTransportIsTLSOverTCPAndQUIC(t *testing.T) {
	t.Parallel()
	dialer, listener := newLoopbackHost(t), newLoopbackHost(t)
	for _, h := range []host.Host{dialer, listener} {
		for _, addr := range h.Addrs() {
			if got := transportOf(addr); got != "tcp" && got != "udp/quic-v1" {
				t.Errorf("host advertises %s, want only tcp or quic-v1", addr)
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := dialer.Connect(ctx, peer.AddrInfo{ID: listener.ID(), Addrs: tcpAddrs(listener)}); err != nil {
		t.Fatal(err)
	}
	conns := dialer.Network().ConnsToPeer(listener.ID())
	if len(conns) == 0 {
		t.Fatal("no connection after Connect")
	}
	for _, conn := range conns {
		if got := conn.ConnState().Security; got != libp2ptls.ID {
			t.Errorf("connection security = %q, want %q", got, libp2ptls.ID)
		}
	}
}

func TestDefaultTransportRefusesNoise(t *testing.T) {
	t.Parallel()
	listener := newLoopbackHost(t)
	dialer, err := libp2p.New(
		libp2p.NoTransports,
		libp2p.Transport(libp2ptcp.NewTCPTransport),
		libp2p.Security(noise.ID, noise.New),
		libp2p.NoListenAddrs,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dialer.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := dialer.Connect(ctx, peer.AddrInfo{ID: listener.ID(), Addrs: tcpAddrs(listener)}); err == nil {
		t.Fatal("Noise-only peer connected to the default host")
	}
}

// newLoopbackHost builds a production default-transport host whose listen addresses are moved to loopback.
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
