// Package p2p is the tunnel's only contact with libp2p: hosts, DHT discovery, tokens, streams.
package p2p

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/event"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/host/autorelay"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	libp2ptcp "github.com/libp2p/go-libp2p/p2p/transport/tcp"
	libp2pwebrtc "github.com/libp2p/go-libp2p/p2p/transport/webrtc"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
)

func NewServerHost(cfg Config) (host.Host, error) {
	relays, err := relayCandidates(cfg.RelayAddrs)
	if err != nil {
		return nil, err
	}
	opts := []libp2p.Option{
		libp2p.EnableAutoRelayWithStaticRelays(
			relays,
			autorelay.WithNumRelays(1),
		),
		libp2p.NATPortMap(),
		libp2p.EnableAutoNATv2(),
		libp2p.EnableNATService(),
	}
	if cfg.ConnectionMode != ConnectionRelayOnly {
		opts = append(opts, libp2p.EnableHolePunching())
	}
	return newHost("server", cfg, opts)
}

func relayCandidates(configured []string) ([]peer.AddrInfo, error) {
	if len(configured) == 0 {
		defaults := dht.GetDefaultBootstrapPeerAddrInfos()
		const maxDefaultCandidates = 3
		if len(defaults) > maxDefaultCandidates {
			defaults = defaults[:maxDefaultCandidates]
		}
		return defaults, nil
	}

	relays := make([]peer.AddrInfo, 0, len(configured))
	for _, value := range configured {
		addr, err := ma.NewMultiaddr(value)
		if err != nil {
			return nil, fmt.Errorf("parse relay multiaddress %q: %w", value, err)
		}
		info, err := peer.AddrInfoFromP2pAddr(addr)
		if err != nil {
			return nil, fmt.Errorf("relay multiaddress %q must end in /p2p/<peer-id>: %w", value, err)
		}
		relays = append(relays, *info)
	}
	return relays, nil
}

func NewClientHost(cfg Config) (host.Host, error) {
	opts := []libp2p.Option{libp2p.NATPortMap()}
	if cfg.ConnectionMode != ConnectionRelayOnly {
		opts = append(opts, libp2p.EnableHolePunching())
	}
	return newHost("client", cfg, opts)
}

func newHost(role string, cfg Config, opts []libp2p.Option) (host.Host, error) {
	transportOpts, err := transportOptions(cfg.Transport)
	if err != nil {
		return nil, err
	}
	h, err := libp2p.New(append(opts, transportOpts...)...)
	if err != nil {
		return nil, fmt.Errorf("create %s libp2p host: %w", role, err)
	}
	log.Printf("libp2p %s host created with ID %s (transport=%s)", role, h.ID(), cfg.Transport)
	return h, nil
}

func transportOptions(mode TransportMode) ([]libp2p.Option, error) {
	switch mode {
	case TransportDefault:
		return nil, nil
	case TransportQUIC:
		return []libp2p.Option{
			libp2p.NoTransports,
			libp2p.Transport(libp2pquic.NewTransport),
			libp2p.ListenAddrStrings("/ip4/0.0.0.0/udp/0/quic-v1", "/ip6/::/udp/0/quic-v1"),
		}, nil
	case TransportTCP:
		return []libp2p.Option{
			libp2p.NoTransports,
			libp2p.Transport(libp2ptcp.NewTCPTransport),
			libp2p.ListenAddrStrings("/ip4/0.0.0.0/tcp/0", "/ip6/::/tcp/0"),
		}, nil
	case TransportWebRTC:
		return []libp2p.Option{
			libp2p.NoTransports,
			// TCP stays for DHT discovery; Connect filters the target to WebRTC Direct.
			libp2p.Transport(libp2ptcp.NewTCPTransport),
			libp2p.Transport(libp2pwebrtc.New),
			libp2p.ListenAddrStrings(
				"/ip4/0.0.0.0/tcp/0", "/ip6/::/tcp/0",
				"/ip4/0.0.0.0/udp/0/webrtc-direct", "/ip6/::/udp/0/webrtc-direct",
			),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported transport %q", mode)
	}
}

func Close(idht *dht.IpfsDHT, h host.Host) {
	if idht != nil {
		if err := idht.Close(); err != nil {
			log.Printf("Error closing DHT: %v", err)
		}
	}
	if err := h.Close(); err != nil {
		log.Printf("Error closing libp2p host: %v", err)
	}
}

func Connect(ctx context.Context, h host.Host, info peer.AddrInfo, cfg Config) error {
	info, err := selectAddresses(info, cfg.ConnectionMode, cfg.Transport)
	if err != nil {
		return err
	}
	if cfg.Transport == TransportWebRTC && cfg.ConnectionMode != ConnectionRelayOnly {
		// Host.Connect is a no-op while any connection exists, so drop discovery's TCP one first.
		for _, conn := range h.Network().ConnsToPeer(info.ID) {
			if _, err := conn.RemoteMultiaddr().ValueForProtocol(ma.P_WEBRTC_DIRECT); err != nil {
				log.Printf("Closing non-WebRTC discovery connection %s to target %s", conn.ID(), info.ID)
				if err := conn.Close(); err != nil {
					log.Printf("Failed to close discovery connection %s: %v", conn.ID(), err)
				}
			}
		}
	}
	if err := h.Connect(ctx, info); err != nil {
		return fmt.Errorf("connect to peer %s: %w", info.ID, err)
	}

	log.Println("Successfully connected to peer:", info.ID)
	log.Println("Connected with the address(es):")
	for _, conn := range h.Network().ConnsToPeer(info.ID) {
		log.Println(" -", conn.RemoteMultiaddr().String())
	}

	return nil
}

func selectAddresses(info peer.AddrInfo, connectionMode ConnectionMode, transportMode TransportMode) (peer.AddrInfo, error) {
	filtered := info
	filtered.Addrs = make([]ma.Multiaddr, 0, len(info.Addrs))
	for _, addr := range info.Addrs {
		_, circuitErr := addr.ValueForProtocol(ma.P_CIRCUIT)
		isCircuit := circuitErr == nil
		if connectionMode == ConnectionRelayOnly {
			if isCircuit {
				filtered.Addrs = append(filtered.Addrs, addr)
			}
			continue
		}

		switch transportMode {
		case TransportDefault:
			filtered.Addrs = append(filtered.Addrs, addr)
		case TransportQUIC:
			if _, err := addr.ValueForProtocol(ma.P_QUIC_V1); err == nil {
				filtered.Addrs = append(filtered.Addrs, addr)
			}
		case TransportTCP:
			if _, err := addr.ValueForProtocol(ma.P_TCP); err == nil && !isCircuit {
				filtered.Addrs = append(filtered.Addrs, addr)
			}
		case TransportWebRTC:
			if _, err := addr.ValueForProtocol(ma.P_WEBRTC_DIRECT); err == nil {
				filtered.Addrs = append(filtered.Addrs, addr)
			}
		}
	}
	if len(filtered.Addrs) == 0 {
		return peer.AddrInfo{}, fmt.Errorf("peer %s advertised no address matching connection=%s transport=%s", info.ID, connectionMode, transportMode)
	}
	return filtered, nil
}

// WaitForNetworkReady bounds the wait for a dialable address, so clients cannot find an unreachable host.
func WaitForNetworkReady(ctx context.Context, h host.Host, timeout time.Duration) {
	sub, err := h.EventBus().Subscribe([]any{
		new(event.EvtLocalReachabilityChanged),
		new(event.EvtLocalAddressesUpdated),
	})
	if err != nil {
		log.Printf("Failed to subscribe to network events, waiting for fixed delay: %v", err)
		select {
		case <-time.After(timeout):
		case <-ctx.Done():
		}
		return
	}
	defer sub.Close()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		if hasReachableAddr(h) {
			return
		}

		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			log.Println("No dialable address before timeout; announcing anyway")
			return
		case ev, ok := <-sub.Out():
			if !ok {
				return
			}
			if changed, isReachability := ev.(event.EvtLocalReachabilityChanged); isReachability {
				log.Printf("Network reachability: %s", changed.Reachability)
			}
		}
	}
}

func hasReachableAddr(h host.Host) bool {
	for _, addr := range h.Addrs() {
		if _, err := addr.ValueForProtocol(ma.P_CIRCUIT); err == nil {
			return true
		}
		if manet.IsPublicAddr(addr) {
			return true
		}
	}
	return false
}

func LogAddrs(h host.Host) {
	log.Println("Listening on addresses:")
	for _, addr := range h.Addrs() {
		log.Println(" - ", addr.String())
	}
}
