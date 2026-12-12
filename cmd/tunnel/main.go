package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"math"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/nat"
	"mtunnel-libp2p/internal/p2p"
	"mtunnel-libp2p/internal/tunnel"

	"github.com/libp2p/go-libp2p/core/host"
)

func main() {
	port := flag.Int("port", 0, "Port to forward, in client mode this is the local port to connect to")
	networkFlag := flag.String("network", "tcp", "Network type for the forwarded connection: tcp or udp")
	token := flag.String("token", "", "Connection token for client mode")
	diagnostic := flag.Bool("diagnostic", false, "Emit structured path, resource, and data-flow diagnostics")
	connectionModeFlag := flag.String("connection-mode", "direct-first", "Policy for the libp2p floor's data stream: direct-only, direct-first, or relay-only")
	transportFlag := flag.String("transport", "default", "libp2p transport: default (TCP and QUIC), quic, or tcp")
	dhtModeFlag := flag.String("dht-mode", "close-after-connect", "Client DHT lifecycle: close-after-connect, no-refresh, or current")
	tunnelModeFlag := flag.String("tunnel-mode", "auto", "Session data path: auto (punched UDP path, falling back to the libp2p floor), punch (punched path only), or libp2p (floor only)")
	directTimeout := flag.Duration("direct-timeout", 15*time.Second, "Time to wait for a direct floor data stream before explicit relay fallback")
	relaysFlag := flag.String("relays", "", "Comma-separated dedicated relay multiaddresses ending in /p2p/<peer-id> (host only)")
	stunServersFlag := flag.String("stun-servers", "", "Comma-separated STUN server URLs for NAT traversal; empty uses the built-in public defaults")
	punchTimeout := flag.Duration("punch-timeout", nat.DefaultTimeout, "Time budget for the NAT hole punch's connectivity checks")
	punchGatherTimeout := flag.Duration("punch-gather-timeout", nat.DefaultGatherTimeout, "Time budget for NAT candidate gathering (STUN); shorter than -punch-timeout because a gather that will work finishes in well under a second")
	punchAttempts := flag.Uint("punch-attempts", uint(tunnel.DefaultPunchAttempts), "How many times to attempt the NAT hole punch before falling back to the libp2p floor; the effective count is the lower of the two peers'")
	handshakeTimeout := flag.Duration("handshake-timeout", tunnel.DefaultHandshakeTimeout, "Time budget for the QUIC handshake over the punched path once the NAT punch has succeeded, before falling back to the libp2p floor; the effective budget is the higher of the two peers'")

	flag.Parse()

	emitter := tunnel.NewEmitter(os.Stdout)

	ep, err := endpoint.Parse(*networkFlag)
	if err != nil {
		log.Fatalf("Invalid network type: %v", err)
	}

	if *port < 0 {
		log.Fatalf("Port must be a non-negative integer")
	}

	if *token == "" && *port == 0 {
		log.Fatalf("Host mode requires a non-zero port to forward")
	}
	connectionMode, err := p2p.ParseConnectionMode(*connectionModeFlag)
	if err != nil {
		log.Fatal(err)
	}
	transportMode, err := p2p.ParseTransportMode(*transportFlag)
	if err != nil {
		log.Fatal(err)
	}
	dhtMode, err := p2p.ParseDHTMode(*dhtModeFlag)
	if err != nil {
		log.Fatal(err)
	}
	tunnelMode, err := p2p.ParseTunnelMode(*tunnelModeFlag)
	if err != nil {
		log.Fatal(err)
	}
	for _, c := range []struct {
		name string
		d    time.Duration
	}{
		{"Direct timeout", *directTimeout},
		{"Punch timeout", *punchTimeout},
		{"Punch gather timeout", *punchGatherTimeout},
		{"Handshake timeout", *handshakeTimeout},
	} {
		if c.d <= 0 {
			log.Fatalf("%s must be positive", c.name)
		}
	}
	if *directTimeout > tunnel.MaxDirectTimeout {
		log.Fatalf("Direct timeout must be at most %v, leaving the floor's data stream time for its relay fallback", tunnel.MaxDirectTimeout)
	}
	if *handshakeTimeout > tunnel.MaxHandshakeTimeout {
		log.Fatalf("Handshake timeout must be at most %v", tunnel.MaxHandshakeTimeout)
	}
	// The count travels as a uint8; truncating it would desync the lockstep retry.
	if *punchAttempts < 1 || *punchAttempts > math.MaxUint8 {
		log.Fatalf("Punch attempts must be between 1 and %d", math.MaxUint8)
	}
	if *diagnostic {
		// Debug level: pion's ICE logs only belong in a diagnostic run.
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
	}
	p2pConfig := p2p.Config{
		ConnectionMode:    connectionMode,
		Transport:         transportMode,
		DHTMode:           dhtMode,
		TunnelMode:        tunnelMode,
		DirectDialTimeout: *directTimeout,
		Diagnostic:        *diagnostic,
		RelayAddrs:        splitList(*relaysFlag),
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	hostMode := *token == ""
	var h host.Host
	if hostMode {
		h, err = p2p.NewServerHost(p2pConfig)
	} else {
		h, err = p2p.NewClientHost(p2pConfig)
	}
	if err != nil {
		fatal(emitter, "Failed to initialize peer", err)
	}

	opts := tunnel.Options{
		P2P:                p2pConfig,
		STUNServers:        splitList(*stunServersFlag),
		PunchTimeout:       *punchTimeout,
		PunchGatherTimeout: *punchGatherTimeout,
		PunchAttempts:      uint8(*punchAttempts),
		HandshakeTimeout:   *handshakeTimeout,
	}

	if *diagnostic {
		role := "client"
		if hostMode {
			role = "host"
		}
		slog.Info("test_configuration",
			"commit_sha", buildRevision(),
			"role", role,
			"network", string(ep.Network()),
			"connection_mode", connectionMode,
			"transport", transportMode,
			"dht_mode", dhtMode,
			"tunnel_mode", tunnelMode,
			"direct_timeout_ms", directTimeout.Milliseconds(),
			"punch_timeout_ms", punchTimeout.Milliseconds(),
			"punch_gather_timeout_ms", punchGatherTimeout.Milliseconds(),
			"punch_attempts", *punchAttempts,
			"handshake_timeout_ms", handshakeTimeout.Milliseconds(),
			"configured_relays", len(p2pConfig.RelayAddrs),
			"configured_stun_servers", len(opts.STUNServers),
			"start_time", time.Now().UTC().Format(time.RFC3339Nano),
		)
	}
	if hostMode {
		err = tunnel.RunHost(ctx, h, emitter, ep, *port, opts)
	} else {
		err = tunnel.RunClient(ctx, h, emitter, *token, *port, opts)
	}
	if err != nil {
		fatal(emitter, "Tunnel exited with error", err)
	}
}

func splitList(value string) []string {
	var out []string
	for entry := range strings.SplitSeq(value, ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			out = append(out, entry)
		}
	}
	return out
}

func buildRevision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" {
			return setting.Value
		}
	}
	return "unknown"
}

func fatal(emitter *tunnel.Emitter, msg string, err error) {
	emitter.Emit(tunnel.Output{
		Action: tunnel.ERROR,
		Error:  fmt.Sprintf("%s: %v", msg, err),
	})
	log.Fatalf("%s: %v", msg, err)
}
