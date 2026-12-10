package p2p

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const streamOpenTimeout = 30 * time.Second

// OpenDataStream opens the floor's data stream to target under cfg.ConnectionMode. Relay
// streams need WithAllowLimitedConn: without it libp2p refuses streams on a relay-only
// connection, so traffic silently fails until hole punching completes.
func OpenDataStream(ctx context.Context, h host.Host, target peer.ID, cfg Config) (network.Stream, error) {
	proto := cfg.protocols().Data

	switch cfg.ConnectionMode {
	case ConnectionRelayOnly:
		return openStream(ctx, h, target, proto, streamOpenTimeout, "relay-only")
	case ConnectionDirectOnly:
		return openDirectStream(ctx, h, target, proto, streamOpenTimeout, cfg.Diagnostic)
	case ConnectionDirectFirst:
		timeout := cfg.DirectDialTimeout
		if timeout <= 0 {
			timeout = 15 * time.Second
		}
		stream, err := openDirectStream(ctx, h, target, proto, timeout, cfg.Diagnostic)
		if err == nil {
			return stream, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		log.Printf("relay fallback used for peer %s after direct attempt failed: %v", target, err)
		return openStream(ctx, h, target, proto, streamOpenTimeout, "relay-fallback")
	default:
		return nil, fmt.Errorf("unsupported connection mode %q", cfg.ConnectionMode)
	}
}

// OpenSignalStream always allows a limited connection: signalling precedes hole punching.
func OpenSignalStream(ctx context.Context, h host.Host, target peer.ID, proto protocol.ID) (network.Stream, error) {
	stream, err := openStream(ctx, h, target, proto, streamOpenTimeout, "signal")
	if err != nil {
		return nil, fmt.Errorf("open %s stream to %s: %w", proto, target, err)
	}
	return stream, nil
}

// OpenControlStream never dials: a redial could resurrect a peer the host just disconnected.
func OpenControlStream(ctx context.Context, h host.Host, target peer.ID, proto protocol.ID) (network.Stream, error) {
	return OpenSignalStream(network.WithNoDial(ctx, "mtunnel:control"), h, target, proto)
}

func openDirectStream(ctx context.Context, h host.Host, target peer.ID, proto protocol.ID, timeout time.Duration, diagnostic bool) (network.Stream, error) {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stream, firstErr := openStream(waitCtx, h, target, proto, timeout, "")
	if firstErr == nil {
		return stream, nil
	}
	if hasDirectConnection(h, target) {
		return nil, firstErr
	}

	directConnected := make(chan struct{}, 1)
	notify := &network.NotifyBundle{ConnectedF: func(_ network.Network, conn network.Conn) {
		if conn.RemotePeer() == target && !conn.Stat().Limited {
			select {
			case directConnected <- struct{}{}:
			default:
			}
		}
	}}
	h.Network().Notify(notify)
	defer h.Network().StopNotify(notify)
	if hasDirectConnection(h, target) {
		select {
		case directConnected <- struct{}{}:
		default:
		}
	}

	if diagnostic {
		log.Printf("waiting up to %s for a direct connection to peer %s", timeout, target)
	}
	select {
	case <-waitCtx.Done():
		return nil, fmt.Errorf("wait for direct connection to %s: %w (initial stream error: %v)", target, waitCtx.Err(), firstErr)
	case <-directConnected:
		deadline, _ := waitCtx.Deadline()
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("wait for direct connection to %s: %w", target, context.DeadlineExceeded)
		}
		return openStream(waitCtx, h, target, proto, remaining, "")
	}
}

func hasDirectConnection(h host.Host, target peer.ID) bool {
	for _, conn := range h.Network().ConnsToPeer(target) {
		if !conn.Stat().Limited {
			return true
		}
	}
	return false
}

// libp2p records limitedReason, which tells a requested relay stream from a fallback one.
func openStream(ctx context.Context, h host.Host, target peer.ID, proto protocol.ID, timeout time.Duration, limitedReason string) (network.Stream, error) {
	streamCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if limitedReason != "" {
		streamCtx = network.WithAllowLimitedConn(streamCtx, "mtunnel:"+limitedReason)
	}

	stream, err := h.NewStream(streamCtx, target, proto)
	if err != nil {
		return nil, err
	}
	if limitedReason == "" && stream.Conn().Stat().Limited {
		_ = stream.Reset()
		return nil, fmt.Errorf("direct stream unexpectedly opened on limited connection")
	}
	return stream, nil
}
