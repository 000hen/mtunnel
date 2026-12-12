package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"time"

	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/nat"
	"mtunnel-libp2p/internal/p2p"
	"mtunnel-libp2p/internal/quicnet"
)

// errNegotiateStream: a failure on the negotiate stream itself leaves it out of step, so nothing
// more is negotiated over it.
var errNegotiateStream = errors.New("negotiate stream failed")

// errVerdict: a side that cannot learn its peer's verdict on the punched handshake may be the
// only one still on that path, so the session ends instead of falling to the floor.
var errVerdict = errors.New("punched path verdict swap failed")

type punchAgent interface {
	Local() nat.Credentials
	AddRemote(remote nat.Credentials) error
	// Connect's conn belongs to the agent: closing either releases both.
	Connect(ctx context.Context, controlling bool) (net.Conn, error)
	Close() error
}

type punchFactory func(ctx context.Context, cfg nat.Config) (punchAgent, error)

// negotiator holds one run's QUIC identity, which every session of the run presents.
type negotiator struct {
	opts     Options
	identity quicnet.Identity
	newAgent punchFactory
}

func newNegotiator(opts Options) (negotiator, error) {
	if opts.PunchAttempts == 0 {
		opts.PunchAttempts = DefaultPunchAttempts
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = DefaultHandshakeTimeout
	}
	identity, err := quicnet.NewIdentity()
	if err != nil {
		return negotiator{}, err
	}
	newAgent := func(ctx context.Context, cfg nat.Config) (punchAgent, error) {
		agent, err := nat.New(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return agent, nil
	}
	return negotiator{opts: opts, identity: identity, newAgent: newAgent}, nil
}

func (n negotiator) hello() Hello {
	paths := punchPath | libp2pPath
	switch n.opts.P2P.TunnelMode {
	case p2p.TunnelPunch:
		paths = punchPath
	case p2p.TunnelLibp2p:
		paths = libp2pPath
	}
	return Hello{Paths: paths, Fingerprint: n.identity.Fingerprint, PunchAttempts: n.opts.PunchAttempts, HandshakeTimeout: n.opts.HandshakeTimeout}
}

// peer must come from the Hello received on the negotiate stream: it is the session's trust anchor.
func (n negotiator) quicConfig(peer [32]byte, packetSize uint16, handshakeTimeout time.Duration) quicnet.Config {
	return quicnet.Config{Identity: n.identity, PeerFingerprint: peer, PacketSize: packetSize, HandshakeTimeout: handshakeTimeout}
}

// agree swaps Hellos; both sides compute the same shared paths from them with no further round trip.
func (n negotiator) agree(ctx context.Context, rw io.ReadWriter) (peer Hello, shared pathSet, err error) {
	local := n.hello()
	ctx, cancel := context.WithTimeout(ctx, negotiateTimeout)
	defer cancel()
	if err = swap(ctx, rw, local, &peer); err != nil {
		return peer, 0, err
	}
	if shared = local.Paths & peer.Paths; shared == 0 {
		return peer, 0, fmt.Errorf("no shared path: local paths %#02x, peer paths %#02x", local.Paths, peer.Paths)
	}
	return peer, shared, nil
}

// negotiateClient settles the session's path over s, which survives as the control link, and
// returns the client's QUIC session on it. newFloor opens the client's floor pipe, and is called
// only if the session settles there.
func (n negotiator) negotiateClient(ctx context.Context, s stream, target string, newFloor func() *floorPipe) (Path, *quicnet.Client, error) {
	peer, shared, err := n.agree(ctx, s)
	if err != nil {
		_ = s.Reset()
		return "", nil, fmt.Errorf("negotiate tunnel path with %s: %w", target, err)
	}
	if shared&punchPath != 0 {
		start := time.Now()
		client, stage, err := punched(ctx, n, s, true, peer, target, quicnet.Dial)
		switch {
		case err == nil:
			return PathPunch, client, nil
		case errors.Is(err, errVerdict) || shared&libp2pPath == 0:
			_ = s.Reset()
			return "", nil, fmt.Errorf("no tunnel path with %s: %w", target, err)
		case errors.Is(err, errNegotiateStream):
			_ = s.Reset()
		}
		logFallback(target, stage, start, err)
	}
	client, err := n.floorClient(ctx, newFloor(), peer.Fingerprint)
	if err != nil {
		_ = s.Reset()
		return "", nil, fmt.Errorf("start the %s floor with %s: %w", PathLibp2p, target, err)
	}
	return PathLibp2p, client, nil
}

// floorClient waits for the client's first floor stream before dialing: the floor drops packets
// while no stream is up, and a dropped Initial would wait out a retransmit timer.
func (n negotiator) floorClient(ctx context.Context, floor *floorPipe, peer [32]byte) (*quicnet.Client, error) {
	upCtx, cancel := context.WithTimeout(ctx, floorStartTimeout)
	err := floor.up(upCtx)
	cancel()
	if err != nil {
		_ = floor.Close()
		return nil, fmt.Errorf("open a data stream: %w", err)
	}
	return quicnet.Dial(ctx, floor, n.quicConfig(peer, floorPacketSize, floorHandshakeTimeout))
}

type hostPlane struct {
	path Path
	host *quicnet.Host
}

// negotiateHost serves the client's negotiation over s. floor is the session's floor pipe, which
// the host's QUIC session takes over if the session settles there; the caller resets s on error.
func (n negotiator) negotiateHost(ctx context.Context, s stream, floor *floorPipe, network endpoint.Network, remote string) (hostPlane, error) {
	peer, shared, err := n.agree(ctx, s)
	if err != nil {
		return hostPlane{}, err
	}
	listen := func(ctx context.Context, pipe quicnet.Pipe, cfg quicnet.Config) (*quicnet.Host, error) {
		return quicnet.Listen(ctx, pipe, network, cfg)
	}
	if shared&punchPath != 0 {
		start := time.Now()
		host, stage, err := punched(ctx, n, s, false, peer, remote, listen)
		switch {
		case err == nil:
			_ = floor.Close()
			return hostPlane{path: PathPunch, host: host}, nil
		case errors.Is(err, errVerdict) || shared&libp2pPath == 0:
			return hostPlane{}, err
		case errors.Is(err, errNegotiateStream):
			// A client still punching learns of the desync from the reset and moves to the floor.
			_ = s.Reset()
		}
		logFallback(remote, stage, start, err)
	}
	// The client first waits for its data stream, so the wait for its handshake covers that too.
	host, err := listen(ctx, floor, n.quicConfig(peer.Fingerprint, floorPacketSize, floorStartTimeout+floorHandshakeTimeout))
	if err != nil {
		return hostPlane{}, fmt.Errorf("start the %s floor: %w", PathLibp2p, err)
	}
	return hostPlane{path: PathLibp2p, host: host}, nil
}

// punched punches a path, runs establish over it and settles the verdict on that handshake. On
// failure, stage names the step that failed.
func punched[S io.Closer](ctx context.Context, n negotiator, rw io.ReadWriter, controlling bool, peer Hello, remote string,
	establish func(context.Context, quicnet.Pipe, quicnet.Config) (S, error)) (s S, stage string, err error) {
	var none S
	conn, err := n.punch(ctx, rw, controlling, remote, peer.PunchAttempts)
	if err != nil {
		return none, "punch-failed", err
	}
	// Both wait out the longer bound, so neither gives up on a handshake the other is still running.
	timeout := max(n.opts.HandshakeTimeout, peer.HandshakeTimeout)
	s, err = establish(ctx, quicnet.ConnPipe(conn), n.quicConfig(peer.Fingerprint, punchPacketSize, timeout))
	established := err == nil
	if err = settle(ctx, rw, err); err != nil {
		if established {
			_ = s.Close()
		}
		return none, "handshake-failed", err
	}
	return s, "", nil
}

// settle swaps the punched handshake's verdicts: each side knows only its own, and the path is
// kept only if both completed it. A side whose handshake completed has heard from a peer that is
// at most one flight from completing, so the swap needs no longer bound than any other.
func settle(ctx context.Context, rw io.ReadWriter, handshakeErr error) error {
	ctx, cancel := context.WithTimeout(ctx, negotiateTimeout)
	defer cancel()
	var peer Outcome
	if err := swap(ctx, rw, Outcome{OK: handshakeErr == nil}, &peer); err != nil {
		return fmt.Errorf("%w: %w", errVerdict, err)
	}
	switch {
	case handshakeErr != nil:
		return handshakeErr
	case !peer.OK:
		return errors.New("peer's QUIC handshake failed")
	}
	return nil
}

// punch is lockstep: each side knows only its own ICE verdict, so both swap an Outcome after every
// attempt and keep a conn only if both landed one.
func (n negotiator) punch(ctx context.Context, rw io.ReadWriter, controlling bool, peerID string, peerAttempts uint8) (net.Conn, error) {
	// Both use the smaller request, zero meaning one, so they retry in lockstep.
	attempts := min(max(n.opts.PunchAttempts, 1), max(peerAttempts, 1))
	for attempt := uint8(1); ; attempt++ {
		agent, conn, err := n.punchOnce(ctx, rw, controlling)
		if errors.Is(err, errNegotiateStream) {
			return nil, err
		}
		var peer Outcome
		outcomeCtx, cancel := context.WithTimeout(ctx, punchExchangeTimeout)
		swapErr := swap(outcomeCtx, rw, Outcome{OK: err == nil}, &peer)
		cancel()
		if swapErr == nil && err == nil && peer.OK {
			return conn, nil
		}
		if agent != nil {
			_ = agent.Close()
		}
		switch {
		case swapErr != nil:
			return nil, fmt.Errorf("%w: %w", errNegotiateStream, swapErr)
		case err == nil:
			err = errors.New("peer's punch did not land")
		}
		if attempt >= attempts {
			return nil, err
		}
		slog.Warn("tunnel_punch_retry", "attempt", attempt, "attempts", attempts, "peer", peerID, "error", err.Error())
	}
}

// punchOnce returns the agent only with its conn; on failure it has already closed the agent.
func (n negotiator) punchOnce(ctx context.Context, rw io.ReadWriter, controlling bool) (punchAgent, net.Conn, error) {
	agent, err := n.newAgent(ctx, nat.Config{
		STUNServers:   n.opts.STUNServers,
		Timeout:       n.opts.PunchTimeout,
		GatherTimeout: n.opts.PunchGatherTimeout,
		Diagnostic:    n.opts.P2P.Diagnostic,
	})
	var local nat.Credentials
	if err == nil {
		local = agent.Local()
	}

	// Sent even after a gather failure: empty credentials tell the blocked peer to give up now.
	var info PunchInfo
	exchangeCtx, cancel := context.WithTimeout(ctx, punchExchangeTimeout)
	swapErr := swap(exchangeCtx, rw, PunchInfo{ICEUfrag: local.Ufrag, ICEPwd: local.Pwd, ICECandidates: local.Candidates}, &info)
	cancel()
	var conn net.Conn
	switch {
	case swapErr != nil:
		err = fmt.Errorf("%w: %w", errNegotiateStream, swapErr)
	case err == nil:
		if err = agent.AddRemote(nat.Credentials{Ufrag: info.ICEUfrag, Pwd: info.ICEPwd, Candidates: info.ICECandidates}); err == nil {
			conn, err = agent.Connect(ctx, controlling)
		}
	}
	if err != nil {
		if agent != nil {
			_ = agent.Close()
		}
		return nil, nil, err
	}
	return agent, conn, nil
}

// logFallback reports a punched path that did not come up, once the session moves to the floor.
func logFallback(remote, stage string, start time.Time, cause error) {
	log.Printf("The punched path with %s did not come up, using the %s floor: %v", remote, PathLibp2p, cause)
	slog.Warn("tunnel_tier_fallback",
		"tier", string(PathPunch),
		"outcome", stage,
		"duration_ms", time.Since(start).Milliseconds(),
		"error", cause.Error(),
	)
}

func logTierSelected(path Path) {
	slog.Info("tunnel_tier_selected", "tier", string(path))
}
