package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"slices"
	"time"

	"mtunnel-libp2p/internal/carrier"
	"mtunnel-libp2p/internal/nat"
	"mtunnel-libp2p/internal/p2p"
)

// errRungCommit: the host may already own the rung, so the session ends instead of falling to the floor.
var errRungCommit = errors.New("tunnel rung commit failed")

// errNegotiateStream: a punch failure on the stream itself cannot be retried over it.
var errNegotiateStream = errors.New("negotiate stream failed")

type punchAgent interface {
	Local() nat.Credentials
	AddRemote(remote nat.Credentials) error
	Connect(ctx context.Context, controlling bool) (*nat.Substrate, error)
	Close() error
}

type punchFactory func(ctx context.Context, cfg nat.Config) (punchAgent, error)

type cascadeEnv struct {
	opts     Options
	carriers []carrier.Carrier
	newAgent punchFactory
}

func newCascadeEnv(opts Options) (cascadeEnv, error) {
	if opts.PunchAttempts == 0 {
		opts.PunchAttempts = DefaultPunchAttempts
	}
	carriers, err := carrier.All(carrier.Config{HandshakeTimeout: opts.HandshakeTimeout, Diagnostic: opts.P2P.Diagnostic})
	newAgent := func(ctx context.Context, cfg nat.Config) (punchAgent, error) {
		agent, err := nat.New(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return agent, nil
	}
	return cascadeEnv{opts: opts, carriers: carriers, newAgent: newAgent}, err
}

// The agent owns the substrate the pipe runs on, so it is released last. On the floor both start
// zero; the session then sets pipe to a floor pipe.
type plane struct {
	id    carrier.ID
	pipe  carrier.Pipe
	agent punchAgent
}

func (p plane) close() error {
	var errs []error
	if p.pipe != nil {
		errs = append(errs, p.pipe.Close())
	}
	if p.agent != nil {
		errs = append(errs, p.agent.Close())
	}
	return errors.Join(errs...)
}

var floor = plane{id: carrier.Libp2p}

// forcedTiers are the modes that pin one upper tier and never fall back.
var forcedTiers = map[p2p.TunnelMode]carrier.ID{p2p.TunnelWireGuard: carrier.WireGuard, p2p.TunnelQUIC: carrier.QUIC}

// lookup only sees tiers from a cascade, which both Hellos built from their own carriers.
func (e cascadeEnv) lookup(id carrier.ID) carrier.Carrier {
	i := slices.IndexFunc(e.carriers, func(c carrier.Carrier) bool { return c.ID() == id })
	return e.carriers[i]
}

func (e cascadeEnv) hello() Hello {
	mode := e.opts.P2P.TunnelMode
	required, forced := forcedTiers[mode]
	h := Hello{Credentials: map[carrier.ID][]byte{}, RequiredTier: required, PunchAttempts: e.opts.PunchAttempts}
	for _, c := range e.carriers {
		if (forced && c.ID() == required) || (!forced && mode != p2p.TunnelLibp2p) {
			h.SupportedTiers = append(h.SupportedTiers, c.ID())
			h.Credentials[c.ID()] = c.Credential()
		}
	}
	h.SupportedTiers = append(h.SupportedTiers, carrier.Libp2p)
	return h
}

// agree swaps Hellos; both sides resolve the same cascade from them with no further round trip.
func (e cascadeEnv) agree(ctx context.Context, rw io.ReadWriter) (peer Hello, cascade []carrier.ID, err error) {
	local := e.hello()
	ctx, cancel := context.WithTimeout(ctx, negotiateTimeout)
	defer cancel()
	if err = swap(ctx, rw, local, &peer); err != nil {
		return peer, nil, err
	}
	cascade, err = RequiredCascade(local, peer)
	return peer, cascade, err
}

// negotiateClient settles the tier over s, which survives as the control link. Auto mode falls back
// to the floor; a required tier fails instead.
func (e cascadeEnv) negotiateClient(ctx context.Context, s stream, target string) (plane, error) {
	peer, cascade, err := e.agree(ctx, s)
	if err != nil {
		_ = s.Reset()
		return plane{}, fmt.Errorf("negotiate tunnel tier with %s: %w", target, err)
	}
	if cascade[0] == carrier.Libp2p {
		return floor, nil
	}
	p, err := e.climb(ctx, s, peer, cascade, target)
	if err == nil {
		return p, nil
	}
	if p.id != carrier.Libp2p {
		_ = s.Reset()
	}
	if errors.Is(err, errRungCommit) || !slices.Contains(cascade, carrier.Libp2p) {
		return plane{}, fmt.Errorf("no tunnel tier with %s: %w", target, err)
	}
	log.Printf("No tunnel tier above the floor came up with %s, using %s tier: %v", target, carrier.Libp2p, err)
	return floor, nil
}

// climb punches once and runs each rung on its own lease of that substrate. It returns the floor
// with the last rung's error once the host has been told, so the stream is still in step.
func (e cascadeEnv) climb(ctx context.Context, rw io.ReadWriter, peer Hello, cascade []carrier.ID, target string) (plane, error) {
	start := time.Now()
	agent, sub, err := e.punch(ctx, rw, true, target, peer.PunchAttempts)
	if err != nil {
		logFallback(cascade[0], "punch-failed", start, err)
		return plane{}, err
	}
	for _, id := range cascade {
		start := time.Now()
		if id == carrier.Libp2p {
			// Only an unrequired cascade reaches the floor: a host requiring a tier never registers it.
			if sendAttempt(ctx, rw, Attempt{Tier: id}) == nil {
				_ = agent.Close()
				return floor, err
			}
			break
		}
		if err = askHost(ctx, rw, Attempt{Tier: id}); err != nil {
			logFallback(id, "request-failed", start, err)
			break
		}
		var pipe carrier.Pipe
		if pipe, err = e.lookup(id).Dial(ctx, sub.Lease(), peer.Credentials[id]); err != nil {
			logFallback(id, "failed", start, err)
			continue
		}
		if commitErr := askHost(ctx, rw, Attempt{Tier: id, Commit: true}); commitErr != nil {
			_ = pipe.Close()
			err = fmt.Errorf("%w for %s: %v", errRungCommit, id, commitErr)
			break
		}
		return plane{id: id, pipe: pipe, agent: agent}, nil
	}
	_ = agent.Close()
	return plane{}, err
}

// The host's echo guarantees the previous rung is torn down before the next starts on the substrate.
func askHost(ctx context.Context, rw io.ReadWriter, a Attempt) error {
	ctx, cancel := context.WithTimeout(ctx, negotiateTimeout)
	defer cancel()
	var ack Attempt
	if err := swap(ctx, rw, a, &ack); err != nil {
		return err
	}
	if ack != a {
		return fmt.Errorf("host acknowledged %+v for %+v", ack, a)
	}
	return nil
}

func sendAttempt(ctx context.Context, w io.Writer, a Attempt) error {
	ctx, cancel := context.WithTimeout(ctx, negotiateTimeout)
	defer cancel()
	return send(ctx, w, a)
}

// negotiateHost serves the client's climb. The caller resets rw on error; an error with the floor
// plane means the session goes on there.
func (e cascadeEnv) negotiateHost(ctx context.Context, rw io.ReadWriter, remote string) (p plane, err error) {
	peer, cascade, err := e.agree(ctx, rw)
	if err != nil {
		return plane{}, err
	}
	if cascade[0] == carrier.Libp2p {
		return floor, nil
	}
	fallback := plane{}
	if slices.Contains(cascade, carrier.Libp2p) {
		fallback = floor
	}
	start := time.Now()
	agent, sub, err := e.punch(ctx, rw, false, remote, peer.PunchAttempts)
	if err != nil {
		logFallback(cascade[0], "punch-failed", start, err)
		return fallback, err
	}
	defer func() {
		if p.agent == nil {
			_ = agent.Close()
		}
	}()

	var a Attempt
	attemptCtx, cancel := context.WithTimeout(ctx, negotiateTimeout)
	err = receive(attemptCtx, rw, &a)
	cancel()
	for err == nil {
		if a.Tier == carrier.Libp2p {
			return floor, nil
		}
		if a.Commit || !slices.Contains(cascade, a.Tier) {
			return fallback, fmt.Errorf("attempt %+v out of turn", a)
		}
		// Ack before Serve: a QUIC Serve blocks until the client dials, which it does only after the ack.
		if err := sendAttempt(ctx, rw, a); err != nil {
			return fallback, err
		}
		start := time.Now()
		pipe, serveErr := e.lookup(a.Tier).Serve(ctx, sub.Lease(), peer.Credentials[a.Tier])
		if serveErr != nil {
			// Nothing is signalled: the client runs the same rung and finds out itself. The wait for
			// its next Attempt is unbounded: the client's handshake timeout may exceed ours.
			logFallback(a.Tier, "failed", start, serveErr)
			err = receive(ctx, rw, &a)
			continue
		}
		var next Attempt
		if err = receive(ctx, rw, &next); err == nil && next == (Attempt{Tier: a.Tier, Commit: true}) {
			if err := sendAttempt(ctx, rw, next); err != nil {
				_ = pipe.Close()
				return fallback, fmt.Errorf("acknowledge committed tier %q: %w", a.Tier, err)
			}
			return plane{id: a.Tier, pipe: pipe, agent: agent}, nil
		}
		_ = pipe.Close()
		a = next
	}
	return fallback, err
}

// punch is lockstep: each side knows only its own ICE verdict, so both swap a PunchOutcome and keep
// a substrate only if both landed one; otherwise one side would send an Attempt while the other
// gathers. sub belongs to agent, so agent must outlive every lease of it.
func (e cascadeEnv) punch(ctx context.Context, rw io.ReadWriter, controlling bool, peerID string, peerAttempts uint8) (punchAgent, *nat.Substrate, error) {
	attempts := EffectivePunchAttempts(e.opts.PunchAttempts, peerAttempts)
	for attempt := uint8(1); ; attempt++ {
		agent, sub, err := e.punchOnce(ctx, rw, controlling)
		if attempts == 1 || errors.Is(err, errNegotiateStream) {
			return agent, sub, err
		}
		var peer PunchOutcome
		outcomeCtx, cancel := context.WithTimeout(ctx, punchExchangeTimeout)
		swapErr := swap(outcomeCtx, rw, PunchOutcome{OK: err == nil}, &peer)
		cancel()
		if swapErr == nil && err == nil && peer.OK {
			return agent, sub, nil
		}
		if agent != nil {
			_ = agent.Close()
		}
		switch {
		case swapErr != nil:
			return nil, nil, fmt.Errorf("%w: %w", errNegotiateStream, swapErr)
		case err == nil:
			err = errors.New("peer's punch did not land")
		}
		if attempt >= attempts {
			return nil, nil, err
		}
		slog.Warn("tunnel_punch_retry", "attempt", attempt, "attempts", attempts, "peer", peerID, "error", err.Error())
	}
}

func (e cascadeEnv) punchOnce(ctx context.Context, rw io.ReadWriter, controlling bool) (punchAgent, *nat.Substrate, error) {
	agent, err := e.newAgent(ctx, nat.Config{
		STUNServers:   e.opts.STUNServers,
		Timeout:       e.opts.PunchTimeout,
		GatherTimeout: e.opts.PunchGatherTimeout,
		Diagnostic:    e.opts.P2P.Diagnostic,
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
	var sub *nat.Substrate
	switch {
	case swapErr != nil:
		err = fmt.Errorf("%w: %w", errNegotiateStream, swapErr)
	case err == nil:
		if err = agent.AddRemote(nat.Credentials{Ufrag: info.ICEUfrag, Pwd: info.ICEPwd, Candidates: info.ICECandidates}); err == nil {
			sub, err = agent.Connect(ctx, controlling)
		}
	}
	if err != nil {
		if agent != nil {
			_ = agent.Close()
		}
		return nil, nil, err
	}
	return agent, sub, nil
}

func logFallback(id carrier.ID, outcome string, start time.Time, cause error) {
	slog.Warn("tunnel_tier_fallback",
		"tier", string(id),
		"outcome", outcome,
		"duration_ms", time.Since(start).Milliseconds(),
		"error", cause.Error(),
	)
}

func logTierSelected(id carrier.ID) {
	slog.Info("tunnel_tier_selected", "tier", string(id))
}
