package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"time"

	"mtunnel-libp2p/internal/carrier"
	"mtunnel-libp2p/internal/endpoint"
	"mtunnel-libp2p/internal/nat"
	"mtunnel-libp2p/internal/p2p"
)

// errRungCommit: the host may already own the rung, so the session ends instead of falling to the floor.
var errRungCommit = errors.New("tunnel rung commit failed")

var errUnsupportedTier = errors.New("tier not implemented by this build")

const (
	outcomeFailed             = "failed"
	outcomePunchFailed        = "punch-failed"
	outcomeRequestFailed      = "request-failed"
	outcomeSubstrateAbandoned = "substrate-abandoned"
	outcomeUnsupported        = "unsupported"
)

func outcomeOf(err error) string {
	switch {
	case errors.Is(err, carrier.ErrSubstrateAbandoned):
		return outcomeSubstrateAbandoned
	case errors.Is(err, errUnsupportedTier):
		return outcomeUnsupported
	default:
		return outcomeFailed
	}
}

type punchAgent interface {
	Local() nat.Credentials
	AddRemote(remote nat.Credentials) error
	Connect(ctx context.Context, controlling bool) (net.Conn, error)
	Close() error
}

type punchFactory func(ctx context.Context, cfg nat.Config) (punchAgent, error)

func newPunchAgent(ctx context.Context, cfg nat.Config) (punchAgent, error) {
	agent, err := nat.New(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return agent, nil
}

// Every credential is generated whatever the mode: a withheld one would force the floor needlessly.
type cascadeEnv struct {
	opts     Options
	ident    carrier.Identity
	carriers []carrier.Carrier
	datagram bool
	newAgent punchFactory
}

func newCascadeEnv(opts Options, datagram bool) (cascadeEnv, error) {
	ident, err := carrier.NewIdentity()
	if err != nil {
		return cascadeEnv{}, err
	}
	cfg := carrier.Config{HandshakeTimeout: opts.HandshakeTimeout, Diagnostic: opts.P2P.Diagnostic}
	return cascadeEnv{opts: opts, ident: ident, carriers: carrier.All(ident, cfg), datagram: datagram, newAgent: newPunchAgent}, nil
}

// The agent owns the substrate the link runs on, so it is released last. Both are zero on the floor.
type plane struct {
	id    carrier.ID
	link  carrier.Link
	agent punchAgent
}

func (p plane) close() error {
	var errs []error
	if p.link.Close != nil {
		errs = append(errs, p.link.Close())
	}
	if p.agent != nil {
		errs = append(errs, p.agent.Close())
	}
	return errors.Join(errs...)
}

var floor = plane{id: carrier.Libp2p}

func forcedTier(mode p2p.TunnelMode) (carrier.ID, bool) {
	switch mode {
	case p2p.TunnelWireGuard:
		return carrier.WireGuard, true
	case p2p.TunnelQUIC:
		return carrier.QUIC, true
	default:
		return "", false
	}
}

func (e cascadeEnv) rung(ctx context.Context, id carrier.ID, start rungStart, substrate net.Conn, peer carrier.Peer) (carrier.Link, error) {
	for _, c := range e.carriers {
		if c.ID() == id {
			return start(c, ctx, substrate, peer)
		}
	}
	return carrier.Link{}, fmt.Errorf("%w: %q", errUnsupportedTier, id)
}

type rungStart func(carrier.Carrier, context.Context, net.Conn, carrier.Peer) (carrier.Link, error)

func (e cascadeEnv) hello() Hello {
	mode := e.opts.P2P.TunnelMode
	required, forced := forcedTier(mode)
	var tiers []carrier.ID
	for _, c := range e.carriers {
		if (forced && c.ID() == required) || (!forced && mode != p2p.TunnelLibp2p) {
			tiers = append(tiers, c.ID())
		}
	}
	return Hello{
		SupportedTiers:  append(tiers, carrier.Libp2p),
		WireGuardPubKey: e.ident.WireGuardPublic,
		RequiredTier:    required,
		PunchAttempts:   e.punchAttempts(),
	}
}

func (e cascadeEnv) punchAttempts() uint8 {
	if e.opts.PunchAttempts == 0 {
		return DefaultPunchAttempts
	}
	return e.opts.PunchAttempts
}

func exchangeHello(ctx context.Context, x *Exchange, local Hello, timeout time.Duration) (carrier.ID, Hello, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return x.Negotiate(ctx, local)
}

// Auto mode falls back to the floor; a forced or required tier fails. s survives as the control link.
func (e cascadeEnv) negotiateClient(ctx context.Context, s endpoint.Stream, target string, tokenKey [32]byte) (p plane, err error) {
	p = floor
	defer func() { logTierSelected(p.id) }()

	x := NewExchange(s)
	local := e.hello()
	_, peerHello, err := exchangeHello(ctx, x, local, negotiateTimeout)
	if err != nil {
		_ = s.Reset()
		return floor, fmt.Errorf("negotiate tunnel tier with %s: %w", target, err)
	}
	if tokenKey != ([32]byte{}) && peerHello.WireGuardPubKey != tokenKey {
		log.Printf("Host %s advertised a WireGuard key differing from the token's copy; using the negotiated key", target)
	}
	cascade, err := RequiredCascade(local, peerHello)
	if err != nil {
		_ = s.Reset()
		return floor, fmt.Errorf("resolve tunnel tier with %s: %w", target, err)
	}
	if cascade[0] == carrier.Libp2p {
		return floor, nil
	}

	required := TierRequired(local, peerHello)
	p, err = e.climb(ctx, x, peerHello, cascade, target, required)
	if err == nil {
		return p, nil
	}
	if p.id != carrier.Libp2p {
		_ = s.Reset()
	}
	switch {
	case errors.Is(err, errRungCommit):
		return floor, fmt.Errorf("commit tunnel tier with %s: %w", target, err)
	case required:
		return floor, fmt.Errorf("tunnel mode %s forced but unavailable: %w", e.opts.P2P.TunnelMode, err)
	}
	log.Printf("No tunnel tier above the floor came up with %s, using %s tier: %v", target, carrier.Libp2p, err)
	return floor, nil
}

// climb punches once and runs each rung on that substrate; a failure yields the floor only while the stream is in step.
func (e cascadeEnv) climb(ctx context.Context, x *Exchange, peerHello Hello, cascade []carrier.ID, target string, required bool) (plane, error) {
	start := time.Now()
	punched, err := e.punch(ctx, x, true, target, EffectivePunchAttempts(e.punchAttempts(), peerHello.PunchAttempts))
	if err != nil {
		logFallback(cascade[0], outcomePunchFailed, start, err)
		return plane{}, err
	}
	peer := punched.peer(e.datagram, peerHello)

	var lastErr error
	for _, id := range cascade {
		if id == carrier.Libp2p {
			break
		}
		start := time.Now()
		if err := askHost(ctx, x, Attempt{Tier: id}); err != nil {
			logFallback(id, outcomeRequestFailed, start, err)
			_ = punched.agent.Close()
			return plane{}, err
		}
		link, err := e.rung(ctx, id, carrier.Carrier.Dial, punched.conn, peer)
		if err != nil {
			logFallback(id, outcomeOf(err), start, err)
			lastErr = err
			// A closed substrate fails every later rung for reasons unrelated to it.
			if errors.Is(err, carrier.ErrSubstrateAbandoned) {
				break
			}
			continue
		}
		if err := askHost(ctx, x, Attempt{Tier: id, Commit: true}); err != nil {
			_ = link.Close()
			_ = punched.agent.Close()
			return plane{}, fmt.Errorf("%w for %s: %v", errRungCommit, id, err)
		}
		return plane{id: id, link: link, agent: punched.agent}, nil
	}

	// A host that requires an upper tier left the floor unregistered; never claim it.
	var fell plane
	if !required && sendAttempt(ctx, x, Attempt{Tier: carrier.Libp2p}) == nil {
		fell = floor
	}
	_ = punched.agent.Close()
	if lastErr == nil {
		lastErr = errors.New("no tunnel tier above the floor was attempted")
	}
	return fell, lastErr
}

// The host's echo guarantees the previous rung is torn down before the next starts on the shared substrate.
func askHost(ctx context.Context, x *Exchange, a Attempt) error {
	ctx, cancel := context.WithTimeout(ctx, negotiateTimeout)
	defer cancel()
	ack, err := swap(ctx, x, a, "attempt")
	if err == nil && ack != a {
		err = fmt.Errorf("host acknowledged %+v for %+v", ack, a)
	}
	return err
}

// The caller resets the stream on error; an error with the floor plane means the session goes on there.
func (e cascadeEnv) negotiateHost(ctx context.Context, x *Exchange, remote string) (plane, error) {
	local := e.hello()
	selected, peerHello, err := exchangeHello(ctx, x, local, negotiateTimeout)
	if err != nil {
		return plane{}, err
	}
	if selected == carrier.Libp2p {
		return floor, nil
	}

	start := time.Now()
	punched, err := e.punch(ctx, x, false, remote, EffectivePunchAttempts(e.punchAttempts(), peerHello.PunchAttempts))
	if err != nil {
		logFallback(selected, outcomePunchFailed, start, err)
		return hostFallback(local, peerHello), err
	}
	p, err := e.serve(ctx, x, punched, punched.peer(e.datagram, peerHello))
	if err != nil || p.id == carrier.Libp2p {
		_ = punched.agent.Close()
	}
	if err != nil {
		return hostFallback(local, peerHello), err
	}
	return p, nil
}

func hostFallback(local, peer Hello) plane {
	if TierRequired(local, peer) {
		return plane{}
	}
	return floor
}

func (e cascadeEnv) serve(ctx context.Context, x *Exchange, punched punchResult, peer carrier.Peer) (plane, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, negotiateTimeout)
	a, err := x.ReceiveAttempt(attemptCtx)
	cancel()
	for err == nil {
		if a.Tier == carrier.Libp2p {
			return floor, nil
		}
		if a.Commit {
			return plane{}, fmt.Errorf("commit for tier %q that is not being served", a.Tier)
		}
		// Ack before Serve: a QUIC Serve blocks until the client dials, which it does only after the ack.
		if err := sendAttempt(ctx, x, a); err != nil {
			return plane{}, err
		}

		start := time.Now()
		link, serveErr := e.rung(ctx, a.Tier, carrier.Carrier.Serve, punched.conn, peer)
		if serveErr != nil {
			// Nothing is signalled: the client runs the same rung and finds out itself.
			logFallback(a.Tier, outcomeOf(serveErr), start, serveErr)
			if errors.Is(serveErr, carrier.ErrSubstrateAbandoned) {
				return plane{}, serveErr
			}
			// Unbounded: the client's handshake timeout may exceed ours.
			a, err = x.ReceiveAttempt(ctx)
			continue
		}
		logTierSelected(a.Tier)

		var next Attempt
		next, err = x.ReceiveAttempt(ctx)
		if err == nil && next == (Attempt{Tier: a.Tier, Commit: true}) {
			if err := sendAttempt(ctx, x, next); err != nil {
				_ = link.Close()
				return plane{}, fmt.Errorf("acknowledge committed tier %q: %w", a.Tier, err)
			}
			return plane{id: a.Tier, link: link, agent: punched.agent}, nil
		}
		closeErr := link.Close()
		if err == nil && next.Commit {
			err = fmt.Errorf("commit tier %q for active tier %q", next.Tier, a.Tier)
		} else if err == nil && errors.Is(closeErr, carrier.ErrSubstrateAbandoned) {
			err = closeErr
		}
		a = next
	}
	return plane{}, err
}

func sendAttempt(ctx context.Context, x *Exchange, a Attempt) error {
	ctx, cancel := context.WithTimeout(ctx, negotiateTimeout)
	defer cancel()
	return x.SendAttempt(ctx, a)
}

// conn is a view onto agent's sockets, so agent must outlive it.
type punchResult struct {
	conn            net.Conn
	agent           punchAgent
	peerFingerprint [32]byte
}

func (r punchResult) peer(datagram bool, peerHello Hello) carrier.Peer {
	return carrier.Peer{Datagram: datagram, WireGuardKey: peerHello.WireGuardPubKey, QUICFingerprint: r.peerFingerprint}
}

// errNegotiateStream: a punch failure on the stream itself cannot be retried over it.
var errNegotiateStream = errors.New("negotiate stream failed")

// punch is lockstep: each side knows only its own ICE verdict, so both swap a PunchOutcome and keep
// a substrate only if both landed one; otherwise one side would send an Attempt while the other gathers.
func (e cascadeEnv) punch(ctx context.Context, x *Exchange, controlling bool, peerID string, attempts uint8) (punchResult, error) {
	attempts = max(attempts, 1)
	for attempt := uint8(1); ; attempt++ {
		result, err := e.punchOnce(ctx, x, controlling)
		if attempts == 1 || errors.Is(err, errNegotiateStream) {
			return result, err
		}

		outcomeCtx, cancel := context.WithTimeout(ctx, punchExchangeTimeout)
		agreed, swapErr := x.ExchangePunchOutcome(outcomeCtx, err == nil)
		cancel()
		if swapErr == nil && agreed {
			return result, nil
		}
		if result.agent != nil {
			_ = result.agent.Close()
		}
		if swapErr != nil {
			return punchResult{}, fmt.Errorf("%w: %w", errNegotiateStream, swapErr)
		}
		if err == nil {
			err = errors.New("peer's punch did not land")
		}
		if attempt >= attempts {
			return punchResult{}, err
		}
		slog.Warn("tunnel_punch_retry", "attempt", attempt, "attempts", attempts, "peer", peerID, "error", err.Error())
	}
}

func (e cascadeEnv) punchOnce(ctx context.Context, x *Exchange, controlling bool) (r punchResult, err error) {
	agent, err := e.newAgent(ctx, nat.Config{
		STUNServers:   e.opts.STUNServers,
		Timeout:       e.opts.PunchTimeout,
		GatherTimeout: e.opts.PunchGatherTimeout,
		Diagnostic:    e.opts.P2P.Diagnostic,
	})
	defer func() {
		if err != nil && agent != nil {
			_ = agent.Close()
		}
	}()
	var local nat.Credentials
	if err == nil {
		local = agent.Local()
	}

	// Sent even after a gather failure: empty credentials tell the blocked peer to give up now.
	exchangeCtx, cancel := context.WithTimeout(ctx, punchExchangeTimeout)
	defer cancel()
	peerInfo, exchangeErr := swap(exchangeCtx, x, toPunchInfo(local, e.ident.Fingerprint), "punch info")
	switch remote := fromPunchInfo(peerInfo); {
	case exchangeErr != nil:
		return r, fmt.Errorf("%w: %w", errNegotiateStream, exchangeErr)
	case err != nil:
		return r, err
	case !remote.Valid():
		return r, errors.New("peer reported no usable ICE credentials")
	default:
		err = agent.AddRemote(remote)
	}
	if err != nil {
		return r, err
	}
	if r.conn, err = agent.Connect(ctx, controlling); err != nil {
		return punchResult{}, err
	}
	r.agent = agent
	copy(r.peerFingerprint[:], peerInfo.QUICCertFingerprint)
	return r, nil
}

func toPunchInfo(c nat.Credentials, fingerprint [32]byte) PunchInfo {
	return PunchInfo{
		ICEUfrag:            c.Ufrag,
		ICEPwd:              c.Pwd,
		ICECandidates:       c.Candidates,
		QUICCertFingerprint: append([]byte(nil), fingerprint[:]...),
	}
}

func fromPunchInfo(info PunchInfo) nat.Credentials {
	return nat.Credentials{Ufrag: info.ICEUfrag, Pwd: info.ICEPwd, Candidates: info.ICECandidates}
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
