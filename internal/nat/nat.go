// Package nat punches a NAT with ICE into a direct net.Conn, which libp2p's DCUtR cannot hand out.
package nat

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/logging"
	"github.com/pion/stun/v3"
)

var DefaultSTUNServers = []string{
	"stun:stun.l.google.com:19302",
	"stun:stun1.l.google.com:19302",
	"stun:stun.cloudflare.com:3478",
}

const DefaultTimeout = 8 * time.Second

// Past a second, gathering only waits on unreachable servers while the peer blocks on our PunchInfo.
const DefaultGatherTimeout = 3 * time.Second

// MaxRemoteCandidates bounds the parsing and checking work a peer can induce.
const MaxRemoteCandidates = 64

var ErrNoRemote = errors.New("nat: remote credentials not set")

type Credentials struct {
	Ufrag      string
	Pwd        string
	Candidates []string // ice.Candidate.Marshal() form
}

func (c Credentials) Valid() bool {
	return c.Ufrag != "" && c.Pwd != "" && len(c.Candidates) > 0
}

type Config struct {
	STUNServers   []string      // nil: DefaultSTUNServers; empty: host candidates only
	Timeout       time.Duration // zero: DefaultTimeout
	GatherTimeout time.Duration // zero: min(Timeout, DefaultGatherTimeout)
	Diagnostic    bool

	includeLoopback bool // tests only: two agents in one process
}

func (c Config) withDefaults() Config {
	if c.STUNServers == nil {
		c.STUNServers = DefaultSTUNServers
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.GatherTimeout <= 0 {
		c.GatherTimeout = min(c.Timeout, DefaultGatherTimeout)
	}
	return c
}

// Agent is one punch attempt and not reusable; Close also releases Connect's conn.
type Agent struct {
	agent *ice.Agent
	cfg   Config

	local       Credentials
	localTypes  []string
	remote      Credentials
	remoteTypes []string
	hasRemote   bool

	mu   sync.Mutex
	conn *deadlineConn

	closeOnce sync.Once
	closeErr  error
}

func New(ctx context.Context, cfg Config) (*Agent, error) {
	cfg = cfg.withDefaults()
	iceAgent, err := ice.NewAgent(&ice.AgentConfig{
		Urls:              parseSTUNServers(cfg.STUNServers),
		NetworkTypes:      []ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6},
		CandidateTypes:    []ice.CandidateType{ice.CandidateTypeHost, ice.CandidateTypeServerReflexive},
		STUNGatherTimeout: &cfg.GatherTimeout,
		IncludeLoopback:   cfg.includeLoopback,
		LoggerFactory:     logFactory(cfg.Diagnostic),
	})
	if err != nil {
		return nil, fmt.Errorf("create ICE agent: %w", err)
	}
	agent := &Agent{agent: iceAgent, cfg: cfg}
	if err := agent.gather(ctx); err != nil {
		_ = iceAgent.Close()
		return nil, err
	}
	return agent, nil
}

func (a *Agent) gather(ctx context.Context) error {
	var (
		mu    sync.Mutex
		cands []ice.Candidate
		once  sync.Once
	)
	done := make(chan struct{})
	if err := a.agent.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			once.Do(func() { close(done) })
			return
		}
		mu.Lock()
		cands = append(cands, c)
		mu.Unlock()
	}); err != nil {
		return fmt.Errorf("register ICE candidate handler: %w", err)
	}
	if err := a.agent.GatherCandidates(); err != nil {
		return fmt.Errorf("gather ICE candidates: %w", err)
	}

	gatherCtx, cancel := context.WithTimeout(ctx, a.cfg.GatherTimeout)
	defer cancel()
	partial := false
	select {
	case <-done:
	case <-gatherCtx.Done():
		partial = true
	}

	mu.Lock()
	marshalled := make([]string, len(cands))
	types := make([]string, len(cands))
	for i, c := range cands {
		marshalled[i] = c.Marshal()
		types[i] = c.Type().String()
	}
	mu.Unlock()

	if len(marshalled) == 0 {
		if partial {
			return fmt.Errorf("gather ICE candidates: %w", gatherCtx.Err())
		}
		return errors.New("nat: no ICE candidates gathered")
	}
	ufrag, pwd, err := a.agent.GetLocalUserCredentials()
	if err != nil {
		return fmt.Errorf("read local ICE credentials: %w", err)
	}
	a.local = Credentials{Ufrag: ufrag, Pwd: pwd, Candidates: marshalled}
	a.localTypes = types
	return nil
}

func (a *Agent) Local() Credentials { return a.local }

func (a *Agent) AddRemote(remote Credentials) error {
	if remote.Ufrag == "" || remote.Pwd == "" {
		return fmt.Errorf("%w: peer sent no ICE credentials", ErrNoRemote)
	}
	candidates := remote.Candidates
	if len(candidates) > MaxRemoteCandidates {
		candidates = candidates[:MaxRemoteCandidates]
	}
	types := make([]string, 0, len(candidates))
	for _, raw := range candidates {
		candidate, err := ice.UnmarshalCandidate(raw)
		if err != nil || a.agent.AddRemoteCandidate(candidate) != nil {
			continue
		}
		types = append(types, candidate.Type().String())
	}
	if len(types) == 0 {
		return fmt.Errorf("%w: no usable remote ICE candidates", ErrNoRemote)
	}
	a.remote, a.remoteTypes, a.hasRemote = remote, types, true
	return nil
}

// Exactly one side, the client, is controlling.
func (a *Agent) Connect(ctx context.Context, controlling bool) (net.Conn, error) {
	if !a.hasRemote {
		return nil, ErrNoRemote
	}
	connectCtx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()

	role, connect := "controlled", a.agent.Accept
	if controlling {
		role, connect = "controlling", a.agent.Dial
	}
	start := time.Now()
	conn, err := connect(connectCtx, a.remote.Ufrag, a.remote.Pwd)
	a.logPunch(role, time.Since(start), err)
	if err != nil {
		return nil, fmt.Errorf("ICE connect as %s: %w", role, err)
	}
	wrapped := withDeadlines(conn)
	a.mu.Lock()
	a.conn = wrapped
	a.mu.Unlock()
	return wrapped, nil
}

// Close stops the wrapper first: closing the agent cannot release a pump parked on its channels.
func (a *Agent) Close() error {
	a.closeOnce.Do(func() {
		a.mu.Lock()
		conn := a.conn
		a.mu.Unlock()
		if conn != nil {
			conn.stop()
		}
		a.closeErr = a.agent.Close()
	})
	return a.closeErr
}

func (a *Agent) logPunch(role string, elapsed time.Duration, cause error) {
	attrs := []any{"outcome", "connected", "role", role, "duration_ms", elapsed.Milliseconds()}
	if cause != nil {
		attrs[1] = "failed"
	}
	if a.cfg.Diagnostic {
		attrs = append(attrs, "local_candidate_types", a.localTypes, "remote_candidate_types", a.remoteTypes)
		if pair, err := a.agent.GetSelectedCandidatePair(); err == nil && pair != nil {
			attrs = append(attrs,
				"selected_local_type", pair.Local.Type().String(),
				"selected_remote_type", pair.Remote.Type().String(),
				"selected_pair", pair.String(),
			)
		}
	}
	if cause != nil {
		slog.Warn("tunnel_nat_punch", append(attrs, "error", cause.Error())...)
		return
	}
	slog.Info("tunnel_nat_punch", attrs...)
}

func parseSTUNServers(servers []string) []*stun.URI {
	uris := make([]*stun.URI, 0, len(servers))
	for _, raw := range servers {
		if uri, err := stun.ParseURI(raw); err == nil {
			uris = append(uris, uri)
		}
	}
	return uris
}

// logFactory keeps pion's plain-text logs out of the JSON stream, demoting info to debug.
type logFactory bool

func (f logFactory) NewLogger(scope string) logging.LeveledLogger {
	return iceLogger{scope: scope, enabled: bool(f)}
}

type iceLogger struct {
	scope   string
	enabled bool
}

func (l iceLogger) Trace(string)              {}
func (l iceLogger) Tracef(string, ...any)     {}
func (l iceLogger) Debug(string)              {}
func (l iceLogger) Debugf(string, ...any)     {}
func (l iceLogger) Info(msg string)           { l.emit(slog.LevelDebug, msg) }
func (l iceLogger) Warn(msg string)           { l.emit(slog.LevelWarn, msg) }
func (l iceLogger) Error(msg string)          { l.emit(slog.LevelError, msg) }
func (l iceLogger) Infof(f string, a ...any)  { l.emitf(slog.LevelDebug, f, a...) }
func (l iceLogger) Warnf(f string, a ...any)  { l.emitf(slog.LevelWarn, f, a...) }
func (l iceLogger) Errorf(f string, a ...any) { l.emitf(slog.LevelError, f, a...) }

func (l iceLogger) emit(level slog.Level, msg string) {
	if l.enabled {
		slog.Log(context.Background(), level, "tunnel_nat_ice", "scope", l.scope, "message", msg)
	}
}

func (l iceLogger) emitf(level slog.Level, format string, args ...any) {
	if l.enabled {
		l.emit(level, fmt.Sprintf(format, args...))
	}
}
