// Package nat punches a NAT with ICE into a direct net.Conn, which libp2p's DCUtR cannot hand out.
package nat

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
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

type Credentials struct {
	Ufrag      string
	Pwd        string
	Candidates []string // ice.Candidate.Marshal() form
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

// Agent is one punch attempt and not reusable. Closing it or the conn Connect returns releases
// both: pion ties the conn's lifetime to the agent's.
type Agent struct {
	agent *ice.Agent
	cfg   Config

	local       Credentials
	localTypes  []string
	remote      Credentials
	remoteTypes []string
}

func New(ctx context.Context, cfg Config) (*Agent, error) {
	cfg = cfg.withDefaults()
	level := logging.LogLevelDisabled
	if cfg.Diagnostic {
		level = logging.LogLevelInfo
	}
	iceAgent, err := ice.NewAgent(&ice.AgentConfig{
		Urls:              parseSTUNServers(cfg.STUNServers),
		NetworkTypes:      []ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6},
		CandidateTypes:    []ice.CandidateType{ice.CandidateTypeHost, ice.CandidateTypeServerReflexive},
		STUNGatherTimeout: &cfg.GatherTimeout,
		IncludeLoopback:   cfg.includeLoopback,
		LoggerFactory:     &logging.DefaultLoggerFactory{Writer: slogWriter{}, DefaultLogLevel: level},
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
	done := make(chan struct{}, 1)
	if err := a.agent.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			select {
			case done <- struct{}{}:
			default:
			}
		}
	}); err != nil {
		return fmt.Errorf("register ICE candidate handler: %w", err)
	}
	if err := a.agent.GatherCandidates(); err != nil {
		return fmt.Errorf("gather ICE candidates: %w", err)
	}

	gatherCtx, cancel := context.WithTimeout(ctx, a.cfg.GatherTimeout)
	defer cancel()
	select {
	case <-done:
	case <-gatherCtx.Done():
	}

	cands, err := a.agent.GetLocalCandidates()
	if err != nil {
		return fmt.Errorf("read local ICE candidates: %w", err)
	}
	if len(cands) == 0 {
		return errors.Join(errors.New("nat: no ICE candidates gathered"), gatherCtx.Err())
	}
	a.local.Ufrag, a.local.Pwd, err = a.agent.GetLocalUserCredentials()
	if err != nil {
		return fmt.Errorf("read local ICE credentials: %w", err)
	}
	for _, c := range cands {
		a.local.Candidates = append(a.local.Candidates, c.Marshal())
		a.localTypes = append(a.localTypes, c.Type().String())
	}
	return nil
}

func (a *Agent) Local() Credentials { return a.local }

func (a *Agent) AddRemote(remote Credentials) error {
	if remote.Ufrag == "" || remote.Pwd == "" {
		return errors.New("nat: peer sent no ICE credentials")
	}
	for _, raw := range remote.Candidates {
		candidate, err := ice.UnmarshalCandidate(raw)
		if err != nil || a.agent.AddRemoteCandidate(candidate) != nil {
			continue
		}
		a.remoteTypes = append(a.remoteTypes, candidate.Type().String())
	}
	if len(a.remoteTypes) == 0 {
		return errors.New("nat: no usable remote ICE candidates")
	}
	a.remote = remote
	return nil
}

// Connect returns the punched conn, one datagram per Read or Write. Its deadline setters are
// stubs, so only closing it releases a blocked Read. Exactly one side, the client, is controlling.
func (a *Agent) Connect(ctx context.Context, controlling bool) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()

	role, connect := "controlled", a.agent.Accept
	if controlling {
		role, connect = "controlling", a.agent.Dial
	}
	start := time.Now()
	conn, err := connect(ctx, a.remote.Ufrag, a.remote.Pwd)
	a.logPunch(role, time.Since(start), err)
	if err != nil {
		return nil, fmt.Errorf("ICE connect as %s: %w", role, err)
	}
	return stunSafeConn{conn}, nil
}

// stunSafeConn drops a packet that pion would take for STUN: pion refuses to write one, and a
// write error ends a QUIC connection, while a dropped packet is only retransmitted.
type stunSafeConn struct{ net.Conn }

func (c stunSafeConn) Write(p []byte) (int, error) {
	if stun.IsMessage(p) {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (a *Agent) Close() error { return a.agent.Close() }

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

// slogWriter keeps pion's plain-text logs out of the JSON stream.
type slogWriter struct{}

func (slogWriter) Write(p []byte) (int, error) {
	slog.Debug("tunnel_nat_ice", "message", strings.TrimSpace(string(p)))
	return len(p), nil
}
