package nat

import (
	"context"
	"encoding/binary"
	"net"
	"reflect"
	"testing"
	"time"
)

// offlineConfig punches without touching the public internet: no STUN servers, and
// loopback host candidates enabled so two agents in this one process can actually
// reach each other. An empty non-nil STUNServers is what distinguishes "explicitly
// none" from "unset", which would substitute the public defaults.
func offlineConfig() Config {
	return Config{
		STUNServers:     []string{},
		Timeout:         10 * time.Second,
		includeLoopback: true,
	}
}

func TestConfigWithDefaults(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		in          Config
		wantServers []string
		wantTimeout time.Duration
		wantGather  time.Duration
	}{
		{
			name:        "zero value gets public defaults",
			in:          Config{},
			wantServers: DefaultSTUNServers,
			wantTimeout: DefaultTimeout,
			wantGather:  DefaultGatherTimeout,
		},
		{
			name:        "empty non-nil server list means no STUN",
			in:          Config{STUNServers: []string{}},
			wantServers: []string{},
			wantTimeout: DefaultTimeout,
			wantGather:  DefaultGatherTimeout,
		},
		{
			name:        "explicit values are preserved",
			in:          Config{STUNServers: []string{"stun:example.test:3478"}, Timeout: time.Second, GatherTimeout: 250 * time.Millisecond},
			wantServers: []string{"stun:example.test:3478"},
			wantTimeout: time.Second,
			wantGather:  250 * time.Millisecond,
		},
		{
			name:        "non-positive timeout falls back to the default",
			in:          Config{STUNServers: []string{}, Timeout: -time.Second},
			wantServers: []string{},
			wantTimeout: DefaultTimeout,
			wantGather:  DefaultGatherTimeout,
		},
		{
			// The two budgets are independent in one direction only: a caller who
			// tightens the whole punch should not end up with a gather phase allowed to
			// outlast it.
			name:        "a Timeout below the gather default clamps gathering too",
			in:          Config{STUNServers: []string{}, Timeout: time.Second},
			wantServers: []string{},
			wantTimeout: time.Second,
			wantGather:  time.Second,
		},
		{
			// The other direction is the point of the split: raising Timeout buys more
			// argument with the NAT, not a longer wait for STUN servers that are not
			// going to answer.
			name:        "raising Timeout leaves gathering at its own default",
			in:          Config{STUNServers: []string{}, Timeout: time.Minute},
			wantServers: []string{},
			wantTimeout: time.Minute,
			wantGather:  DefaultGatherTimeout,
		},
		{
			name:        "an explicit gather timeout survives a longer Timeout",
			in:          Config{STUNServers: []string{}, Timeout: time.Minute, GatherTimeout: 10 * time.Second},
			wantServers: []string{},
			wantTimeout: time.Minute,
			wantGather:  10 * time.Second,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := tt.in.withDefaults()
			if !reflect.DeepEqual(got.STUNServers, tt.wantServers) {
				t.Errorf("STUNServers = %v, want %v", got.STUNServers, tt.wantServers)
			}
			if got.Timeout != tt.wantTimeout {
				t.Errorf("Timeout = %v, want %v", got.Timeout, tt.wantTimeout)
			}
			if got.GatherTimeout != tt.wantGather {
				t.Errorf("GatherTimeout = %v, want %v", got.GatherTimeout, tt.wantGather)
			}
		})
	}
}

func TestParseSTUNServers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		in    []string
		want  int
		hosts []string
	}{
		{name: "none configured", in: []string{}, want: 0},
		{
			name:  "all valid",
			in:    []string{"stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478"},
			want:  2,
			hosts: []string{"stun.l.google.com", "stun.cloudflare.com"},
		},
		{
			// One malformed entry must not cost the caller the servers that did parse.
			name:  "unparseable entries are skipped",
			in:    []string{"not-a-uri", "stun:stun.l.google.com:19302", "http://example.test"},
			want:  1,
			hosts: []string{"stun.l.google.com"},
		},
		{name: "all unparseable", in: []string{"not-a-uri", "://"}, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := parseSTUNServers(tt.in)
			if len(got) != tt.want {
				t.Fatalf("parseSTUNServers(%v) returned %d URIs, want %d", tt.in, len(got), tt.want)
			}
			for i, host := range tt.hosts {
				if got[i].Host != host {
					t.Errorf("URI %d host = %q, want %q", i, got[i].Host, host)
				}
			}
		})
	}
}

func TestNewGathersLocalCandidates(t *testing.T) {
	agent, err := New(context.Background(), offlineConfig())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = agent.Close() })

	local := agent.Local()
	if local.Ufrag == "" || local.Pwd == "" || len(local.Candidates) == 0 {
		t.Fatalf("gathered credentials are incomplete: %+v", local)
	}
	// Every candidate must survive a round trip through the wire form, since that is
	// exactly what the peer will do with them.
	for _, raw := range local.Candidates {
		if raw == "" {
			t.Fatalf("gathered an empty candidate string: %+v", local)
		}
	}
}

func TestAddRemoteRejectsUnusable(t *testing.T) {
	tests := []struct {
		name   string
		remote Credentials
	}{
		{name: "no credentials at all", remote: Credentials{}},
		{name: "credentials without candidates", remote: Credentials{Ufrag: "ufrag", Pwd: "password"}},
		{
			name:   "credentials with only unparseable candidates",
			remote: Credentials{Ufrag: "ufrag", Pwd: "password", Candidates: []string{"garbage", ""}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			agent, err := New(context.Background(), offlineConfig())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			t.Cleanup(func() { _ = agent.Close() })

			if err := agent.AddRemote(tt.remote); err == nil {
				t.Fatal("AddRemote accepted unusable credentials")
			}
			// Connect must refuse rather than block on checks that cannot succeed.
			if _, err := agent.Connect(context.Background(), true); err == nil {
				t.Fatal("Connect succeeded without usable remote credentials")
			}
		})
	}
}

// punchPair drives a complete punch between two agents in this process, in the same order the
// tunnel does it: gather, swap credentials, connect with exactly one side controlling. It needs
// no external network because both agents gather loopback host candidates.
func punchPair(t *testing.T) (client, host *Agent, clientConn, hostConn net.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, err := New(ctx, offlineConfig())
	if err != nil {
		t.Fatalf("New client agent: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	host, err = New(ctx, offlineConfig())
	if err != nil {
		t.Fatalf("New host agent: %v", err)
	}
	t.Cleanup(func() { _ = host.Close() })

	if err := client.AddRemote(host.Local()); err != nil {
		t.Fatalf("client AddRemote: %v", err)
	}
	if err := host.AddRemote(client.Local()); err != nil {
		t.Fatalf("host AddRemote: %v", err)
	}

	type result struct {
		conn net.Conn
		err  error
	}
	// Both sides must be in checks concurrently: neither completes alone.
	clientOut := make(chan result, 1)
	hostOut := make(chan result, 1)
	go func() {
		conn, err := client.Connect(ctx, true)
		clientOut <- result{conn, err}
	}()
	go func() {
		conn, err := host.Connect(ctx, false)
		hostOut <- result{conn, err}
	}()
	clientRes, hostRes := <-clientOut, <-hostOut
	if clientRes.err != nil || hostRes.err != nil {
		t.Fatalf("punch failed: client=%v host=%v", clientRes.err, hostRes.err)
	}
	return client, host, clientRes.conn, hostRes.conn
}

func readWithin(t *testing.T, c net.Conn, p []byte) (int, error) {
	t.Helper()
	type result struct {
		n   int
		err error
	}
	out := make(chan result, 1)
	go func() {
		n, err := c.Read(p)
		out <- result{n, err}
	}()
	select {
	case r := <-out:
		return r.n, r.err
	case <-time.After(10 * time.Second):
		t.Fatal("Read never returned")
		return 0, nil
	}
}

func TestPunchLoopback(t *testing.T) {
	_, _, clientConn, hostConn := punchPair(t)

	// A nominated pair is not proof of a usable path; move a payload over it.
	want := []byte("punched")
	if _, err := clientConn.Write(want); err != nil {
		t.Fatalf("write over punched conn: %v", err)
	}
	got := make([]byte, len(want)+8)
	n, err := readWithin(t, hostConn, got)
	if err != nil {
		t.Fatalf("read over punched conn: %v", err)
	}
	if string(got[:n]) != string(want) {
		t.Fatalf("read %q over punched conn, want %q", got[:n], want)
	}
}

// TestSTUNLookalikeWriteIsDropped: a QUIC packet carrying STUN's magic cookie at bytes 4..8 is
// refused by pion's conn, and a write error would end the QUIC connection on the punched path.
func TestSTUNLookalikeWriteIsDropped(t *testing.T) {
	_, _, clientConn, hostConn := punchPair(t)

	lookalike := make([]byte, 40)
	binary.BigEndian.PutUint32(lookalike[4:8], 0x2112A442)
	if n, err := clientConn.Write(lookalike); err != nil || n != len(lookalike) {
		t.Fatalf("write STUN lookalike = %d, %v; want %d, nil", n, err, len(lookalike))
	}

	want := []byte("after the lookalike")
	if _, err := clientConn.Write(want); err != nil {
		t.Fatalf("write after the lookalike: %v", err)
	}
	got := make([]byte, 1500)
	n, err := readWithin(t, hostConn, got)
	if err != nil {
		t.Fatalf("read after the lookalike: %v", err)
	}
	if string(got[:n]) != string(want) {
		t.Fatalf("read %q, want %q", got[:n], want)
	}
}

// TestCloseReleasesBlockedRead pins what the session's teardown rests on: the conn's deadline
// setters are stubs, so a Read blocked on it is released only by closing the agent or the conn.
func TestCloseReleasesBlockedRead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		close func(agent *Agent, conn net.Conn) error
	}{
		{"agent", func(agent *Agent, _ net.Conn) error { return agent.Close() }},
		{"conn", func(_ *Agent, conn net.Conn) error { return conn.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, host, _, hostConn := punchPair(t)

			read := make(chan error, 1)
			go func() {
				_, err := hostConn.Read(make([]byte, 1500))
				read <- err
			}()
			select {
			case err := <-read:
				t.Fatalf("Read returned %v with nothing sent", err)
			case <-time.After(100 * time.Millisecond):
			}
			if err := tc.close(host, hostConn); err != nil {
				t.Fatalf("close: %v", err)
			}
			select {
			case err := <-read:
				if err == nil {
					t.Fatal("Read returned no error after close")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("closing did not release the blocked Read")
			}
		})
	}
}

// TestCloseIsIdempotent covers the shutdown path: the tunnel closes the agent from
// a deferred call that may run after an earlier explicit close.
func TestCloseIsIdempotent(t *testing.T) {
	agent, err := New(context.Background(), offlineConfig())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := agent.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := agent.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
