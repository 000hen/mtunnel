package nat

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// Empty, not nil, STUN servers: nil means the public defaults.
func offlineConfig() Config {
	return Config{STUNServers: []string{}, Timeout: 10 * time.Second, includeLoopback: true}
}

func newAgent(t *testing.T) *Agent {
	t.Helper()
	agent, err := New(context.Background(), offlineConfig())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = agent.Close() })
	return agent
}

func punchPair(t *testing.T) (host *Agent, clientConn, hostConn net.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, host := newAgent(t), newAgent(t)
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
	hostOut := make(chan result, 1)
	go func() {
		conn, err := host.Connect(ctx, false)
		hostOut <- result{conn, err}
	}()
	clientConn, err := client.Connect(ctx, true)
	hostRes := <-hostOut
	if err != nil || hostRes.err != nil {
		t.Fatalf("punch failed: client %v, host %v", err, hostRes.err)
	}
	return host, clientConn, hostRes.conn
}

func readWithin(t *testing.T, c net.Conn) string {
	t.Helper()
	out := make(chan string, 1)
	go func() {
		buf := make([]byte, 1500)
		n, _ := c.Read(buf)
		out <- string(buf[:n])
	}()
	select {
	case got := <-out:
		return got
	case <-time.After(10 * time.Second):
		t.Fatal("Read never returned")
		return ""
	}
}

// pion refuses to send a packet with STUN's magic cookie, and a write error would end the QUIC connection.
func TestPunchedConnCarriesDataAndDropsSTUNLookalikes(t *testing.T) {
	_, clientConn, hostConn := punchPair(t)
	lookalike := make([]byte, 40)
	binary.BigEndian.PutUint32(lookalike[4:8], 0x2112A442)
	if n, err := clientConn.Write(lookalike); err != nil || n != len(lookalike) {
		t.Fatalf("write STUN lookalike = %d, %v; want %d, nil", n, err, len(lookalike))
	}
	if _, err := clientConn.Write([]byte("punched")); err != nil {
		t.Fatalf("write over the punched conn: %v", err)
	}
	if got := readWithin(t, hostConn); got != "punched" {
		t.Fatalf("read %q over the punched conn; want only the real payload", got)
	}
}

// The conn's deadline setters are stubs, so only closing releases a blocked Read.
func TestCloseReleasesBlockedRead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		close func(agent *Agent, conn net.Conn) error
	}{
		{"agent", func(agent *Agent, _ net.Conn) error { return agent.Close() }},
		{"conn", func(_ *Agent, conn net.Conn) error { return conn.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, _, hostConn := punchPair(t)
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
			if err := host.Close(); err != nil {
				t.Errorf("closing the agent again: %v", err)
			}
		})
	}
}

func TestAddRemoteRejectsUnusableCredentials(t *testing.T) {
	for _, tc := range []struct {
		name   string
		remote Credentials
	}{
		{"no credentials at all", Credentials{}},
		{"credentials without candidates", Credentials{Ufrag: "ufrag", Pwd: "password"}},
		{"only unparseable candidates", Credentials{Ufrag: "ufrag", Pwd: "password", Candidates: []string{"garbage", ""}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent := newAgent(t)
			if err := agent.AddRemote(tc.remote); err == nil {
				t.Fatal("AddRemote accepted unusable credentials")
			}
			if _, err := agent.Connect(context.Background(), true); err == nil {
				t.Fatal("Connect succeeded without usable remote credentials")
			}
		})
	}
}
