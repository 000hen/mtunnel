# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`mtunnel-libp2p` is a reverse tunnelling binary built on [go-libp2p](https://github.com/libp2p/go-libp2p). One **host** exposes a local TCP or UDP service; a remote **client** reaches it through libp2p relays and hole punching, with no public inbound connectivity required. A single binary plays both roles — passing `-token` selects client mode, omitting it selects host mode.

libp2p provides discovery, authentication, and signalling. It does *not* necessarily carry the traffic: the data plane is a negotiated **carrier**, defaulting to a WireGuard → QUIC → libp2p cascade over an independently punched socket.

Requires **Go 1.25+**. This build is **protocol generation 2** and deliberately does not interoperate with the original `/mtunnel/1.0.0` build in either direction (see the token invariants below).

## Commands

```bash
go build ./cmd/tunnel                      # build (produces tunnel.exe on Windows)
go build -ldflags "-s -w" ./cmd/tunnel     # stripped binary for distribution
go test ./... -race                        # run all tests; -race matters, most of this is concurrent
go test ./internal/endpoint -run TestDatagramRoundTrip   # run a single test
go fmt ./...                               # format
go vet ./...                               # vet
```

`gofmt -l .` flags a few files purely for CRLF line endings. Check that a diff is more than line endings before "fixing" one.

Run host: `./tunnel.exe -port 8080 [-network tcp|udp]` — prints a base64 token.
Run client: `./tunnel.exe -token <TOKEN> -port 0` — `-port 0` lets the OS pick the local port; `-network` comes from the token. `-tunnel-mode` does *not* need to match — it is negotiated.

## Architecture

```
app ⇄ {TCP, UDP, …} endpoint ⇄ tunnel stream ⇄ {libp2p, WireGuard, QUIC} carrier ⇄ tunnel stream ⇄ endpoint ⇄ app
```

```
cmd/tunnel ── flags, validation, role dispatch, signal-aware root context
   └── internal/tunnel ── orchestration: RunHost / RunClient, cascade, sessions, control link, JSON events
         ├── internal/p2p      ── the only libp2p contact: hosts, DHT, token, protocol IDs, stream opening
         ├── internal/nat      ── pion/ice punch against public STUN → one net.Conn substrate (deadlineConn)
         ├── internal/carrier  ── data planes over that substrate: WireGuard, QUIC, flowmux, fragmentation
         └── internal/endpoint ── application side: Stream/Opener/Acceptor, TCP and UDP endpoints (stdlib only)
```

Dependency direction: `cmd → tunnel → {p2p, carrier, nat, endpoint}`; `carrier → endpoint`; `p2p → endpoint` (only for `Token.Network`). `endpoint` and `nat` never import libp2p, and `carrier` never imports libp2p, `nat`, or `tunnel` — it only sees a `net.Conn`.

### The two seams

- **Endpoint** (`internal/endpoint/endpoint.go`): `Listen` is the client's local side, `Serve` the host's (dial `localhost:port`, pipe). `endpoint.Stream` is satisfied *structurally* by libp2p's `network.Stream`, a netstack conn, or a QUIC stream, so endpoints never know which carrier is underneath. **Add a network = one file + one entry in the `endpoints` map.**
- **Carrier** (`internal/carrier/carrier.go`): `Carrier{ID, Dial, Serve}` returns a `Link{Opener, Acceptor, Close}`. `carrier.All` is the single table, and its order *is* the cascade order (`wire.go::cascadeOrder` appends the libp2p floor). `carrier.Identity` holds every carrier's per-run credentials. **Add a carrier = one file + one entry in `All`** (plus its credential in `Identity`). The libp2p floor is not a `Carrier`: it needs no substrate and is implemented in `tunnel` (`streamOpener` on the client, the `/mtunnel/2.0.0` handler on the host).

### Role flows

- **Host** (`tunnel/host.go`): host → DHT (`ModeAutoServer`) → `WaitForNetworkReady` → `newCascadeEnv` → encode token → register data (unless a tier is forced), negotiate, and control handlers **before** announcing the token. Each negotiate stream runs `negotiateHost` then `SessionManager.servePeer`.
- **Client** (`tunnel/client.go`): `DecodeToken` → `ProtocolsFor(version)` → DHT (`ModeClient`) → `FindPeer` → `Connect` → `OpenSignalStream` → `negotiateClient` → `ep.Listen` with the winning carrier's `Opener` (or `streamOpener` on the floor). The negotiate stream then stays open as the control link.

### Cascade (`tunnel/cascade.go`, `tunnel/wire.go`)

`-tunnel-mode` (`auto` default, `wireguard`/`quic` forced, or `libp2p`) narrows each side's advertised list; both sides compute the same intersection (`RequiredCascade`/`SharedCascade`) with no extra round trip.

Sequence: swap `Hello` → if an upper tier is shared, swap `PunchInfo` and punch (lockstep retries up to `-punch-attempts`, swapping `PunchOutcome`) → client walks the rungs on that one substrate: `Attempt{t}` → host echoes and only then calls `Serve` → client `Dial`s → `Attempt{t, Commit}` both ways → done. All rungs failed: client sends `Attempt{libp2p}` and both sit on the floor. `plane.close()` releases the link, then the `nat.Agent` that owns the substrate.

The negotiate wire is a **hand-written binary codec**, not gob: 4-byte BE length + payload starting with `wireVersion`. Its bytes are pinned by goldens (see Testing).

### Control link (`tunnel/link.go`)

One long-lived libp2p control link per session. It starts as the negotiate stream, is never closed after negotiation on any path, and carries one message: `Bye`. There is no heartbeat — `Connectedness` is the liveness signal. A link ends on `Bye`, local close, or `peerGone` firing.

libp2p resets every stream when it migrates a session from a relay to a direct connection, so a lost stream does not end the session: the client reopens it every `reopenInterval` on `/mtunnel/control/2.0.0` (`reopenControl` → `p2p.OpenControlStream`), and the host's `SessionManager.adoptControl` swaps it in (or answers an unknown peer with `Bye`). A host that never advertised the control protocol is legacy: the client just waits for `peerGone`.

### Shutdown ordering

Stop accepting → drain → release substrate → close libp2p last (it unblocks anything on the floor).

- **Host** (`RunHost`): `RemoveStreamHandler` ×3 (data, negotiate, control) → `sessions.Shutdown()` → `wg.Wait()` → `p2p.Close`. Inside `Shutdown`: `closing = true` → `bye` + `stop` every peer → reset streams / `ClosePeer` → `handlers.Wait()` → `negotiators.Wait()`. Stopping peers must precede `negotiators.Wait()`: a negotiator serving an upper carrier returns only after its forwards drain, and stream resets never reach them — reversing it hangs.
- **Client** (`RunClient`): `control.bye()` → `stopGone()` → `forwarder.Close()` → `p.close()` → `p2p.Close` → `wg.Wait()`.

### Invariants (read before changing the relevant area)

- **Limited connections** (`p2p/stream.go`): relay data streams (`relay-only`, the `direct-first` fallback) and every signalling stream use `network.WithAllowLimitedConn`; without it libp2p refuses streams over a relay-only connection and traffic silently fails until hole punching completes. `OpenControlStream` also uses `WithNoDial`: a redial could resurrect a peer the host just disconnected.
- **Network-ready gate** (`p2p/host.go::WaitForNetworkReady`): the host announces its token only once it has a dialable address. Upper bound, not a fixed delay.
- **Disconnect = `NotConnected`** (`tunnel/session.go::peerGone`): one connection closing is not a disconnect; libp2p cycles relay ↔ direct connections. `peerGone` also checks once after registering, since `Notify` does not replay.
- **Sessions** (`SessionManager`): per-peer refcount of forwarded streams, exactly one `CONNECTED`/`DISCONNECT` per peer. `closing` is set under the same lock every `WaitGroup.Add` takes. `Remove` writes `Bye` outside the lock and re-confirms the session afterwards so `DISCONNECT` stays single. `attach` retires a displaced peer; `detach` checks identity.
- **`servePeer` desynced reset**: a negotiate stream that fell out of step is reset only *after* the peer is attached, because the reset prompts the client to reopen its control link, and a reopen arriving first would be answered with `Bye`.
- **UDP flow ABA** (`endpoint/udp.go::flowTable.remove`): checks flow identity, not just source address — a reaped flow's late `remove` must not evict its replacement.
- **One substrate, many rungs**: pion/ice's deadline setters are stubs, so `nat`'s `deadlineConn` implements them. A rung releases its read loop with a past deadline and **must restore the zero deadline** (`wgBind.Close`, `packetConn.Close`), or the next rung's reads fail instantly. `deadlineConn.Read` checks the deadline non-blockingly *before* its select, otherwise an expired deadline released only about half of the reads.
- **Substrate abandoned → floor**: if a teardown cannot release its read loop within `closeGrace` it closes the substrate and returns `carrier.ErrSubstrateAbandoned`; `climb` and the host then go straight to the floor rather than trying the next rung on a dead conn.
- **Lockstep punch**: each side knows only its own ICE verdict, so both swap `PunchOutcome` and keep a substrate only if both landed one; effective attempts are `EffectivePunchAttempts` (min, zero meaning one). Each retry gets a fresh `nat.Agent`.
- **Host acks before serving**: QUIC's `Serve` blocks until the client dials, which it does only after the ack. A refused rung is signalled by nothing. The host's wait for the next `Attempt` has no timeout (the client's handshake timeout may be longer). After `errRungCommit` the session ends rather than falling to the floor.
- **`Hello.PunchProbe` is always sent as 0**: the probe is gone but the byte stays for older peers.
- **Datagram substrates are message-oriented** (`endpoint/datagram.go`): `NewDatagramStream` buffers a message's unread tail so the UDP endpoint's two `io.ReadFull`s work over netstack UDP and QUIC datagrams.
- **QUIC pinning** (`carrier/quic.go::pinnedTo`): nothing is persisted, so there is no CA. `InsecureSkipVerify` is set, and `VerifyPeerCertificate` pins the SHA-256 fingerprint received over the Noise-authenticated negotiate stream. Never drop the callback with it.
- **Token compatibility** (`p2p/token.go`): gob omits zero values (an original token arrives with no version — that absence *is* the detection), ignores unknown fields, and matches on kind. So: keep the struct name `Token`, field names/order/kinds, `ID` as `peer.ID`, and never give `endpoint.Network` or `TokenVersion` marshal methods. `TokenVersion` (how the token is written) and `ProtocolGeneration` (what streams speak) move independently; `ProtocolsFor` is the only place they meet. `Encode` always stamps `TokenVersionCurrent`; `DecodeToken` rejects unreachable versions up front.
- **Bye timing**: never send `Bye` before the commit ack, or while an older host may still be reading `Attempt`s. Its frame `000000020101` is byte-identical to `PunchOutcome{OK: true}`, so a `Bye` sent mid-punch would read as "punch succeeded" to an old peer.
- **Reopen during negotiation**: `adoptControl` resets (not `Bye`s) a reopen from a peer whose negotiation is still in flight — a client can give up on a punch before the host does, and `Bye` would end a session about to land on the floor.

### JSON events (`tunnel/events.go`)

Advisory and optional. Host mode reads newline-delimited JSON requests from stdin (`LIST`, `DISCONNECT`, `SHUTDOWN`); both roles emit `TOKEN`, `CONNECTED`, `DISCONNECT`, `LIST`, `ERROR` to stdout. `CONNECTED` carries `tier` as a `carrier.ID` (a string in JSON). Write failures are logged, never propagated. The client passes `nil` sessions. JSON here, a binary codec and gob elsewhere, is deliberate: this channel's audience is an external supervisor.

### Logging

Always on: `tunnel_tier_selected`, `tunnel_tier_fallback` (outcome: `failed`, `punch-failed`, `request-failed`, `substrate-abandoned`, `unsupported`), `tunnel_punch_retry`, `tunnel_substrate_abandoned`, `tunnel_nat_punch`. `-diagnostic` switches slog to JSON at debug level and adds `test_configuration`, candidate detail on `tunnel_nat_punch`, and verbose wireguard-go/pion logs.

## Testing conventions

Stdlib `testing` only — table-driven, `t.Run`/`t.Parallel`, no testify. Carrier work stays testable without a real network:

- **Goldens are the wire-compat safety net.** `p2p/token_test.go::TestTokenEncodingIsPinned`, `tunnel/wire_golden_test.go` (negotiate/control frames and `TestCascadeOrderIsPinned`), `carrier/flowmux_golden_test.go`, `carrier/quic_golden_test.go`, `carrier/wireguard_golden_test.go`, and `endpoint/udp_test.go::TestDatagramFrameIsPinned`. A refactor that changes any of them changes the wire.
- `carrier/wireguard_test.go` runs two real `device.Device`s over an in-memory bind, so the Noise handshake is genuinely exercised.
- `tunnel/cascade_test.go` runs the real ladder (real WireGuard, real QUIC, production `negotiateHost`) over a loopback UDP pair with only the punch replaced via the injected `punchFactory`. It runs over `nat.WithDeadlines`, so a missing zero-deadline restore fails it.
- `tunnel/link_test.go` covers the control link (reopen, legacy peers, `Bye`, migration over a mocknet).

What genuinely needs field verification, and should not be faked: ICE against real NAT types, timeout tuning under real loss, and the cascade's real-world fallback timing.
