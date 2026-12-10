# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`mtunnel-libp2p` is a reverse tunnelling binary built on [go-libp2p](https://github.com/libp2p/go-libp2p). One **host** exposes a local TCP or UDP service; a remote **client** reaches it through libp2p relays and hole punching, with no public inbound connectivity required. A single binary plays both roles — passing `-token` selects client mode, omitting it selects host mode.

libp2p provides discovery, authentication, and signalling. It does *not* necessarily carry the traffic: each session runs a userspace TCP/IP stack (netstack) on both ends, and the IP packets between them ride a negotiated **pipe** — WireGuard → QUIC over an independently punched socket, or the libp2p floor.

Requires **Go 1.25+**. This build is **protocol generation 3** and deliberately does not interoperate with generation 2 or the original `/mtunnel/1.0.0` build in either direction (see the token invariants below).

## Commands

```bash
go build ./cmd/tunnel                      # build (produces tunnel.exe on Windows)
go build -ldflags "-s -w" ./cmd/tunnel     # stripped binary for distribution
go test ./... -race                        # run all tests; -race matters, most of this is concurrent
go test ./internal/vnet -run TestTCPRoundTrip   # run a single test
go fmt ./...                               # format
go vet ./...                               # vet
```

`gofmt -l .` flags a few files purely for CRLF line endings. Check that a diff is more than line endings before "fixing" one.

Run host: `./tunnel.exe -port 8080 [-network tcp|udp]` — prints a base64 token.
Run client: `./tunnel.exe -token <TOKEN> -port 0` — `-port 0` lets the OS pick the local port; `-network` comes from the token. `-tunnel-mode` does *not* need to match — it is negotiated.

## Architecture

```
app ⇄ endpoint ⇄ virtual conn ⇄ netstack ⇄ pipe {WireGuard, QUIC, libp2p floor} ⇄ netstack ⇄ virtual conn ⇄ endpoint ⇄ app
```

```
cmd/tunnel ── flags, validation, role dispatch, signal-aware root context
   └── internal/tunnel ── orchestration: RunHost / RunClient, cascade, sessions, floor pipe, control link, JSON events
         ├── internal/p2p      ── the only libp2p contact: hosts, DHT, token, protocol IDs, stream opening
         ├── internal/nat      ── pion/ice punch against public STUN → one net.Conn substrate (deadlineConn)
         ├── internal/carrier  ── packet pipes over that substrate: WireGuard, QUIC
         ├── internal/vnet     ── per-session netstack over a carrier.Pipe: host listener, client dialer
         └── internal/endpoint ── application side: local TCP/UDP ⇄ virtual net.Conn (stdlib only)
```

Dependency direction: `cmd → tunnel → {p2p, carrier, nat, vnet, endpoint}`; `vnet → carrier`; `p2p → endpoint` (only for `Token.Network`). `endpoint` and `nat` never import libp2p; `carrier` never imports libp2p, `nat`, `vnet` or `tunnel` — it only sees a `net.Conn`; `vnet` never imports libp2p.

### The seams

- **Pipe** (`internal/carrier/carrier.go`): `Pipe{Send, Recv, MTU, Close}` carries whole IP packets, unreliably — a packet may be dropped, never split or merged. Every data plane is one: `wgDevice`, `quicPipe`, and the floor's `floorPipe` (in `tunnel`).
- **Carrier** (`internal/carrier/carrier.go`): `Carrier{ID, Credential, Dial, Serve}` turns a substrate into a `Pipe`. Each carrier generates its own credential per run (WireGuard keypair, QUIC self-signed cert); `Credential()` is what the peer needs, and the peer's comes back as `peerCredential` to `Dial`/`Serve`, which refuse a malformed one. `registry` is the single table and its order *is* the cascade order (`carrier.IDs()`; `wire.go::cascadeOrder` appends the floor). **Add a carrier = one file + one `registry` entry** — no shared identity or peer struct. The floor is not a `Carrier`: it needs no substrate and lives in `tunnel/floor.go`.
- **vnet** (`internal/vnet`): `NewHost(pipe, network)` / `NewClient(pipe)` run a wireguard-go `tun/netstack` stack (host `10.64.0.1`, client `10.64.0.2`, service port 51820) with two pumps between the stack's TUN and the pipe. The stack MTU is the fixed `carrier.SessionMTU` (1200), and a pipe whose `MTU()` is smaller is refused. `Host.Accept` yields TCP conns, or one `udpFlow` net.Conn per remote address (reaped after `flowIdleTimeout` idle); `Client.Dial` opens one. `Done()` closes once a pump fails.
- **Endpoint** (`internal/endpoint/endpoint.go`): `Listen(ctx, port, dial Dialer)` is the client's local side, `Serve(ctx, conn, port)` the host's (dial `localhost:port`, pipe). Endpoints only ever see a `net.Conn`. **Add a network = one file + one entry in the `endpoints` map** (and a vnet listener/dialer for it).

### Role flows

- **Host** (`tunnel/host.go`): host → DHT (`ModeAutoServer`) → `WaitForNetworkReady` → `newCascadeEnv` → encode token → register negotiate, control, and (unless a tier is forced) floor data handlers **before** announcing the token. Each negotiate stream runs `negotiateHost` then `SessionManager.servePeer`: floor → `floorPipe`; `vnet.NewHost` over the pipe; `attach`; accept virtual conns → `ep.Serve`.
- **Client** (`tunnel/client.go`): `DecodeToken` → `ProtocolsFor(version)` → DHT (`ModeClient`) → `FindPeer` → `Connect` → `OpenSignalStream` → `negotiateClient` → `openDataPlane` (floor → `newClientFloorPipe`; `vnet.NewClient`) → `ep.Listen` dialing through the client netstack. The negotiate stream then stays open as the control link.

### Cascade (`tunnel/cascade.go`, `tunnel/wire.go`)

`-tunnel-mode` (`auto` default, `wireguard`/`quic` forced, or `libp2p`) narrows each side's advertised list; both sides compute the same intersection (`RequiredCascade`/`SharedCascade`) with no extra round trip.

Sequence: swap `Hello` (tiers, each with its carrier's credential) → if an upper tier is shared, swap `PunchInfo` and punch (lockstep retries up to `-punch-attempts`, swapping `PunchOutcome`) → client walks the rungs on that one substrate: `Attempt{t}` → host echoes and only then calls `Serve` → client `Dial`s → `Attempt{t, Commit}` both ways → done. All rungs failed: client sends `Attempt{libp2p}` and both sit on the floor. `plane.close()` releases the pipe, then the `nat.Agent` that owns the substrate.

The negotiate wire is a **hand-written binary codec**, not gob: 4-byte BE length + payload starting with `wireVersion`. Its bytes are pinned by goldens (see Testing).

### Floor pipe (`tunnel/floor.go`)

Packets framed as a u16 BE length + packet, one `Write` per packet, on `/mtunnel/data/3.0.0`. The client opens it through `p2p.OpenDataStream` (the `-connection-mode` policy, `WithNoDial`); the host's handler hands it to `SessionManager.adoptData`, which waits for a still-negotiating peer's session to attach. A lost stream is not fatal: `Send` drops while none is up, `Recv` waits, the client reopens every `reopenInterval`, and the host adopts the replacement (resetting the old one). The session netstack retransmits across the gap.

### Control link (`tunnel/link.go`)

One long-lived libp2p control link per session. It starts as the negotiate stream, is never closed after negotiation on any path, and carries one message: `Bye`. There is no heartbeat — `Connectedness` (and `vnet`'s `Done`) is the liveness signal. A link ends on `Bye`, local close, or `gone` firing.

libp2p resets every stream when it migrates a session from a relay to a direct connection, so a lost stream does not end the session: the client reopens it every `reopenInterval` on `/mtunnel/control/3.0.0` (`reopenControl` → `p2p.OpenControlStream`), and the host's `SessionManager.adoptControl` swaps it in (or answers an unknown peer with `Bye`).

### Shutdown ordering

Stop accepting → close netstack and virtual conns → release pipe → release substrate → close libp2p last.

- **Host** (`RunHost`): `RemoveStreamHandler` ×3 (data, negotiate, control) → `sessions.Shutdown()` → `wg.Wait()` → `p2p.Close`. Inside `Shutdown`: `closing = true` → `bye` + `stop` every peer → `closePeer` each → `negotiators.Wait()`. Each session's teardown (in `servePeer`) runs `link.close` → `stack.Close` (ends accepts and every virtual conn) → `plane.close` (pipe, then `nat.Agent`). Stopping peers must precede `negotiators.Wait()`: a negotiator serves its session until stopped — reversing it hangs.
- **Client** (`RunClient`): `control.bye()` → `stopGone()` → `forwarder.Close()` → `stack.Close()` → `p.close()` → `p2p.Close` → `wg.Wait()`.

### Invariants (read before changing the relevant area)

- **Limited connections** (`p2p/stream.go`): relay floor data streams (`relay-only`, the `direct-first` fallback) and every signalling stream use `network.WithAllowLimitedConn`; without it libp2p refuses streams over a relay-only connection and traffic silently fails until hole punching completes. `OpenControlStream` and the floor's data stream use `WithNoDial`: a redial could resurrect a peer the host just disconnected.
- **Network-ready gate** (`p2p/host.go::WaitForNetworkReady`): the host announces its token only once it has a dialable address. Upper bound, not a fixed delay.
- **Disconnect = `NotConnected`** (`tunnel/session.go::peerGone`): one connection closing is not a disconnect; libp2p cycles relay ↔ direct connections. `peerGone` also checks once after registering, since `Notify` does not replay. A session also ends when its netstack's `Done` closes (the pipe died).
- **Sessions** (`SessionManager`): exactly one `CONNECTED` at `attach` and one `DISCONNECT` per session, however many virtual conns it carries. `closing` is set under the same lock every `WaitGroup.Add` takes. `attach` retires a displaced session (emitting its `DISCONNECT`); `detach` checks identity; `Remove` and `Shutdown` take the session out of `peers` under the lock before emitting, so its own `detach` then finds nothing.
- **`servePeer` desynced reset**: a negotiate stream that fell out of step is reset only *after* the peer is attached, because the reset prompts the client to reopen its control link, and a reopen arriving first would be answered with `Bye`.
- **Flow identity**: `endpoint/udp.go::flowTable.remove` and `vnet/udp.go::udpListener.remove` check flow identity, not just source address — a reaped flow's late `remove` must not evict its replacement. The client's flow table never blocks its read loop on a virtual dial (non-blocking forward).
- **IPv4 local UDP** (`endpoint/udp.go::udpLocalNetwork`): the host dials its local UDP service with `udp4`: `localhost` resolves to `::1` first and a UDP dial never falls back.
- **vnet pumps**: the outbound pump drains the stack until the device closes, even after the pipe failed — netstack hands packets over while holding endpoint locks, so an undrained stack deadlocks its own `Close`. `stack.Close` closes the pipe *before* the device, so a `Send` blocked on the pipe is released first, and waits for the inbound pump to exit before closing the device — a packet it injects can make netstack send on the channel the device's `Close` closes. Listeners exist before the pumps start, or an early packet is answered with a reset.
- **Forward aborts on error** (`endpoint/tcp.go::pipe`): EOF half-closes; any copy error closes both sides, or the surviving direction can block forever writing to a local service that nothing drains. Cancelling the forward's ctx closes both too: after a half-close the other direction blocks reading a local conn only closing releases.
- **Floor reopen is paced**: the client waits `reopenInterval` after every open, successful or not, so a host that accepts and drops the data stream cannot spin it.
- **Session MTU**: `carrier.SessionMTU` (1200) must fit every pipe. QUIC runs with `DisablePathMTUDiscovery`, so a DATAGRAM is bounded by quic-go's 1280-byte initial packet (1243 usable); `carrier/quic_test.go::TestPipeCarriesSessionMTU` guards it.
- **One substrate, many rungs**: pion/ice's deadline setters are stubs, so `nat`'s `deadlineConn` implements them. A rung releases its read loop with a past deadline and **must restore the zero deadline** (`wgBind.Close`, `packetConn.Close`), or the next rung's reads fail instantly. `deadlineConn.Read` checks the deadline non-blockingly *before* its select, otherwise an expired deadline released only about half of the reads.
- **Substrate abandoned → floor**: if a teardown cannot release its read loop within `closeGrace` it closes the substrate and returns `carrier.ErrSubstrateAbandoned`; `climb` and the host then go straight to the floor rather than trying the next rung on a dead conn.
- **Lockstep punch**: each side knows only its own ICE verdict, so both swap `PunchOutcome` and keep a substrate only if both landed one; effective attempts are `EffectivePunchAttempts` (min, zero meaning one). Each retry gets a fresh `nat.Agent`.
- **Host acks before serving**: QUIC's `Serve` blocks until the client dials, which it does only after the ack. A refused rung is signalled by nothing. The host's wait for the next `Attempt` has no timeout (the client's handshake timeout may be longer). After `errRungCommit` the session ends rather than falling to the floor.
- **Credentials**: carried in `Hello`, keyed by tier. They are trusted because the negotiate stream is Noise-authenticated to the peer ID the token names; the token carries no carrier key.
- **QUIC pinning** (`carrier/quic.go::pinnedTo`): nothing is persisted, so there is no CA. `InsecureSkipVerify` is set, and `VerifyPeerCertificate` pins the SHA-256 fingerprint received in `Hello`. Never drop the callback with it.
- **Token compatibility** (`p2p/token.go`): gob omits zero values (an original token arrives with no version — that absence *is* the detection), ignores unknown fields (a generation-2 token's `WireGuardPubKey`), and matches on kind. So: keep the struct name `Token`, field names/order/kinds, `ID` as `peer.ID`, and never give `endpoint.Network` or `TokenVersion` marshal methods. `TokenVersion` (how the token is written; 2 is current, 1 was generation 2) and `ProtocolGeneration` (what streams speak, 3) move independently; `ProtocolsFor` is the only place they meet. `Encode` always stamps `TokenVersionCurrent`; `DecodeToken` rejects unreachable versions up front, naming the build that made them.
- **Bye timing**: never send `Bye` before the commit ack. Its frame `000000020101` is byte-identical to `PunchOutcome{OK: true}`, so a `Bye` sent mid-punch would read as "punch succeeded".
- **Reopen during negotiation**: `adoptControl` resets (not `Bye`s) a reopen from a peer whose negotiation is still in flight — a client can give up on a punch before the host does, and `Bye` would end a session about to land on the floor.
- **Negotiating ≠ handler alive**: `negotiating[id]` counts negotiations still deciding a tier and drops at `attach` (or `abandonNegotiation` on failure), under the lock `attach` takes; the handler itself is tracked by `negotiators` for the whole session. While a peer negotiates, `adoptData` waits on `settled` and never hands the stream to the session about to be displaced, and `adoptControl` resets rather than adopting into it.

### JSON events (`tunnel/events.go`)

Advisory and optional. Host mode reads newline-delimited JSON requests from stdin (`LIST`, `DISCONNECT`, `SHUTDOWN`); both roles emit `TOKEN`, `CONNECTED`, `DISCONNECT`, `LIST`, `ERROR` to stdout. `CONNECTED` carries `tier` as a `carrier.ID` (a string in JSON). Write failures are logged, never propagated. The client passes `nil` sessions. JSON here, a binary codec and gob elsewhere, is deliberate: this channel's audience is an external supervisor.

### Logging

Always on: `tunnel_tier_selected`, `tunnel_tier_fallback` (outcome: `failed`, `punch-failed`, `request-failed`, `substrate-abandoned`, `unsupported`), `tunnel_punch_retry`, `tunnel_substrate_abandoned`, `tunnel_nat_punch`. `-diagnostic` switches slog to JSON at debug level and adds `test_configuration`, candidate detail on `tunnel_nat_punch`, and verbose wireguard-go/pion logs.

## Testing conventions

Stdlib `testing` only — table-driven, `t.Run`/`t.Parallel`, no testify. Data-plane work stays testable without a real network:

- **Goldens are the wire-compat safety net.** `p2p/token_test.go::TestTokenEncodingIsPinned`, `tunnel/wire_golden_test.go` (negotiate/control/floor frames and `TestCascadeOrderIsPinned`), `carrier/quic_golden_test.go`, and `carrier/wireguard_golden_test.go`. A refactor that changes any of them changes the wire.
- `carrier/wireguard_test.go` runs two real `device.Device`s over a loopback UDP pair, so the Noise handshake is genuinely exercised; `carrier/quic_test.go` does the same for QUIC, including the session-MTU bound.
- `vnet/vnet_test.go` runs both netstacks over an in-memory pipe: TCP and UDP round trips, flow identity, and a multi-second pipe outage a TCP conn and a UDP flow survive.
- `tunnel/cascade_test.go` runs the real ladder (real WireGuard, real QUIC, production `negotiateHost`) over a loopback UDP pair with only the punch replaced via the injected `punchFactory`, then carries TCP and UDP through netstacks on the winning pipe. It runs over `nat.WithDeadlines`, so a missing zero-deadline restore fails it.
- `tunnel/floor_test.go` runs the production host handlers and client floor over a mocknet and loses the data stream (reset, and connection close) under a live TCP conn; `tunnel/link_test.go` covers the control link (reopen, `Bye`, migration over a mocknet).

What genuinely needs field verification, and should not be faked: ICE against real NAT types, timeout tuning under real loss, real relay → direct migration, and the cascade's real-world fallback timing.
