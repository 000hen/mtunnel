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
go test ./... -race -short                 # skip the mocknet integration tests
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
         ├── internal/nat      ── pion/ice punch against public STUN → one Substrate, leased to each rung
         ├── internal/carrier  ── packet pipes over a substrate lease: WireGuard, QUIC
         ├── internal/vnet     ── per-session netstack over a carrier.Pipe: host listener, client dialer
         └── internal/endpoint ── application side: local TCP/UDP ⇄ virtual net.Conn, UDP flow demux (stdlib only)
```

Dependency direction: `cmd → tunnel → {p2p, carrier, nat, vnet, endpoint}`; `vnet → {carrier, endpoint}` (`endpoint.NewFlowListener`); `p2p → endpoint` (only for `Token.Network`). `endpoint` and `nat` never import libp2p, and `endpoint` stays stdlib-only; `carrier` never imports libp2p, `nat`, `vnet` or `tunnel` — it only sees a `net.Conn`; `vnet` never imports libp2p.

### The seams

- **Pipe** (`internal/carrier/carrier.go`): `Pipe{Send, Recv, Close}` carries whole IP packets, unreliably — a packet may be dropped, never split or merged. `Send` does not retain its argument; an error from `Send` or `Recv` means the pipe is closed or dead; `Close` is idempotent. Every data plane is one: `wgDevice`, `quicPipe`, and the floor's `floorPipe` (in `tunnel`).
- **Carrier** (`internal/carrier/carrier.go`): `Carrier{ID, Credential, Dial, Serve}` turns a substrate into a `Pipe`. `Dial`/`Serve` take ownership of the substrate `net.Conn` they are given: the pipe's `Close` closes it, and a failure leaves no reader on it. Each carrier generates its own credential per run (WireGuard keypair, QUIC self-signed cert); `Credential()` is what the peer needs, and the peer's comes back as `peerCredential` to `Dial`/`Serve`, which refuse a malformed one. `registry` is the single table and its order *is* the cascade order (`carrier.IDs()`; `wire.go::cascadeOrder` appends the floor). **Add a carrier = one file + one `registry` entry** — no shared identity or peer struct. The floor is not a `Carrier`: it needs no substrate and lives in `tunnel/floor.go`.
- **Substrate** (`internal/nat/substrate.go`): `nat.Agent.Connect` wraps the punched conn in `nat.NewSubstrate`, whose single pump reads the conn into a small buffer pool. `(*Substrate).Lease()` returns a `net.Conn` view; each cascade rung takes its own lease, and closing a lease releases only that lease's reads. `Substrate.Close` (reached through `Agent.Close`) ends every lease and closes the conn.
- **vnet** (`internal/vnet`): `NewHost(pipe, network)` / `NewClient(pipe)` run a wireguard-go `tun/netstack` stack (host `10.64.0.1`, client `10.64.0.2`, service port 51820) with two pumps between the stack's TUN and the pipe, and own the pipe on success. The stack MTU is the fixed `carrier.SessionMTU` (1200). `Host.Accept` yields TCP conns, or — through `endpoint.NewFlowListener` over the stack's UDP socket — one flow `net.Conn` per remote address; `Client.Dial` opens one. `Done()` closes once the pipe fails or the stack is closed.
- **Endpoint** (`internal/endpoint`): the `Endpoint` interface — `Network()`, `Listen(ctx, port, dial Dialer)` (the client's local side, returning a `*Listener` with `Serve`/`Close`), `Serve(ctx, conn, port)` (the host's: dial `localhost:port`, pipe). Each network is one file (`tcp.go`, `udp.go`) over the shared accept loop and `pipe` in `endpoint.go`; `flows.go` is `NewFlowListener`, the UDP demultiplexer both the client's local listener and the host's netstack use. Endpoints only ever see a `net.Conn`. **Add a network = one file + one entry in the `endpoints` map** (and a vnet listener/dialer for it).

### Role flows

- **Host** (`tunnel/host.go`): host → DHT (`ModeAutoServer`) → `WaitForNetworkReady` → `newCascadeEnv` → encode token → register negotiate, control, and (unless a tier is forced) floor data handlers **before** announcing the token. Each negotiate stream runs `SessionManager.begin` → `negotiateHost` → `SessionManager.servePeer` → `end`: floor → `floorPipe`; `vnet.NewHost` over the pipe; `attach`; accept virtual conns → `ep.Serve`.
- **Client** (`tunnel/client.go`): `DecodeToken` → DHT (`ModeClient`) → `FindPeer` → `Connect` → `OpenSignalStream(NegotiateProtocolID)` → `negotiateClient` → `openDataPlane` (floor → `newClientFloorPipe`; `vnet.NewClient`) → `ep.Listen` dialing through the client netstack. The negotiate stream then stays open as the control link.

### Cascade (`tunnel/cascade.go`, `tunnel/wire.go`)

`-tunnel-mode` (`auto` default, `wireguard`/`quic` forced, or `libp2p`) narrows each side's advertised list; both sides compute the same intersection (`RequiredCascade`/`SharedCascade`) with no extra round trip.

Sequence: swap `Hello` (tiers, each with its carrier's credential) → if an upper tier is shared, swap `PunchInfo` and punch (lockstep retries up to `-punch-attempts`, swapping `PunchOutcome`) → client walks the rungs on that one substrate, each on a fresh `sub.Lease()`: `Attempt{t}` → host echoes and only then calls `Serve` → client `Dial`s → `Attempt{t, Commit}` both ways → done. All rungs failed: client sends `Attempt{libp2p}` and both sit on the floor. `plane.close()` releases the pipe, then the `nat.Agent` that owns the substrate.

The negotiate wire is a **hand-written binary codec**, not gob: 4-byte BE length + payload starting with `wireVersion`. Each message's `code(*codec)` method both encodes and decodes it, so the two directions cannot drift. `swap`/`send`/`receive` work on a plain `io.ReadWriter` (`io.Writer`/`io.Reader`); `swap` sends before it receives, so the stream must buffer one frame. Its bytes are pinned by goldens (see Testing).

### Long-lived streams (`tunnel/stream.go`)

libp2p resets every stream when it migrates a session from a relay to a direct connection, so the control link and the floor's data stream are each held in a `slot`: `adopt` swaps a new stream in and resets the old, `lose` retires one only if it is still current, `wait` waits out a gap, and `shut` ends the slot (a stream adopted afterwards is refused). The client keeps a slot filled with `keepOpen`; the host adopts whatever the client opens.

### Floor pipe (`tunnel/floor.go`)

Packets framed as a u16 BE length + packet, one `Write` per packet, on `/mtunnel/data/3.0.0`. The client opens it through `p2p.OpenDataStream` (the `-connection-mode` policy, `WithNoDial`); the host's handler hands it to `SessionManager.adoptData`, which waits for that peer's session to attach. A lost stream is not fatal: `Send` drops while none is up, `Recv` waits, the client reopens it via `keepOpen`, and the host adopts the replacement (resetting the old one). The session netstack retransmits across the gap.

### Control link (`tunnel/link.go`)

One long-lived libp2p control link per session. It starts as the negotiate stream, stays open for the session's life once negotiation succeeds, and carries one message: `Bye`. There is no heartbeat — `Connectedness` (and `vnet`'s `Done`) is the liveness signal. `link.run` returns `true` when the peer says `Bye` and `false` when the link is closed locally (`close`, or `bye`, which sends `Bye` first).

A lost stream does not end the session: the client reopens it on `/mtunnel/control/3.0.0` through `keepOpen` → `p2p.OpenControlStream`, and the host's `SessionManager.adoptControl` swaps it in (or answers a peer with no session with `Bye`).

### Shutdown ordering

Stop accepting → close netstack and virtual conns → release pipe → release substrate → close libp2p last.

- **Host** (`RunHost`): `RemoveStreamHandler` ×3 (data, negotiate, control) → `sessions.Shutdown()` → deferred `p2p.Close` → "Shutdown completed." Inside `Shutdown`: `closing = true` and every session taken out of the map under the lock → `hangUp` each attached one (`DISCONNECT`, `bye`, `ClosePeer`, `stop`) and `stop` the rest → `handlers.Wait()`. Stopping sessions must precede `handlers.Wait()`: a handler serves its session until stopped — reversing it hangs.
- **Session** (`servePeer`): a watcher waits for `gone`, `stack.Done()`, or the session's ctx, then `stop` → `link.close` → `stack.Close` (closes the pipe, ends `Accept`); the accept loop returns, and its defers run `forwards.Wait` → `stopGone` → `stack.Close` → `plane.close` (pipe, then `nat.Agent`). The handler's own defers then `Unprotect` and `end`.
- **Client** (`RunClient`): the LIFO defer stack — `control.bye()` → `stopGone()` → `forwarder.Close()` → `stack.Close()` → `Unprotect` → `p.close()` → `p2p.Close` → `wg.Wait()` → "Shutdown completed."

### Invariants (read before changing the relevant area)

- **Limited connections** (`p2p/stream.go`): relay floor data streams (`relay-only`, the `direct-first` fallback) and every signalling stream use `network.WithAllowLimitedConn`; without it libp2p refuses streams over a relay-only connection and traffic silently fails until hole punching completes. `OpenControlStream` and the floor's data stream (`tunnel/client.go::openDataPlane`) use `WithNoDial`: a redial could resurrect a peer the host just disconnected.
- **Network-ready gate** (`p2p/host.go::WaitForNetworkReady`): the host announces its token only once it has a dialable address. Upper bound, not a fixed delay.
- **Disconnect = `NotConnected`** (`tunnel/session.go::peerGone`): one connection closing is not a disconnect; libp2p cycles relay ↔ direct connections. `peerGone` also checks once after registering, since `Notify` does not replay. A session also ends when its netstack's `Done` closes (the pipe died).
- **One session per peer** (`SessionManager`): `begin` registers the session when its negotiate stream arrives and `end` removes it when the handler returns, checking identity (after `Remove`, a successor may hold the entry). A second negotiate stream from a peer that already has a session is reset, never displacing it. `ready` closes at `attach`, after which `link`, `floor`, `tier` and `addr` are fixed.
- **Session events**: exactly one `CONNECTED` at `attach` and one `DISCONNECT` per attached session, however many virtual conns it carries; a session that never attaches emits neither and is not listed. `closing` is set under the same lock `begin`'s `WaitGroup.Add` takes, and `attach` is a no-op for a session no longer registered. `Remove` and `Shutdown` take the session out of `sessions` under the lock before `hangUp` emits, so its own `end` then finds nothing.
- **`servePeer` desynced reset**: a negotiate stream that fell out of step is reset only *after* the peer is attached, because the reset prompts the client to reopen its control link, and a reopen arriving first would be reset rather than adopted.
- **Flow identity** (`endpoint/flows.go`): `flow.Close` checks identity, not just source address — a reaped flow's late `Close` must not evict its replacement. `flowListener.flow` touches a flow under the lock the reaper checks under, so a flow handed out is never reaped before its datagram is queued. The read loop never blocks on a consumer: a full accept queue drops the new flow, a full flow queue drops the datagram, and each local conn's virtual dial runs in its own goroutine (`acceptLocalConns`).
- **IPv4 local UDP** (`endpoint/udp.go::udpEndpoint.Serve`): the host dials its local UDP service with `udp4`: `localhost` resolves to `::1` first and a UDP dial never falls back.
- **vnet pumps**: the outbound pump drains the stack until the device closes, even after the pipe failed — netstack hands packets over while holding endpoint locks, so an undrained stack deadlocks its own `Close`. `stack.Close` closes the pipe *before* the device, so a `Send` blocked on the pipe is released first, and waits for the inbound pump to exit before closing the device — a packet it injects can make netstack send on the channel the device's `Close` closes. Listeners exist before the pumps start, or an early packet is answered with a reset.
- **Forward aborts on error** (`endpoint/tcp.go::copyAndCloseWrite`): EOF half-closes; any copy error closes both sides, or the surviving direction can block forever writing to a local service that nothing drains. Cancelling the forward's ctx closes both too (`endpoint/endpoint.go::pipe`): after a half-close the other direction blocks reading a local conn only closing releases.
- **Reopens are paced** (`tunnel/stream.go::keepOpen`): opens are at least `reopenInterval` apart, so a host that accepts and drops a stream cannot spin the client. The control link also waits `reopenInterval` after a loss before reopening, since a relay-to-direct migration resets streams before the new connection can carry one; the floor's first open is immediate, and later ones are paced from the previous open.
- **Session MTU**: `carrier.SessionMTU` (1200) must fit every pipe; nothing checks it at runtime. QUIC runs with `DisablePathMTUDiscovery`, so a DATAGRAM is bounded by quic-go's 1280-byte initial packet; `carrier/quic_test.go::TestPipeCarriesSessionMTU` guards it, and `carrier/wireguard_golden_test.go` checks it against `wgMTU`.
- **One substrate, many rungs** (`nat/substrate.go`): pion/ice's deadline setters are stubs, so a rung cannot release its blocked reads with a deadline; it releases them by closing its lease, which leaves the conn and any queued packets to the next lease. A lease's deadline setters do nothing. `lease.Read` checks its own closed channel non-blockingly *before* its select: with a packet also ready, select picks at random, and a closed lease must leave packets to the next one.
- **QUIC close order** (`carrier/quic.go::quicPipe.Close`): `CloseWithError` → listener → lease (`packetConn`) → transport. `Transport.Close` wakes its read loop with a read deadline, which a lease ignores, and then waits for that loop — so the lease must close first.
- **WireGuard bind** (`carrier/bind.go::wgBind.Close`): closing the bind closes the lease, which releases the receive loop `device.Close` waits for; `device.Up` closes the bind before its first `Open`, which must not close the lease. `wgDevice.Close` runs `Down` before `Close`.
- **Lockstep punch**: each side knows only its own ICE verdict, so both swap `PunchOutcome` and keep a substrate only if both landed one; effective attempts are `EffectivePunchAttempts` (min, zero meaning one). Each retry gets a fresh `nat.Agent`.
- **Host acks before serving**: QUIC's `Serve` blocks until the client dials, which it does only after the ack. A refused rung is signalled by nothing. The host's wait for the next `Attempt` has no timeout (the client's handshake timeout may be longer). After `errRungCommit` the session ends rather than falling to the floor.
- **Credentials**: carried in `Hello`, keyed by tier. They are trusted because the negotiate stream is Noise-authenticated to the peer ID the token names; the token carries no carrier key.
- **QUIC pinning** (`carrier/quic.go::pinnedTo`): nothing is persisted, so there is no CA. `InsecureSkipVerify` is set, and `VerifyPeerCertificate` pins the SHA-256 fingerprint received in `Hello`. Never drop the callback with it.
- **Token compatibility** (`p2p/token.go`): gob omits zero values (an original token arrives with no version — that absence *is* the detection), ignores unknown fields (a generation-2 token's `WireGuardPubKey`), and matches on kind. So: keep the struct name `Token`, field names/order/kinds, `ID` as `peer.ID`, and never give `endpoint.Network` or `TokenVersion` marshal methods. `TokenVersion` (how the token is written; 2 is current, 1 was generation 2) and `ProtocolGeneration` (what streams speak, 3) move independently; `checkVersion` is the only place they meet. `Encode` always stamps `TokenVersionCurrent`; `DecodeToken` runs `checkVersion`, rejecting unreachable versions up front and naming the build that made them. The protocol IDs (`DataProtocolID`, `NegotiateProtocolID`, `ControlProtocolID`) are plain constants of the current generation.
- **Bye timing**: never send `Bye` before the commit ack. Its frame `000000020101` is byte-identical to `PunchOutcome{OK: true}`, so a `Bye` sent mid-punch would read as "punch succeeded".
- **Reopen during negotiation**: `adoptControl` resets (not `Bye`s) a reopen from a peer whose session has not attached yet — a client can give up on a punch before the host does, and `Bye` would end a session about to land on the floor. Likewise `adoptData` waits for `ready` (or the session's end) rather than refusing a stream that arrives before attach.

### JSON events (`tunnel/events.go`)

Advisory and optional. Host mode reads newline-delimited JSON requests from stdin (`LIST`, `DISCONNECT`, `SHUTDOWN`); both roles emit `TOKEN`, `CONNECTED`, `DISCONNECT`, `LIST`, `ERROR` to stdout. `CONNECTED` carries `tier` as a `carrier.ID` (a string in JSON). Write failures are logged, never propagated. The client passes `nil` sessions. JSON here, a binary codec and gob elsewhere, is deliberate: this channel's audience is an external supervisor.

### Logging

Always on: `tunnel_tier_selected`, `tunnel_tier_fallback` (outcome: `failed`, `punch-failed`, `request-failed`), `tunnel_punch_retry`, `tunnel_nat_punch`. `-diagnostic` switches slog to JSON at debug level and adds `test_configuration`, candidate detail on `tunnel_nat_punch`, and verbose wireguard-go/pion logs.

## Testing conventions

Stdlib `testing` only — table-driven, `t.Run`/`t.Parallel`, no testify. Data-plane work stays testable without a real network:

- **Goldens are the wire-compat safety net.** `p2p/token_test.go::TestTokenEncodingIsPinned`, `tunnel/wire_golden_test.go` (negotiate/control/floor frames and `TestCascadeOrderIsPinned`), `carrier/quic_golden_test.go`, and `carrier/wireguard_golden_test.go`. A refactor that changes any of them changes the wire.
- `carrier/wireguard_test.go` runs two real `device.Device`s over a loopback UDP pair, so the Noise handshake is genuinely exercised; `carrier/quic_test.go` does the same for QUIC, including the session-MTU bound.
- `nat/substrate_test.go` covers the lease hand-off: a closed lease releases only its own reads and leaves queued packets to the next, datagrams arrive whole, and `Substrate.Close` ends every lease.
- `endpoint/udp_test.go` covers `NewFlowListener` (flow identity, a handed-out flow not reaped, no queued flow after close) and the client's UDP listener (per-flow forwarding, a stalled dial not blocking other flows).
- `vnet/vnet_test.go` runs both netstacks over an in-memory pipe: TCP and UDP round trips, flow boundaries and identity, and a multi-second pipe outage a TCP conn and a UDP flow survive.
- `tunnel/cascade_test.go` runs the real ladder (real WireGuard, real QUIC, production `negotiateHost`) over a loopback UDP pair wrapped in `nat.NewSubstrate`, with only the punch replaced via the injected `punchFactory`, then carries TCP and UDP through netstacks on the winning pipe. Each rung takes its own lease as in production, so a rung whose teardown leaves the substrate unusable fails it.
- `tunnel/floor_test.go` runs the production host handlers and client floor over a mocknet and loses the data stream (reset, and connection close) under a live TCP conn, and `TestReopenIsPaced` pins the reopen pacing; `tunnel/link_test.go` covers the control link (reopen, `Bye`, migration over a mocknet). The mocknet tests skip under `-short`.

What genuinely needs field verification, and should not be faked: ICE against real NAT types, timeout tuning under real loss, real relay → direct migration, and the cascade's real-world fallback timing.
