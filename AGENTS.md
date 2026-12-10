# AGENTS.md

Design and decisions behind the tunnel. Usage and commands are in [README.md](README.md).

## Model

```
app ⇄ endpoint ⇄ netstack ⇄ pipe {WireGuard, QUIC, libp2p floor} ⇄ netstack ⇄ endpoint ⇄ app
```

libp2p finds the peer, authenticates it, and carries signalling. Each session runs a userspace TCP/IP stack on both ends. The **pipe** between the two stacks is negotiated per session: WireGuard, then QUIC, over one socket punched by `pion/ice`, with a libp2p stream as the always-available floor.

Decisions:

- **Pipes carry packets, not streams.** Connections live in the netstacks, so the pipe may drop packets and TCP retransmits across the gap. TCP and UDP need no per-carrier code, and a session survives libp2p resetting its streams.
- **Data plane off libp2p.** A session libp2p still relays can carry traffic over a direct punched path.

## Packages

| Package | Owns |
| --- | --- |
| `cmd/tunnel` | Flags, validation, role dispatch |
| `internal/tunnel` | `RunHost` / `RunClient`, cascade, sessions, floor pipe, control link, JSON events |
| `internal/p2p` | libp2p hosts, DHT, token, protocol IDs, streams |
| `internal/nat` | ICE punch → one `Substrate` that rungs share through leases |
| `internal/carrier` | Packet pipes over the substrate: WireGuard, QUIC |
| `internal/vnet` | Per-session netstack over a pipe: host listener, client dialer |
| `internal/endpoint` | Local TCP/UDP ⇄ virtual `net.Conn`, stdlib only |

`endpoint`, `nat`, `carrier`, and `vnet` never import libp2p; `carrier` sees nothing but a `net.Conn`.

Seams:

- **Pipe**: `Send`, `Recv`, `Close` over whole IP packets — dropped, never split or merged. WireGuard, QUIC, and the floor are each one.
- **Carrier**: turns a substrate into a pipe and owns its per-run credential. Add one with one file and one entry in `registry`, whose order *is* the cascade order. The floor is not a `Carrier`; it lives in `tunnel/floor.go`.
- **Endpoint**: add a network with one file, one entry in `endpoints`, and a vnet listener/dialer for it. Endpoints only see a `net.Conn`.

## Negotiation

Both sides advertise tiers filtered by `-tunnel-mode`, each with its carrier's credential, and compute the same intersection. No extra round trip is needed, and a forced mode on either side pins the result.

1. Swap `Hello`.
2. If an upper tier is shared, swap ICE info and punch. Each side knows only its own verdict, so both swap the outcome and keep the substrate only if both landed one. Retries use a fresh agent.
3. The client walks the rungs on that single substrate: `Attempt` → host acks, then serves → client dials → both commit.
4. If every rung fails, both settle on the libp2p floor.

Decisions:

- **One punch, many rungs.** A failed WireGuard handshake retries as QUIC on the same socket. ICE starts only once an upper tier is agreed, so a libp2p-only session pays nothing.
- **Leases, not deadlines.** pion's deadline setters are stubs. Each rung reads through its own `Substrate.Lease`, and closing a lease releases that rung's reads without closing the socket the next rung needs.
- **Host acks before serving.** QUIC's `Serve` blocks until the client dials, so the client must know the host is ready.
- **Credentials ride `Hello`**, trusted because the negotiate stream is Noise-authenticated to the peer ID in the token. The token carries no carrier key. QUIC pins the peer certificate's fingerprint; with nothing persisted there is no CA.
- **One session MTU.** `carrier.SessionMTU` (1200) fits every pipe, so the netstack never depends on which pipe won.
- **Hand-written binary codec** for the negotiate wire (4-byte length + versioned payload), pinned by goldens.

## Session lifecycle

The negotiate stream stays open as the session's **control link** and carries one message, `Bye`. There is no heartbeat. A session ends on `Bye`, on libp2p reporting the peer `NotConnected` (not one connection closing, since libp2p cycles relay ↔ direct), or on its netstack's `Done` (the pipe died).

libp2p resets streams when it migrates a connection, so long-lived streams sit in a `slot`. The client reopens a lost control or floor stream, paced by `reopenInterval`, and the host adopts the replacement. On the floor, `Send` drops packets while no stream is up and the netstack retransmits.

Shutdown goes stop accepting → close netstack and virtual conns → release pipe → release substrate → close libp2p last.

## Compatibility

This is **protocol generation 3** and does not interoperate with earlier generations. Protocol IDs carry the generation (`/mtunnel/*/3.0.0`), so incompatible builds fail at first contact.

The token is gob, so it decodes across versions. Gob omits zero values, ignores unknown fields, and matches by name and kind. That constrains `p2p.Token`: keep its name, field names, order, and kinds, and never give `endpoint.Network` or `TokenVersion` marshal methods. A missing version *is* how a pre-versioning token is detected. `TokenVersion` (how the token is written) and `ProtocolGeneration` (what streams speak) move independently and meet only in `ProtocolsFor`.

JSON events on stdout are for an external supervisor; logs go to stderr.

## Invariants

- Relayed floor streams and all signalling streams use `WithAllowLimitedConn`, or libp2p silently refuses them on relay-only connections. Control and floor reopens also use `WithNoDial`, so they cannot resurrect a disconnected peer.
- The host announces its token only after it has a dialable address.
- `SessionManager` emits exactly one `CONNECTED` and one `DISCONNECT` per session, however many virtual conns it carries. `closing` is set under the lock every `WaitGroup.Add` takes. Shutdown stops peers before waiting on negotiators, or it hangs.
- While a peer is still negotiating, a reopened control stream is reset rather than answered with `Bye`, and a floor stream waits for the session to attach. A desynced negotiate stream is reset only after its peer is attached.
- Never send `Bye` before the commit ack. Its frame is byte-identical to a successful punch outcome.
- vnet's outbound pump drains the stack even after the pipe dies, or netstack deadlocks its own `Close`. `Close` releases the pipe before the device and waits for the inbound pump first. Listeners exist before pumps start, or an early packet draws a reset.
- A TCP forward closes both sides on any copy error or cancellation; only EOF half-closes.
- UDP flows: removal checks flow identity, not just address; the flow reader never blocks on one slow flow; the host dials its local service over `udp4`, since `localhost` resolves to `::1` first and UDP never falls back.
- QUIC disables path MTU discovery, which bounds a datagram by its initial packet size; `TestPipeCarriesSessionMTU` guards that it still fits `SessionMTU`.

## Testing

Stdlib `testing`, table-driven, always `-race`. Nothing needs a real network: carriers run real WireGuard and QUIC over loopback sockets, vnet runs both netstacks over an in-memory pipe, the cascade runs the production ladder with only the punch injected, and the floor and control link run over a libp2p mocknet.

Goldens pin every wire format: token, negotiate and control frames, floor packets, cascade order, and WireGuard and QUIC parameters. If a refactor changes one, it changes the wire.

What needs field testing and should not be faked: ICE against real NATs, timeouts under real loss, real relay → direct migration, and real-world fallback timing.

`gofmt -l .` flags some files only for CRLF line endings.
