# AGENTS.md

Design and decisions behind the tunnel. Usage and commands are in [README.md](README.md).

## Model

```
app ⇄ endpoint ⇄ quicnet ⇄ pipe {punched UDP, libp2p floor} ⇄ quicnet ⇄ endpoint ⇄ app
```

libp2p finds the peer, authenticates it, and carries signalling. Each session is one QUIC connection: a TCP conn is one QUIC stream, and a UDP flow rides QUIC datagrams. The **pipe** under that connection is negotiated per session: a UDP socket punched by `pion/ice`, or a libp2p stream as the always-available floor.

Decisions:

- **Pipes carry packets, not streams.** QUIC owns reliability, congestion control, and encryption, so a pipe may drop packets and QUIC retransmits across the gap. TCP and UDP need no per-path code, and a session survives libp2p resetting its streams.
- **Data plane off libp2p.** A session libp2p still relays can carry traffic over a direct punched path.
- **A stream opens with a marker byte.** QUIC announces a stream only with its first frame, so the client writes one byte (`0x00`) on open; otherwise the host would never dial a service that speaks first.
- **UDP datagrams are fragmented.** One DATAGRAM frame must fit one packet, so a larger payload is split into at most 64 near-equal fragments and reassembled on the far side; losing any fragment drops the datagram. The ALPN (`mtunnel/4`) versions the fragment format.

## Packages

| Package | Owns |
| --- | --- |
| `cmd/tunnel` | Flags, validation, role dispatch |
| `internal/tunnel` | `RunHost` / `RunClient`, negotiation, sessions, floor pipe, control link, JSON events |
| `internal/p2p` | libp2p hosts, DHT, token, protocol IDs, streams |
| `internal/nat` | ICE punch → one direct `net.Conn` |
| `internal/quicnet` | One QUIC session over a `Pipe`: identity and pinning, `Dial` / `Listen`, TCP and UDP adapters, fragment codec |
| `internal/endpoint` | Local TCP/UDP ⇄ virtual `net.Conn`, stdlib only |

`endpoint`, `nat`, and `quicnet` never import libp2p. `quicnet` imports only the stdlib, quic-go, and `endpoint`.

Seams:

- **Pipe** (`quicnet.Pipe`): `Send`, `Recv`, `Close` over whole QUIC packets — dropped or reordered, never split or merged. `quicnet.ConnPipe` wraps the punched conn; the floor lives in `tunnel/floor.go`.
- **Endpoint**: add a network with one file, one entry in `endpoints`, and a quicnet dialer/listener for it. Endpoints only see a `net.Conn`.

## Negotiation

Both sides advertise path bits filtered by `-tunnel-mode` (`punch` 0x01, `libp2p` 0x02) and compute the same intersection. No extra round trip is needed, and a forced mode on either side pins the result.

1. Swap `Hello`: path bits, this run's QUIC certificate fingerprint, punch attempts, and the punched-path handshake timeout.
2. If `punch` is shared, swap ICE info and punch. Each side knows only its own verdict, so both swap an `Outcome` after every attempt and keep the conn only if both landed one. Retries use a fresh agent; both use the lower attempt count.
3. On a punched conn the client runs `quicnet.Dial` and the host `quicnet.Listen` (packet size 1280), both bounded by the larger of the two handshake timeouts. Both swap the handshake verdict and keep the path only if both completed it; otherwise they fall to the floor if it is shared. A failed verdict swap ends the session.
4. On the floor the client waits for its first floor stream, then dials (packet size 1452). There is no verdict swap.

Decisions:

- **ICE starts only once `punch` is agreed**, so a libp2p-only session pays nothing.
- **Fingerprints ride `Hello`**, trusted because the negotiate stream is authenticated by libp2p to the peer ID in the token. The token carries no QUIC key. With a fresh identity per run and nothing persisted, there is no CA.
- **Packet size per path.** The punched path crosses real networks, so 1280 leaves room for tunnel and PPPoE headers under a 1500-byte MTU. Floor packets ride a reliable stream, so they take quicnet's largest. Path MTU discovery is off, so the size never changes.
- **No live migration between paths.** The paths use different packet sizes, quic-go's path API is client-only, and the floor already survives stream resets. A session stays on the path it settled on.
- **Hand-written binary codec** for the negotiate wire (4-byte length + versioned payload), pinned by goldens.

## Security

- **quicnet**: TLS 1.3 with key exchange pinned to the hybrid post-quantum `X25519MLKEM768`, so a classical-only peer fails the handshake instead of downgrading. The peer certificate is pinned by SHA-256 fingerprint; certificates are Ed25519 and fresh per run.
- **libp2p**: TLS only (Noise dropped), TCP and QUIC transports (WebRTC dropped). Its key exchange follows Go's default, which includes the hybrid, and cannot be pinned without a fork. Peer identities and signatures stay Ed25519; libp2p has no post-quantum signatures.
- Floor traffic is end to end inside the pinned QUIC session, so the relay and libp2p's own encryption are not trusted with it.

## Session lifecycle

The negotiate stream stays open as the session's **control link** and carries one message, `Bye`. There is no heartbeat beyond QUIC's keep-alive. A session ends on `Bye`, on libp2p reporting the peer `NotConnected` (also while negotiating; not one connection closing, since libp2p cycles relay ↔ direct), or when its QUIC connection ends (60 s idle, peer close, or the pipe dying).

libp2p resets streams when it migrates a connection, so long-lived streams sit in a `slot`. The client reopens a lost control or floor stream, paced by `reopenInterval`, and the host adopts the replacement. On the floor, `Send` drops packets while no stream is up and QUIC retransmits.

Shutdown goes stop accepting → `Bye` → close the QUIC session and its conns → release pipe → close libp2p last.

## Compatibility

This is **protocol generation 4** and does not interoperate with earlier generations. Protocol IDs carry the generation (`/mtunnel/*/4.0.0`), so incompatible builds fail at first contact. `TokenVersionCurrent` is 3, so a generation-3 token (version 2) is rejected before connecting.

The token is gob, so it decodes across versions. Gob omits zero values, ignores unknown fields, and matches by name and kind. That constrains `p2p.Token`: keep its name, field names, order, and kinds, and never give `endpoint.Network` or `TokenVersion` marshal methods. A missing version *is* how a pre-versioning token is detected. `TokenVersion` (how the token is written) and `ProtocolGeneration` (what streams speak) move independently and meet only in `checkVersion`.

JSON events on stdout are for an external supervisor; logs go to stderr.

## Invariants

- Relayed floor streams and all signalling streams use `WithAllowLimitedConn`, or libp2p silently refuses them on relay-only connections. Control and floor reopens also use `WithNoDial`, so they cannot resurrect a disconnected peer.
- The host announces its token only after it has a dialable address.
- `SessionManager` emits exactly one `CONNECTED`, after the QUIC handshake, and one `DISCONNECT` per session, however many conns it carries. `closing` is set under the lock every `WaitGroup.Add` takes. Shutdown stops peers before waiting on negotiators, or it hangs.
- While a peer is still negotiating, a reopened control stream is reset rather than answered with `Bye`. The host adopts a floor stream as soon as it arrives, since the client opens it before the floor handshake.
- A punched session is kept only if both handshake verdicts are OK. The client waits for its first floor stream before dialing, or a dropped Initial waits out a retransmit timer.
- `-direct-timeout` is capped at 25 s so a direct-first floor stream plus its 30 s relay fallback fits the floor start budget, which the host's floor `Listen` also covers.
- quicnet closes conn → pipe → transport: `Transport.Close` waits for a read loop that only a closed pipe releases, since pipe deadlines are no-ops.
- A stream's `Close` never calls `CancelWrite` after `CloseWrite` sent FIN; quic-go would discard the unacknowledged tail.
- The TLS curve pin and `pinnedTo` must never be dropped: `InsecureSkipVerify` is on, and `pinnedTo` is the only certificate check.
- The reassembler validates every fragment field before allocating, and caps partials in number (64), bytes (1 MiB), and age (300 ms).
- The punched conn drops writes that look like STUN: pion refuses to send them, and a write error would end the QUIC connection, while a drop is only retransmitted.
- A TCP forward closes both sides on any copy error or cancellation; only EOF half-closes.
- UDP flows: removal checks flow identity, not just address; a datagram reader never blocks on one slow flow; the host dials its local service over `udp4`, since `localhost` resolves to `::1` first and UDP never falls back.
- The floor has one writer, which drains every packet queued since its last write in a single stream `Write`, so frames are never interleaved and a burst costs one syscall. `Send` blocks once 256 KiB is queued, so a stalled stream still holds QUIC back.

## Testing

Tests check how the flow behaves through its surfaces (negotiation, session handlers, pipes, endpoints, events), never how the code is built. Stdlib `testing`, table-driven, always `-race`. Nothing needs a real network: quicnet runs real QUIC over in-memory pipes (lossy and reordering), fragments get goldens, randomized permutation tests, and a fuzz target, negotiation runs the production flow over loopback UDP with only the punch injected, and the floor and control link run over a libp2p mocknet.

Goldens pin every wire format: token, `Hello` / `Outcome` / `Bye` and floor frames, path bits, fragment frames, the stream open marker, and the TLS and QUIC parameters. If a refactor changes one, it changes the wire.

What needs field testing and should not be faked: ICE against real NATs and QUIC keep-alive against NAT timeouts, 1280 vs 1452 on real MTUs, recovery after real floor gaps and relay → direct migration, pion ICE failing a disconnected path after 25 s, TLS-only reachability on the public DHT, and real game traffic.

`gofmt -l .` flags some files only for CRLF line endings.
