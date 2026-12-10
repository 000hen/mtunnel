# mtunnel-libp2p

A reverse tunnelling binary built on [go-libp2p](https://github.com/libp2p/go-libp2p). A **host** exposes a local TCP or UDP service; a remote **client** reaches it through libp2p relays and hole punching, so neither side needs public inbound connectivity. One binary plays both roles.

## Usage

Host — forward `localhost:8080` and print a connection token:

```powershell
./tunnel.exe -port 8080 [-network tcp|udp]
```

Client — listen locally (`-port 0` picks a free port) and tunnel to the host:

```powershell
./tunnel.exe -token <TOKEN> -port 0
```

The network type travels in the token. Both peers must run the same protocol generation (this build is generation 3). This build rejects a token from another generation before connecting, with an upgrade message. An original pre-versioning client cannot detect a newer token and fails only when it connects.

### Flags

| Flag | Default | Purpose |
| --- | --- | --- |
| `-port` | | Host: local port to forward. Client: local listen port (`0` = any). |
| `-network` | `tcp` | `tcp` or `udp` (host only). |
| `-token` | | Selects client mode. |
| `-tunnel-mode` | `auto` | `auto`, `wireguard`, `quic`, or `libp2p`. See [Transport](#transport). |
| `-connection-mode` | `direct-first` | libp2p stream policy: `direct-only`, `direct-first`, `relay-only`. |
| `-transport` | `default` | libp2p transport: `default`, `quic`, `tcp`, `webrtc`. |
| `-dht-mode` | `close-after-connect` | Client DHT lifecycle: `close-after-connect`, `no-refresh`, `current`. |
| `-direct-timeout` | `15s` | Wait for a direct libp2p connection before relay fallback. |
| `-relays` | | Dedicated relay multiaddrs (host only). |
| `-stun-servers` | built-in | STUN servers for the NAT punch. |
| `-punch-gather-timeout` | `3s` | Candidate gathering budget. |
| `-punch-timeout` | `8s` | Connectivity check budget. |
| `-punch-attempts` | `2` | Punch attempts; the lower of the two peers' values wins. |
| `-handshake-timeout` | `6s` | Per-tier handshake budget before falling back. |
| `-diagnostic` | `false` | JSON debug logs on stderr. |

### Session control

Host mode reads newline-delimited JSON on stdin and writes JSON events on stdout, for an external supervisor:

```json
{"action":"LIST"}
{"action":"DISCONNECT","session_id":"<peer-id>"}
{"action":"SHUTDOWN"}
```

Events: `TOKEN`, `CONNECTED` (with the selected `tier`), `DISCONNECT`, `LIST`, `ERROR`.

## Transport

libp2p always handles discovery (Kademlia DHT), authentication, and signalling. Forwarded traffic runs through a userspace TCP/IP stack on each side of the session, and the IP packets between the two stacks ride a negotiated **tier**:

| Tier | Carries packets over |
| --- | --- |
| `wireguard` | WireGuard on a directly punched UDP socket |
| `quic` | QUIC datagrams on the same punched socket |
| `libp2p` | One libp2p stream per session, direct or relayed — always available |

Because a tier only carries packets, TCP and UDP work the same on every tier, and connections survive the tier dropping packets for a while, such as during a relay-to-direct migration.

The punch is a `pion/ice` exchange against public STUN servers, independent of libp2p's own hole punching. In `auto` mode the peers try WireGuard, then QUIC on the same socket, then fall back to libp2p. Forcing `wireguard` or `quic` fails instead of degrading; `libp2p` skips the punch. Each side logs `tunnel_tier_selected` once a session settles. Each failed tier handshake logs a `tunnel_tier_fallback`. A failed punch logs a single `punch-failed` fallback, since it rules out every upper tier at once.

## Development

Requires Go 1.25+.

```powershell
go build ./cmd/tunnel
go build -ldflags "-s -w" ./cmd/tunnel   # stripped release binary
go test ./... -race
go vet ./...
go fmt ./...
```

Tests need no real network: carriers and netstacks run over loopback sockets and in-memory pipes, and golden tests pin every wire format. Design notes and invariants are in [AGENTS.md](AGENTS.md).

## License

MIT — see [LICENSE](LICENSE).
