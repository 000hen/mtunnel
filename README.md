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

The network type travels in the token. Both peers must run the same protocol generation (this build is generation 4). This build rejects a token from another generation before connecting, with an upgrade message. An original pre-versioning client cannot detect a newer token and fails only when it connects.

### Flags

| Flag | Default | Purpose |
| --- | --- | --- |
| `-port` | | Host: local port to forward. Client: local listen port (`0` = any). |
| `-network` | `tcp` | `tcp` or `udp` (host only). |
| `-token` | | Selects client mode. |
| `-tunnel-mode` | `auto` | `auto`, `punch`, or `libp2p`. See [Transport](#transport). |
| `-connection-mode` | `direct-first` | Floor data stream policy: `direct-only`, `direct-first`, `relay-only`. |
| `-transport` | `default` | libp2p transport: `default` (TCP and QUIC), `quic`, `tcp`. |
| `-dht-mode` | `close-after-connect` | Client DHT lifecycle: `close-after-connect`, `no-refresh`, `current`. |
| `-direct-timeout` | `15s` | Wait for a direct floor data stream before relay fallback; at most `25s`. |
| `-relays` | | Dedicated relay multiaddrs (host only). |
| `-stun-servers` | built-in | STUN servers for the NAT punch. |
| `-punch-gather-timeout` | `3s` | Candidate gathering budget. |
| `-punch-timeout` | `8s` | Connectivity check budget. |
| `-punch-attempts` | `2` | Punch attempts; the lower of the two peers' values wins. |
| `-handshake-timeout` | `6s` | QUIC handshake budget on the punched path before falling back; the higher of the two peers' values wins, at most `1m`. |
| `-diagnostic` | `false` | JSON debug logs on stderr. |

### Session control

Host mode reads newline-delimited JSON on stdin and writes JSON events on stdout, for an external supervisor:

```json
{"action":"LIST"}
{"action":"DISCONNECT","session_id":"<peer-id>"}
{"action":"SHUTDOWN"}
```

Events: `TOKEN`, `CONNECTED` (with the selected `tier`), `DISCONNECT`, `LIST`, `ERROR`.

`tier` is now `punch` or `libp2p`. Generation 3 reported `wireguard`, `quic`, or `libp2p`, so a supervisor matching on those must be updated.

## Transport

libp2p always handles discovery (Kademlia DHT), authentication, and signalling. Each session's forwarded traffic is one QUIC connection — a TCP connection is a QUIC stream, a UDP flow rides QUIC datagrams — and its packets ride a negotiated **path**:

| Path | Carries QUIC packets over |
| --- | --- |
| `punch` | A directly punched UDP socket |
| `libp2p` | One libp2p stream per session, direct or relayed — always available |

Because a path only carries packets, TCP and UDP work the same on both, and connections survive the path dropping packets for a while, such as during a relay-to-direct migration. The QUIC session uses TLS 1.3 pinned to the hybrid post-quantum key exchange `X25519MLKEM768`, and each side pins the other's per-run certificate, so traffic on the `libp2p` path is end to end even through a relay.

The punch is a `pion/ice` exchange against public STUN servers, independent of libp2p's own hole punching. In `auto` mode the peers punch, run the QUIC handshake on the punched socket, and fall back to libp2p if either fails. Forcing `punch` fails instead of degrading; `libp2p` skips the punch. Each side logs `tunnel_tier_selected` once a session settles, and a punched path that did not come up logs one `tunnel_tier_fallback` with the failed stage (`punch-failed` or `handshake-failed`).

## Development

Requires Go 1.25+.

```powershell
go build ./cmd/tunnel
go build -ldflags "-s -w" ./cmd/tunnel   # stripped release binary
go test ./... -race
go vet ./...
go fmt ./...
```

Benchmarks compare the two paths over loopback:

```powershell
go test -run '^$' -bench BenchmarkSession -benchmem ./internal/tunnel
```

Tests need no real network: QUIC sessions run over in-memory pipes and loopback sockets, and golden tests pin every wire format. Design notes and invariants are in [AGENTS.md](AGENTS.md).

## License

MIT — see [LICENSE](LICENSE).
