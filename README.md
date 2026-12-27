# go-tunnel

A self-hosted HTTP tunnel. A client behind NAT dials your public server over TLS, and the server
routes public HTTP requests by subdomain through that connection to a port on the client's machine.

It supports HTTP/1.1, streaming responses, server-sent events and WebSockets. It uses only the Go
standard library.

> **Anyone who has a tunnel's URL can reach the app behind it.** The token controls who may *open*
> a tunnel, not who may *visit* one. Subdomains are not secrets, not even random ones. If the app
> should not be public, give it its own authentication.

## Quick start

This runs everything on one machine. You need Go 1.21 or later (it downloads the toolchain pinned in
`go.mod`) and a POSIX shell; on Windows, use Git Bash.

```bash
git clone https://github.com/Truewarlock/go-tunnel.git
cd go-tunnel
go build -o bin/ ./cmd/...

# A self-signed certificate for the control connection: cert.pem and key.pem.
go run "$(go env GOROOT)/src/crypto/tls/generate_cert.go" --host localhost --ca

# Prints the token, then the line for the tokens file. Only the hash is stored.
./bin/tunneld token --name alice > token.out
sed -n 2p token.out > tokens.txt
export TUNNEL_TOKEN="$(sed -n 1p token.out)"
rm token.out

./bin/tunneld serve --domain tunnel.localhost --public 127.0.0.1:8080 --control 127.0.0.1:7443 \
  --cert cert.pem --key key.pem --tokens tokens.txt &
```

Start any web app on port 3000, then the client. It prints `Forwarding https://demo.tunnel.localhost
-> localhost:3000` once it is connected.

```bash
./bin/tunnel http --server localhost:7443 --ca-file cert.pem --subdomain demo 3000 &
```

Send a request to the public listener. It speaks plain HTTP, although the printed URL says `https`,
because in production a reverse proxy adds HTTPS in front.

```bash
curl -H 'Host: demo.tunnel.localhost' http://127.0.0.1:8080/
```

## Deployment

You need a server with a public address, a domain, and DNS records for `tunnel.example.com` and
`*.tunnel.example.com` that point to it. The [`deploy/`](deploy) directory has examples to adapt:

- [`tunneld.service`](deploy/tunneld.service): a systemd unit.
- [`Caddyfile`](deploy/Caddyfile): terminates public HTTPS and forwards to `tunneld`.

A wildcard certificate needs a DNS challenge. Caddy supports it through a DNS provider plugin, which
is not in the standard Caddy build: [download](https://caddyserver.com/download) or build Caddy with
the plugin for your DNS provider.

The control listener needs its own certificate for `tunnel.example.com`, from any ACME client.
`tunneld` reads the certificate and the tokens file only at startup, so restart it after a renewal or
a change; clients reconnect by themselves. Keep the public listener on loopback, open the control
port (7443) in the firewall, and pass `--trusted-proxy` so that the app sees the real visitor address.

## Usage

```
tunneld token --name NAME
tunneld serve --domain DOMAIN --cert FILE --key FILE --tokens FILE
              [--public :8080] [--control :7443] [--trusted-proxy CIDR,...]
              [--handshake-timeout 10s] [--hold 1m] [--shutdown-timeout 30s]
              [--ping-interval 15s] [--idle-timeout 45s]

TUNNEL_TOKEN=... tunnel http --server HOST:PORT [--subdomain NAME] [--host-header HOST]
              [--ca-file FILE] [--ping-interval 15s] [--idle-timeout 45s] LOCAL_PORT
```

Flags go before the port. Without `--subdomain`, the server assigns a random one, which the client
keeps when it reconnects. `--host-header` replaces the `Host` that the local app sees; use it for
development servers that reject unknown hosts.

Exit codes: 0 clean stop, 1 runtime error, 2 usage error, 3 token rejected.

| Public response | Meaning |
|---|---|
| 404 | The host is outside the domain, or no such tunnel exists |
| 502 | The client is connected but the local app did not answer |
| 503 with `Retry-After: 5` | The client disconnected less than 60 seconds ago |

## Architecture

```
visitor ──HTTPS──> Caddy ──HTTP──> tunneld <══TLS 1.3, dialled by the client══ tunnel ──> localhost:3000
```

| Package | Role |
|---|---|
| `internal/proto` | Frame codec and handshake messages |
| `internal/mux` | Many flow-controlled streams over one connection, each a `net.Conn` |
| `internal/server` | Authentication, subdomain registry, reverse proxy |
| `internal/client` | Connecting, reconnecting, forwarding to the local port |

Each public connection to the app becomes a stream. `tunneld` gives every client an
`http.Transport` whose dial function opens a stream instead of a TCP connection.

## Protocol

Every frame has a 12-byte big-endian header (version, type, flags, stream ID, payload length) and a
payload of at most 64 KiB. The client sends HELLO with its token; the server replies with WELCOME or
ERROR. After that:

- OPEN, DATA, FIN and RESET manage streams. Only the server opens them.
- WINDOW returns credit. Each direction of a stream starts with 256 KiB, so a slow stream cannot
  block the others.
- PING and PONG detect dead links.

[PLAN.md](PLAN.md) has the full specification.

## Limits

- HTTP/1.1 only: no raw TCP or UDP, and no HTTP/2 between the proxy and the app.
- 5 sessions per token, and 1,024 concurrent streams per session.
- A subdomain is held for its token for 60 seconds after a disconnect.
- Subdomains are one label of up to 63 characters. `www`, `api`, `admin` and `mail` are reserved.
- All state is in memory on one server.
- A stream carries at most 256 KiB per round trip, which caps a single transfer on slow, distant
  links: about 2.5 MB/s at 100 ms.

## Security notes

- Tokens are 256-bit random values. The server stores only their SHA-256 and compares in constant
  time. The client reads its token from the environment, because process arguments are visible to
  other users.
- The control connection requires TLS 1.3. Certificate checks cannot be disabled; use `--ca-file`
  for a private CA.
- The client connects only to the given port on loopback. The server cannot choose another target.
- `X-Forwarded-*` headers from visitors are replaced unless the peer is in `--trusted-proxy`.
- Tokens, bodies, `Authorization` and `Cookie` are never logged.
- The server operator can read all tunnelled traffic, because TLS ends at the server.

## Benchmark

`go test ./test/e2e -run '^$' -bench . -benchtime 1s -count 3`, median of 3 runs, with the real
binaries and everything on loopback of one machine: Intel Core i9-9900K at 3.60 GHz, 16 threads,
Go 1.27.5. Throughput is a 64 MiB download on one connection. Latency is a 1 KiB GET on keep-alive
connections.

Linux 6.18 under WSL 2, with cross-compiled binaries (see `E2E_BIN_DIR` in `test/e2e`):

| | Direct | Through the tunnel |
|---|---|---|
| Throughput | 3,621 MB/s | 510 MB/s |
| 1 connection: p50 / p99 | 0.083 / 0.166 ms | 0.475 / 0.676 ms |
| 32 connections: p50 / p99 | 0.132 / 1.802 ms | 1.740 / 3.860 ms |
| 32 connections: requests per second | 111,709 | 16,831 |

Windows 10:

| | Direct | Through the tunnel |
|---|---|---|
| Throughput | 790 MB/s | 86 MB/s |
| 1 connection: p50 / p99 | 0.062 / 0.121 ms | 0.209 / 0.432 ms |
| 32 connections: p50 / p99 | 0.147 / 1.352 ms | 1.355 / 2.862 ms |
| 32 connections: requests per second | 127,282 | 22,427 |

The low Windows throughput appears only over Windows loopback TCP; `PROGRESS.md` has the details.

## Development

`make verify` checks formatting, vets, runs all tests with the race detector and builds. The race
detector needs a C compiler. On Windows, install both tools and run `make` from Git Bash:

```bash
winget install ezwinports.make
winget install BrechtSanders.WinLibs.POSIX.UCRT
```
