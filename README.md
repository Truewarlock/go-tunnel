# go-tunnel

Let people on the internet reach a web app that runs on your own computer, without opening ports on
your router. go-tunnel is a self-hosted alternative to services like ngrok, written in Go with only
the standard library.

```mermaid
flowchart LR
    V["Visitor"] -->|"https://demo.tunnel.example.com"| S
    subgraph public["Your public server"]
        S["Caddy + tunneld"]
    end
    subgraph private["Your computer, behind a router"]
        C["tunnel"] --> A["Your app<br/>localhost:3000"]
    end
    C ==>|"dials out over TLS 1.3 and stays connected"| S
```

`tunneld` runs on a server with a public address. `tunnel` runs on your computer and connects *out* to
it, which routers normally allow. Requests for your subdomain travel back through that open connection
to your app.

> **Anyone who has a tunnel's URL can reach the app behind it.** The token controls who may *open*
> a tunnel, not who may *visit* one. Subdomains are not secrets, not even random ones. If the app
> should not be public, give it its own authentication.

## What it is for

- Show work in progress to someone without deploying it.
- Receive webhooks on your development machine.
- Open your local site on a phone.
- Reach a web app on a home server.

It carries HTTP/1.1, including streaming responses, server-sent events and WebSockets. It does not
carry other protocols, such as SSH or game traffic. To use it over the internet you need your own
server and domain; the quick start below needs neither.

**Contents:** [Quick start](#quick-start) · [Deployment](#deployment) · [Usage](#usage) ·
[How it works](#how-it-works) · [Protocol](#protocol) · [Limits](#limits) ·
[Security notes](#security-notes) · [Troubleshooting](#troubleshooting) · [Benchmark](#benchmark) ·
[Development](#development)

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
`tunneld` picks up a renewed certificate and changes to the tokens file by itself, usually within 20
seconds. Keep the public listener on loopback, open the control
port (7443) in the firewall, and pass `--trusted-proxy` so that the app sees the real visitor address. Without it,
`tunneld` counts all visitors as one address, the proxy's, and its per-visitor limit applies to everyone
together.

## Usage

```
tunneld token --name NAME
tunneld serve --domain DOMAIN --cert FILE --key FILE --tokens FILE
              [--public 127.0.0.1:8080] [--control :7443] [--trusted-proxy CIDR,...]
              [--handshake-timeout 10s] [--hold 1m] [--shutdown-timeout 30s]
              [--ping-interval 15s] [--idle-timeout 45s] [--reload-interval 10s]
              [--body-idle-timeout 1m] [--max-visitor-requests 128]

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
| 429 | Too many simultaneous requests from one visitor address |
| 502 | The client is connected but the local app did not answer, or an upload stalled |
| 503 with `Retry-After: 5` | The client disconnected less than 60 seconds ago, or the tunnel is at its request limit |

### Changing tokens and certificates

`tunneld` checks the certificate, key and tokens files every `--reload-interval` and applies a change
once two checks in a row see the same contents. No restart is needed:

- **New token:** it works after the reload.
- **Removed token:** its open tunnels are closed and its subdomains are freed.
- **New certificate:** it is used for new connections; open tunnels carry on.
- **Unreadable or invalid file:** the previous version stays in effect and the log says why. This
  includes a tokens file without any tokens, so to lock everyone out, stop the server.

## How it works

One request, from connecting to the response:

```mermaid
sequenceDiagram
    participant V as Visitor
    participant P as Caddy
    participant S as tunneld
    participant C as tunnel
    participant A as Local app
    C->>S: Connect over TLS 1.3
    C->>S: HELLO (token, subdomain)
    S->>C: WELCOME (public URL)
    Note over S,C: The connection stays open
    V->>P: HTTPS request for demo.tunnel.example.com
    P->>S: Plain HTTP on loopback
    S->>C: OPEN a stream, then DATA with the request
    C->>A: Connect to localhost:3000 and forward it
    A->>C: Response
    C->>S: DATA with the response, as it arrives
    S->>P: Response
    P->>V: Response
```

Many requests share the one connection. Each connection to the app is a separate stream with its own
flow control, so a slow download does not hold up the others.

What happens to a subdomain when the client's connection drops:

```mermaid
stateDiagram-v2
    [*] --> Connected: client claims the subdomain
    Connected --> Held: connection lost
    Held --> Connected: same token reconnects
    Held --> Free: 60 seconds pass
    Free --> [*]
    note right of Held
        Visitors get 503. Other tokens
        cannot take the subdomain.
    end note
```

The client reconnects by itself, after a random delay that grows to at most 30 seconds, and asks for
the same subdomain. A link that dies silently is noticed after 45 seconds without data. On SIGINT or
SIGTERM, the server stops accepting connections and gives active requests up to 30 seconds to finish.

### Code layout

| Package | Role |
|---|---|
| `internal/proto` | Frame codec and handshake messages |
| `internal/mux` | Many flow-controlled streams over one connection, each a `net.Conn` |
| `internal/server` | Authentication, subdomain registry, reverse proxy |
| `internal/client` | Connecting, reconnecting, forwarding to the local port |

`tunneld` gives every client an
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
- 900 simultaneous requests per tunnel, and 128 per visitor address and tunnel. Open WebSockets count.
- An upload that sends nothing for a minute is dropped.
- 2,048 simultaneous client handshakes, and 32 per address.
- A subdomain is held for its token for 60 seconds after a disconnect. A token can hold 5; beyond that,
  the oldest is freed.
- Subdomains are one label of up to 63 characters. `www`, `api`, `admin` and `mail` are reserved.
- All state is in memory on one server.
- A stream carries at most 256 KiB per round trip, so a single transfer slows down as the distance
  between client and server grows.

## Security notes

- Tokens are 256-bit random values. The server stores only their SHA-256 and compares in constant
  time. The client reads its token from the environment, because process arguments are visible to
  other users.
- The control connection requires TLS 1.3. Certificate checks cannot be disabled; use `--ca-file`
  for a private CA.
- The client connects only to the given port on loopback. The server cannot choose another target.
- `X-Forwarded-*` headers from visitors are replaced unless the peer is in `--trusted-proxy`.
- Tokens, bodies, `Authorization` and `Cookie` are never logged.
- Request limits stop a single visitor from exhausting a tunnel, but not an attack from many addresses.
- The server operator can read all tunnelled traffic, because TLS ends at the server.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| 404 | The `Host` does not match a connected tunnel under `--domain`. Check the subdomain and DNS. |
| 502 | Nothing is listening on the local port, or the app closed the connection without answering. The client logs `local application is unreachable` in the first case. |
| 503 | The client is disconnected. Check that it is running; it reconnects by itself. |
| The app rejects the request with an "invalid host" error | Pass `--host-header localhost:3000`, with the app's port. |
| The client logs a certificate error | The control certificate does not cover the name in `--server`, or it comes from a private CA that needs `--ca-file`. |
| The client exits with code 3 | `TUNNEL_TOKEN` is wrong or was removed from the tokens file. A newly added token takes a few seconds to work; look for `reload failed` in the server log. |
| The client logs `subdomain_taken` | Another token is using or holding that subdomain. The client keeps trying. |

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
