# AGENTS.md: go-tunnel

Build a self-hosted HTTP tunnel in Go. A client behind NAT dials a public server over TLS. The server routes public HTTP requests by subdomain through that connection to a port on the client's machine.

This file is the specification. MUST and MUST NOT are hard requirements.

## 1. Working rules

1. Do the phases in section 9 in order. Start a phase only when the previous gate passes.
2. Run the gate commands yourself. Never report a gate as passed without running it.
3. MUST NOT weaken, skip or delete a test, or raise a time limit, to pass a gate.
4. Commit once per phase: `phase N: <summary>`. Do not push, deploy, buy a domain or change DNS.
5. Keep `PROGRESS.md` updated: phase status, gate output summary, deviations and open questions.
6. If this file is silent on a detail, choose the simplest option and record it in `PROGRESS.md`.
7. If two requirements conflict, or a gate still fails after three different approaches, stop and report what you tried.
8. Use only the standard library in non-test and test code. Do not use yamux or smux.

## 2. Scope

**Build:** HTTP/1.1 tunnels, streaming responses, WebSockets, token auth, TLS on the control connection, reconnection, graceful shutdown.

**Do not build:** raw TCP or UDP tunnels, web dashboard, database, user accounts, QUIC, ACME.

## 3. Setup

- Go 1.25 or later. Set `go 1.25` in `go.mod`.
- Ask the user for the module path. If unavailable, use `example.com/go-tunnel` and record it.

```
cmd/tunnel/            client CLI
cmd/tunneld/           server and token generator
internal/proto/        frame codec
internal/mux/          Session and Stream
internal/server/       auth, registry, HTTP proxy
internal/client/       dial, reconnect, local forwarding
test/e2e/              tests that run the real binaries
Makefile  README.md  PROGRESS.md
```

`make verify` MUST run all of these and fail if any fails:

```bash
test -z "$(gofmt -l .)"
go vet ./...
go test -race -count=1 ./...
go build ./cmd/...
```

In a Makefile, write `$$(gofmt -l .)`.

## 4. Command-line interface

```
tunneld token --name alice
tunneld serve --domain tunnel.example.com --public :8080 --control :7443 \
  --cert cert.pem --key key.pem --tokens tokens.txt --trusted-proxy 127.0.0.1/32

TUNNEL_TOKEN=... tunnel http --server tunnel.example.com:7443 --subdomain demo 3000
```

- `tunneld token` generates 32 random bytes with `crypto/rand`. It prints the token as unpadded base64url, then the line to add to the tokens file: `<name> <hex SHA-256 of the token text>`.
- The client reads its token only from `TUNNEL_TOKEN`. There is no token flag, because process arguments are visible to other users.
- `--ca-file` on the client adds a trusted CA for private certificates. MUST NOT offer an option that disables certificate checks.
- `--host-header` on the client is optional. If set, it replaces the `Host` sent to the local app; default is to preserve it. Send the value in HELLO and apply it in the server's proxy.
- If `--subdomain` is omitted, the server assigns 8 random lowercase letters and digits.
- Go's `flag` package stops at the first positional argument, so flags come before the port.
- Exit codes: 0 clean stop, 1 runtime error, 2 usage error, 3 authentication rejected.

The public listener speaks plain HTTP. A reverse proxy such as Caddy terminates public HTTPS. The control listener always uses TLS 1.3.

## 5. Wire protocol

12-byte header, big-endian, then payload:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | Version, always 1 |
| 1 | 1 | Type |
| 2 | 2 | Flags, always 0 |
| 4 | 4 | Stream ID |
| 8 | 4 | Payload length, at most 65,536 |

| Code | Type | Stream ID | Payload |
|---|---|---|---|
| 1 | HELLO | 0 | JSON `{"token","subdomain","host_header"}`, at most 4 KiB |
| 2 | WELCOME | 0 | JSON `{"url","subdomain"}` |
| 3 | ERROR | 0 | JSON `{"code","message"}`, then close |
| 4 | OPEN | >0 | Empty |
| 5 | DATA | >0 | 1 to 65,536 bytes |
| 6 | WINDOW | >0 | uint32 credit, greater than 0 |
| 7 | FIN | >0 | Empty |
| 8 | RESET | >0 | Empty |
| 9 | PING | 0 | 8 bytes |
| 10 | PONG | 0 | The same 8 bytes |

**Handshake**
- The client sends HELLO first. The server replies with WELCOME or ERROR within 10 seconds of accepting, or closes.
- ERROR codes: `unauthorized`, `subdomain_taken`, `subdomain_invalid`, `limit_exceeded`, `bad_request`.

**Session errors.** Close the whole session on: wrong version, nonzero flags, unknown type, wrong payload length for the type, a handshake frame after the handshake, or an OPEN whose ID is not greater than every earlier ID.

**Streams**
- Only the server opens streams. IDs start at 1 and increase by 1. Never reuse an ID.
- FIN closes the sender's write direction only.
- RESET ends both directions at once. Pending and later reads and writes return `ErrStreamReset`.
- Ignore DATA, WINDOW, FIN and RESET for a stream that existed but is closed. For an ID never opened, close the session.

**Flow control**
- Each direction starts with 262,144 bytes of credit. Only DATA payload uses credit.
- The receiver returns credit after the application reads the data, once at least 131,072 unreturned bytes have been consumed.
- If a peer exceeds its credit, or credit would pass 2^31 - 1, send RESET for that stream.

## 6. Multiplexer

```go
package mux

type Config struct {
	PingInterval time.Duration // default 15s
	IdleTimeout  time.Duration // default 45s
	WriteTimeout time.Duration // default 30s
	MaxStreams   int           // default 1024
}

func NewServer(conn net.Conn, cfg Config) *Session // opens streams
func NewClient(conn net.Conn, cfg Config) *Session // accepts streams

func (s *Session) Open(ctx context.Context) (*Stream, error)
func (s *Session) Accept(ctx context.Context) (*Stream, error)
func (s *Session) Close() error
func (s *Session) Done() <-chan struct{}
func (s *Session) Err() error

// *Stream implements net.Conn and also has:
func (s *Stream) CloseWrite() error // sends FIN
func (s *Stream) Reset() error      // sends RESET
```

The handshake runs on the connection before `NewServer` or `NewClient` is called. If it uses a buffered reader, pass that reader on so no bytes are lost.

**Concurrency invariants**
- Exactly one goroutine reads frames and one writes them.
- The reader MUST NOT block on a stream buffer, a full write queue, `Accept` or user code. Otherwise two peers can deadlock while each waits for the other to read.
- The reader itself sends only PONG and RESET. Use a separate queue of at most 1,024 frames for them; if it is full, close the session. `Stream.Read` sends WINDOW.
- DATA and FIN for one stream keep their order. Control frames may overtake them.
- The client keeps at most `MaxStreams` streams. Reset any opened beyond that.
- `Stream.Write` splits data into frames of at most 32 KiB, so one stream cannot monopolise the connection.
- `Stream.Close` sends FIN if needed and discards later input. It sends RESET instead if unread input is buffered or the peer has not finished sending.
- Deadlines follow `net.Conn`: expired operations return an error matching `os.ErrDeadlineExceeded`, and setting a new deadline unblocks or re-enables operations.
- Closing the session unblocks every operation and ends every goroutine.
- MUST NOT hold a mutex during network I/O.

## 7. Server behaviour

**Registry**
- Valid subdomain: `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`. Lowercase before matching.
- Reserved: `www`, `api`, `admin`, `mail`.
- After a disconnect, hold the subdomain for the same token for 60 seconds.
- If the same token claims a subdomain it already holds, replace the old session. This handles reconnects before the server notices a dead link.
- At most 5 sessions per token.

**Proxy**
- Use `httputil.ReverseProxy` with `Rewrite`, not `Director`.
- Give each session its own `http.Transport`. Its `DialContext` calls `Session.Open`. Close idle connections when the session ends.
- Set the transport's `Proxy` to nil, `DisableCompression` to true and `FlushInterval` on the proxy to -1.
- Preserve the incoming `Host` unless `host_header` is set.
- Strip a port from `Host` before routing. Accept exactly one label under `--domain`.
- Set `X-Forwarded-For`, `-Host` and `-Proto`. Keep incoming values only when the peer address is inside `--trusted-proxy`; otherwise replace them.
- Set `ReadHeaderTimeout` to 10 seconds. Do not set `WriteTimeout`, because it would cut long streams.

| Situation | Status |
|---|---|
| Host outside the domain, or unknown subdomain | 404 |
| Known subdomain in its 60-second hold | 503 with `Retry-After: 5` |
| Local app unreachable, or stream reset before a response | 502 |

**Security**
- Hash the received token and compare with `subtle.ConstantTimeCompare`.
- MUST NOT log tokens, request bodies, `Authorization` or `Cookie`.
- The client connects only to its given port on loopback. Try `127.0.0.1`, then `[::1]`, because some development servers listen only on IPv6. The server cannot choose the target.

**Shutdown.** On SIGINT or SIGTERM: stop accepting, wait up to 30 seconds for active requests, then close sessions. WebSockets are not tracked by `http.Server.Shutdown`, so close them with the sessions.

## 8. Client behaviour

- For each accepted stream, dial the local port with a 5-second timeout. If that fails, reset the stream.
- Copy both directions at once. When one ends cleanly, half-close the other side with `CloseWrite`. On error, reset the stream.
- Reconnect after a random delay between 0 and `min(30s, 500ms * 2^attempt)`. Reset the attempt count after 60 seconds connected.
- Request the same subdomain after reconnecting, including one the server assigned.
- Do not retry `unauthorized` or `subdomain_invalid`. Exit instead.

## 9. Phases and gates

Every gate includes `make verify`.

### Phase 1: frame codec
- Round-trip tests for every type; rejection tests for each invalid header.
- Reject the length before allocating the payload.

**Gate:** `go test ./internal/proto -run '^$' -fuzz=FuzzReadFrame -fuzztime=60s`

### Phase 2: multiplexer
Required tests:
- `TestConcurrentStreams`: 100 streams send 4 MiB each way, verified by SHA-256.
- `TestSlowStreamDoesNotBlock`: one stream is never read; 20 others still finish.
- `TestHalfClose`: data still arrives after the other direction sends FIN.
- `TestWindowViolation`: a hand-written peer exceeds its credit; only that stream resets.
- `TestDeadlines`: read and write deadlines expire, then work again after being cleared.
- `TestNoGoroutineLeak`: after 1,000 streams and session close, the goroutine count returns to baseline within 5 seconds.

Run the tests over both `net.Pipe` and loopback TCP.

**Gate:** `go test -race -count=20 ./internal/mux`

### Phase 3: end-to-end HTTP
Tests build and start the real binaries with a temporary CA and certificate. They use random free ports and need no DNS: connect to loopback and set `Host`.

Cover GET, a 50 MiB POST echo, server-sent events, a WebSocket-style upgrade echo, and each row of the status table. The events test MUST prove that the first event arrives before the handler finishes.

**Gate:** `go test -race -count=3 ./test/e2e`

### Phase 4: security
Test a bad token, reserved and invalid subdomains, a taken subdomain, a silent client during the handshake, the session limit, and spoofed `X-Forwarded-For` from untrusted and trusted peers. Capture logs and assert that the token is absent.

**Gate:** `make verify`

### Phase 5: reliability
Test a killed connection, a server restart, a black-holed link detected by the idle timeout, and graceful shutdown during a slow response. Make durations configurable so tests don't wait for the real values.

**Gate:** `go test -race -count=10 ./internal/client ./internal/server ./test/e2e`

### Phase 6: delivery
- README: quick start, architecture, protocol summary, limits, security notes.
- `deploy/`: example systemd unit and Caddyfile. Wildcard certificates need a DNS challenge, which Caddy supports through a DNS provider plugin; say so.
- Benchmark throughput and p99 latency through the tunnel and directly, both on loopback. Put the measured numbers, CPU and command in the README. MUST NOT estimate them.
- State clearly that anyone with a URL can reach the exposed app.

**Gate:** follow the README quick start from a clean clone. Then run:

```bash
for os in linux darwin windows; do GOOS=$os GOARCH=amd64 go build -o /dev/null ./cmd/tunnel || exit 1; done
```

## 10. Definition of done

- [ ] All six gates pass from a clean clone
- [ ] No third-party dependencies in `go.mod`
- [ ] README contains measured numbers only
- [ ] `PROGRESS.md` lists every deviation and known limitation
