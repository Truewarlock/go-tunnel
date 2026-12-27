# Progress

| Phase | Status | Gate output |
|---|---|---|
| 1. Frame codec | done | `make verify` passed; 60 s fuzz passed (16.0 M executions, no failures) |
| 2. Multiplexer | done | `make verify` passed; `-race -count=20` passed, run as two parallel shards that together cover every test (`-run`/`-skip ^TestConcurrentStreams$`: 85 s and 47 s) |
| 3. End-to-end HTTP | done | `make verify` passed; `-race -count=3 ./test/e2e` passed (25 s) |
| 4. Security | done | `make verify` passed (18 s, all packages) |
| 5. Reliability | done | `make verify` passed; `-race -count=10` on the three packages passed, run as three parallel shards that together cover every test (22 s, 74 s, 72 s) |
| 6. Delivery | done | From a clean clone: README quick start worked, `make verify` and the gates of phases 1 to 5 passed again, and `./cmd/tunnel` cross-built for linux, darwin and windows |

## Environment

Developed on Windows 10 (amd64). `go.mod` says `go 1.25` and pins `toolchain go1.27.5`, so an older
installed Go (1.21+) downloads the right one. The race detector needs a C compiler; on Windows:
`winget install ezwinports.make BrechtSanders.WinLibs.POSIX.UCRT`, then run `make` from Git Bash.

## Decisions where the plan is silent

- Module path: `github.com/Truewarlock/go-tunnel`, chosen by the user.
- `.gitattributes` forces LF, because `gofmt -l` reports CRLF files on Windows checkouts.
- Codec: a WINDOW frame with zero credit, a wrong stream ID for the frame type (zero or nonzero),
  and an empty handshake payload are malformed and end the session.
- Mux: `Session.Close` is immediate and drops unsent data. DATA after the peer's own FIN resets that
  stream. A stream that is reset before `Accept` returns it leaves the accept queue. `Stream.Close`
  that has to send RESET also drops data not yet sent, as TCP does.
- Mux: streams record pending frames and the writer visits them round-robin, instead of sharing a
  frame channel. Unsent data is limited to 64 KiB per stream.
- The announced URL always uses `https://`, because a reverse proxy terminates public HTTPS.
- Subdomain holds count against ownership ("taken" for other tokens) but not against the session limit.
- Extra duration flags, needed by the tests and useful for tuning. `tunneld serve`:
  `--handshake-timeout`, `--hold`, `--shutdown-timeout`, `--ping-interval`, `--idle-timeout`.
  `tunnel http`: `--ping-interval`, `--idle-timeout`.
- The client retries every failure except `unauthorized` and `subdomain_invalid`, including a failed
  first connection. `unauthorized` exits with 3, `subdomain_invalid` with 1.
- The public listener has a 2-minute keep-alive idle timeout.
- An invalid `host_header` in HELLO is rejected with `bad_request`.
- The e2e binaries are built with `-race` when the tests are.

- `E2E_BIN_DIR` makes the e2e tests use prebuilt binaries. With it, a cross-compiled run of all test
  packages also passed on Linux 6.18 (WSL 2), without the race detector.

## Added after the plan

- `tunneld` reloads its certificate and tokens when the files change. It polls (`--reload-interval`,
  default 10 s) instead of using SIGHUP, which Windows lacks. Removing a token closes its sessions and
  frees its subdomains. Invalid files, including a tokens file without tokens, are ignored and logged.
- `deploy/tunneld.service` therefore uses a static user instead of `DynamicUser` with
  `LoadCredential`, which gives the service a copy of the files made at startup.
- Limits: requests per tunnel (900) and per visitor address (128), handshakes (2,048, and 32 per
  address), held subdomains per token (5), and a 1-minute idle timeout for request bodies.
- `--public` defaults to `127.0.0.1:8080` instead of the plan's `:8080`, because it is unencrypted.
- Proxy errors are logged as fixed phrases, because the originals can quote the app's response.
- GitHub Actions runs `make verify` and the client cross-builds on Linux.

## Deviations

- The `-count` gates of phases 2 and 5 ran as parallel shards instead of one command, to save time.
  Together the shards run every test the required number of times.
- `internal/testcert` is an extra package, shared by the tests of three packages.

## Known limitations

- Throughput over Windows loopback TCP is low: about 120 MB/s for the bare mux, against 1,300 MB/s for
  the same code on Linux and 2,100 MB/s over `net.Pipe` on Windows. Window size, deadlines, write
  size, read size and socket buffers were each ruled out by experiment. The exact cause is unknown.
- A stream is limited to 256 KiB per round trip (fixed by the protocol).
- When the local app answers an upload early and closes the connection, the visitor may get 502
  instead of that answer, because a copy error resets the whole stream, as the plan requires.
- The request limits do not stop an attack from many addresses.
- `deploy/` was not tested on a real server: neither Caddy nor a systemd host was available.

## Open questions

None.
