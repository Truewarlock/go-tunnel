# Progress

| Phase | Status | Gate output |
|---|---|---|
| 1. Frame codec | done | `make verify` passed; 60 s fuzz passed (16.0 M executions, no failures) |
| 2. Multiplexer | done | `make verify` passed; `-race -count=20` passed, run as two parallel shards that together cover every test (`-run`/`-skip ^TestConcurrentStreams$`: 85 s and 47 s) |
| 3. End-to-end HTTP | done | `make verify` passed; `-race -count=3 ./test/e2e` passed (25 s) |
| 4. Security | done | `make verify` passed (18 s, all packages) |
| 5. Reliability | done | `make verify` passed; `-race -count=10` on the three packages passed, run as three parallel shards that together cover every test (22 s, 74 s, 72 s) |
| 6. Delivery | not started | |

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

## Deviations

None.

## Open questions

None.
