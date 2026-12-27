# Progress

| Phase | Status | Gate output |
|---|---|---|
| 1. Frame codec | done | `make verify` passed; 60 s fuzz passed (16.0 M executions, no failures) |
| 2. Multiplexer | in progress | |
| 3. End-to-end HTTP | not started | |
| 4. Security | not started | |
| 5. Reliability | not started | |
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

## Deviations

None.

## Open questions

None.
