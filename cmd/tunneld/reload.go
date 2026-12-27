package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/Truewarlock/go-tunnel/internal/server"
)

// watched is a set of files that is applied together when it changes.
type watched struct {
	name  string
	paths []string
	apply func(contents [][]byte) error

	applied [sha256.Size]byte // last contents that were applied
	pending [sha256.Size]byte // contents seen by the previous poll
	problem string            // last problem logged, to log it only once
}

func (w *watched) read() (contents [][]byte, sum [sha256.Size]byte, err error) {
	h := sha256.New()
	for _, p := range w.paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, sum, err
		}
		fmt.Fprintf(h, "%d:", len(b))
		h.Write(b)
		contents = append(contents, b)
	}
	return contents, [sha256.Size]byte(h.Sum(nil)), nil
}

// load applies the files at startup.
func (w *watched) load() error {
	contents, sum, err := w.read()
	if err != nil {
		return err
	}
	if err := w.apply(contents); err != nil {
		return fmt.Errorf("%s: %w", strings.Join(w.paths, ", "), err)
	}
	w.applied, w.pending = sum, sum
	return nil
}

// poll applies changed files once two polls in a row see the same contents, so
// that it does not act on a file that is still being written. If the files are
// unusable, the previous contents stay in effect.
func (w *watched) poll(log *slog.Logger) {
	contents, sum, err := w.read()
	if err == nil {
		if sum == w.applied {
			w.pending, w.problem = sum, ""
			return
		}
		if sum != w.pending {
			w.pending = sum
			return
		}
		if err = w.apply(contents); err == nil {
			w.applied, w.problem = sum, ""
			log.Info("reloaded", "what", w.name)
			return
		}
	}
	if err.Error() != w.problem {
		w.problem = err.Error()
		log.Error("reload failed, keeping the previous version", "what", w.name, "err", err)
	}
}

func watch(ctx context.Context, interval time.Duration, log *slog.Logger, files ...*watched) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, w := range files {
				w.poll(log)
			}
		}
	}
}

func parseCertificate(contents [][]byte) (tls.Certificate, error) {
	return tls.X509KeyPair(contents[0], contents[1])
}

func parseTokens(contents [][]byte) ([]server.Token, error) {
	return server.ReadTokens(bytes.NewReader(contents[0]))
}
