//go:build unix

package e2e

import (
	"os"
	"os/exec"
)

func prepareSignals(*exec.Cmd) {}

func interrupt(p *os.Process) error { return p.Signal(os.Interrupt) }
