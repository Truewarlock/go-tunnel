//go:build unix

package e2e

import "time"

var clockStart = time.Now()

func now() time.Duration { return time.Since(clockStart) }
