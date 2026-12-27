package e2e

import (
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32      = syscall.NewLazyDLL("kernel32.dll")
	queryCounter  = kernel32.NewProc("QueryPerformanceCounter")
	queryFreq     = kernel32.NewProc("QueryPerformanceFrequency")
	counterPeriod = func() float64 {
		var f int64
		queryFreq.Call(uintptr(unsafe.Pointer(&f)))
		return float64(time.Second) / float64(f)
	}()
)

// now reads the high-resolution clock; time.Now can be too coarse on Windows.
func now() time.Duration {
	var c int64
	queryCounter.Call(uintptr(unsafe.Pointer(&c)))
	return time.Duration(float64(c) * counterPeriod)
}
