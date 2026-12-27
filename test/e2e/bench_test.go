package e2e

import (
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"
)

const benchDownload = 64 << 20

// benchTargets runs f against an app directly and through the real binaries.
func benchTargets(b *testing.B, f func(b *testing.B, client *http.Client, url string)) {
	chunk := make([]byte, 32*1024)
	port := app(b, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/large" {
			w.Write(chunk[:1024])
			return
		}
		for range benchDownload / len(chunk) {
			w.Write(chunk)
		}
	})
	e := newEnv(b)
	e.tunnel("demo", port)
	e.http.Transport.(*http.Transport).MaxIdleConnsPerHost = 64
	tunnelled := e.public
	for name, target := range map[string]string{"direct": localAddr(port), "tunnel": tunnelled} {
		b.Run(name, func(b *testing.B) {
			e.public = target // where e.http connects
			e.http.CloseIdleConnections()
			f(b, e.http, "http://demo."+domain)
		})
	}
}

func fetch(b *testing.B, client *http.Client, url string, want int64) {
	resp, err := client.Get(url)
	if err != nil {
		b.Error(err)
		return
	}
	defer resp.Body.Close()
	if n, err := io.Copy(io.Discard, resp.Body); err != nil || n != want || resp.StatusCode != 200 {
		b.Errorf("status %d, %d bytes, %v", resp.StatusCode, n, err)
	}
}

// BenchmarkThroughput downloads 64 MiB per iteration over one connection.
func BenchmarkThroughput(b *testing.B) {
	benchTargets(b, func(b *testing.B, client *http.Client, url string) {
		b.SetBytes(benchDownload)
		for b.Loop() {
			fetch(b, client, url+"/large", benchDownload)
		}
	})
}

// BenchmarkLatency times 1 KiB GETs on 1 and 32 keep-alive connections.
func BenchmarkLatency(b *testing.B) {
	for name, workers := range map[string]int{"conns=1": 1, "conns=32": 32} {
		b.Run(name, func(b *testing.B) {
			benchTargets(b, func(b *testing.B, client *http.Client, url string) {
				var warm sync.WaitGroup
				for range workers {
					warm.Add(1)
					go func() { defer warm.Done(); fetch(b, client, url, 1024) }()
				}
				warm.Wait()
				samples := make([][]time.Duration, workers)
				var wg sync.WaitGroup
				b.ResetTimer()
				for w := range workers {
					n := b.N / workers
					if w < b.N%workers {
						n++
					}
					wg.Add(1)
					go func() {
						defer wg.Done()
						s := make([]time.Duration, n)
						for i := range s {
							start := now()
							fetch(b, client, url, 1024)
							s[i] = now() - start
						}
						samples[w] = s
					}()
				}
				wg.Wait()
				b.StopTimer()
				all := slices.Concat(samples...)
				slices.Sort(all)
				ms := func(q float64) float64 { return all[int(q*float64(len(all)-1))].Seconds() * 1000 }
				b.ReportMetric(ms(0.50), "p50-ms")
				b.ReportMetric(ms(0.99), "p99-ms")
				b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
			})
		})
	}
}
