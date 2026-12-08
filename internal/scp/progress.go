package scp

import (
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

type progress struct {
	out       io.Writer
	live      bool
	files     int
	total     int64
	start     time.Time
	done      atomic.Int64
	completed atomic.Int64

	mu   sync.Mutex
	stop chan struct{}
	wg   sync.WaitGroup
}

func startProgress(out io.Writer, live bool, files int, total int64) *progress {
	p := &progress{out: out, live: live, files: files, total: total, start: time.Now(), stop: make(chan struct{})}
	if live {
		p.wg.Go(func() {
			ticker := time.NewTicker(200 * time.Millisecond)
			defer ticker.Stop()

			for {
				select {
				case <-p.stop:
					return
				case <-ticker.C:
					p.render()
				}
			}
		})
	}

	return p
}

func (p *progress) add(n int64) { p.done.Add(n) }

func (p *progress) fileDone() { p.completed.Add(1) }

func (p *progress) render() {
	p.mu.Lock()
	defer p.mu.Unlock()

	done, elapsed := p.done.Load(), time.Since(p.start)
	rate := float64(done) / max(elapsed.Seconds(), 0.001)
	percent, eta := 100.0, "--:--"

	if p.total > 0 {
		percent = float64(done) * 100 / float64(p.total)
	}

	if rate > 0 && done < p.total {
		remaining := time.Duration(float64(p.total-done) / rate * float64(time.Second))
		eta = fmt.Sprintf("%02d:%02d", int(remaining.Minutes()), int(remaining.Seconds())%60)
	}

	_, _ = fmt.Fprintf(p.out, "\r\x1b[K%d/%d files  %s / %s  %5.1f%%  %s/s  ETA %s",
		p.completed.Load(), p.files, formatBytes(done), formatBytes(p.total), percent, formatBytes(int64(rate)), eta)
}

func (p *progress) clear() {
	if !p.live {
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	_, _ = fmt.Fprint(p.out, "\r\x1b[K")
}

func (p *progress) finish() string {
	close(p.stop)
	p.wg.Wait()
	p.clear()

	elapsed := time.Since(p.start)

	return fmt.Sprintf("%d/%d files, %s in %s (%s/s)", p.completed.Load(), p.files, formatBytes(p.done.Load()),
		elapsed.Round(time.Millisecond), formatBytes(int64(float64(p.done.Load())/max(elapsed.Seconds(), 0.001))))
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}

	value, suffix := float64(n), "KMGTPE"

	i := -1
	for value >= unit && i < len(suffix)-1 {
		value /= unit
		i++
	}

	return fmt.Sprintf("%.1f %ciB", value, suffix[i])
}
