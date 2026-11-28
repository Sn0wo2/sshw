package stats

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Sn0wo2/sshw/pkg/plugin"
)

type Stats struct {
	Interval    time.Duration
	Timeout     time.Duration
	Command     string
	Separator   string
	Unavailable string
}

func Definition() plugin.Definition {
	return plugin.Definition{
		Metadata: plugin.Metadata{ID: "stats", Description: "Collect remote statistics", Needs: []string{"renderer"}},
		Defaults: Defaults(),
		New:      func() any { return &Stats{} },
	}
}

func Defaults() map[string]any {
	return map[string]any{
		"Interval": "5s", "Timeout": "3s",
		"Separator": "  ", "Unavailable": "Stats unavailable",
		"Command": `exec env "PATH=/bin:$PATH" bash --noprofile --norc -c '` + strings.ReplaceAll(`export LC_ALL=C
emit() {
  [ -n "$1" ] || return 0
  printf '%s\n' "$1"
}
case "$(uname -s)" in
Linux)
  emit "$(awk '
    /^cpu / {
      for (i=2; i<=9 && i<=NF; i++) before+=$i
      idle=$5+$6
      close(FILENAME)
      if (system("sleep 1") == 0 && (getline < FILENAME) > 0 && $1 == "cpu") {
        for (i=2; i<=9 && i<=NF; i++) after+=$i
        elapsed=after-before
        inactive=$5+$6-idle
        if (elapsed>0 && inactive>=0 && inactive<=elapsed)
          printf "CPU %.0f%%",100*(elapsed-inactive)/elapsed
      }
      exit
    }' /proc/stat)"
  emit "$(awk '/^MemTotal:/ { total=$2 } /^MemAvailable:/ { available=$2; found=1 } END { if (total && found) printf "RAM %.0f%%",100*(total-available)/total }' /proc/meminfo)"
  ;;
Darwin)
  emit "$(sysctl -n hw.memsize | awk '/^[0-9]+$/ { printf "RAM %.1f GiB total",$1/1073741824 }')"
  ;;
esac
emit "$(df -P / | awk 'NR==2 && $5 ~ /^[0-9]+%$/ { printf "Disk %s",$5 }')"`, "'", `'"'"'`) + "'",
	}
}

func (s Stats) validate() error {
	if s.Interval <= 0 || s.Timeout <= 0 || strings.TrimSpace(s.Command) == "" {
		return errors.New("stats: interval and timeout must be positive and command must not be empty")
	}
	return nil
}

func (s *Stats) Configure(config plugin.Config) error {
	var settings struct {
		Interval, Timeout, Command, Unavailable string
		Separator                               string
	}
	if err := config.Decode(&settings); err != nil {
		return err
	}
	interval, err := time.ParseDuration(settings.Interval)
	if err != nil || interval <= 0 {
		return errors.New("plugin stats: Interval must be a positive duration")
	}
	timeout, err := time.ParseDuration(settings.Timeout)
	if err != nil || timeout <= 0 {
		return errors.New("plugin stats: Timeout must be a positive duration")
	}
	configured := Stats{Interval: interval, Timeout: timeout, Command: settings.Command, Separator: settings.Separator, Unavailable: settings.Unavailable}
	if err := configured.validate(); err != nil {
		return err
	}
	*s = configured
	return nil
}

func (s Stats) Run(ctx context.Context, render plugin.Renderer, exec func(context.Context, string) ([]byte, error)) error {
	if err := s.validate(); err != nil {
		return err
	}
	widget, err := render.Mount(plugin.Footer, "stats")
	if err != nil {
		return err
	}
	defer widget.Close()
	var previousTotal, previousIdle uint64
	for ctx.Err() == nil {
		sample, cancel := context.WithTimeout(ctx, s.Timeout)
		output, err := exec(sample, s.Command)
		cancel()
		if ctx.Err() != nil {
			break
		}
		if err := widget.Update(s.format(output, err, &previousTotal, &previousIdle)); err != nil {
			return err
		}
		timer := time.NewTimer(s.Interval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return ctx.Err()
}

func (s Stats) format(output []byte, err error, previousTotal, previousIdle *uint64) string {
	if err != nil {
		return s.Unavailable
	}
	text := strings.TrimRight(string(output), "\r\n")
	if strings.TrimSpace(text) == "" {
		return s.Unavailable
	}
	metrics := make([]string, 0, 4)
	structured := false
	for line := range strings.Lines(text) {
		fields := strings.Fields(line)
		switch {
		case len(fields) >= 2 && fields[0] == "text":
			structured = true
			metrics = append(metrics, strings.Join(fields[1:], " "))
		case len(fields) == 3 && (fields[0] == "cpu" || fields[0] == "mem"):
			structured = true
			total, totalErr := strconv.ParseUint(fields[1], 10, 64)
			inactive, inactiveErr := strconv.ParseUint(fields[2], 10, 64)
			if totalErr != nil || inactiveErr != nil || inactive > total {
				continue
			}
			if fields[0] == "mem" && total > 0 {
				metrics = append(metrics, fmt.Sprintf("RAM %.0f%%", 100*float64(total-inactive)/float64(total)))
			} else if fields[0] == "cpu" {
				if *previousTotal != 0 && total > *previousTotal && inactive >= *previousIdle && inactive-*previousIdle <= total-*previousTotal {
					metrics = append(metrics, fmt.Sprintf("CPU %.0f%%", 100*(1-float64(inactive-*previousIdle)/float64(total-*previousTotal))))
				}
				*previousTotal, *previousIdle = total, inactive
			}
		case len(fields) == 2 && fields[0] == "memtotal":
			structured = true
			if count, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				metrics = append(metrics, fmt.Sprintf("RAM %.1f GiB total", float64(count)/(1<<30)))
			}
		case len(fields) == 2 && fields[0] == "disk" && strings.HasSuffix(fields[1], "%"):
			structured = true
			if percent, err := strconv.ParseUint(strings.TrimSuffix(fields[1], "%"), 10, 32); err == nil {
				metrics = append(metrics, fmt.Sprintf("Disk %d%%", percent))
			}
		}
	}
	if len(metrics) != 0 {
		return strings.Join(metrics, s.Separator)
	}
	if structured {
		return s.Unavailable
	}
	if !strings.ContainsAny(text, "\r\n") {
		return text
	}
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" {
			metrics = append(metrics, line)
		}
	}
	if len(metrics) == 0 {
		return s.Unavailable
	}
	return strings.Join(metrics, s.Separator)
}
