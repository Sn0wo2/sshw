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

type Exec func(ctx context.Context, command string) ([]byte, error)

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
case "$(uname -s)" in
Linux)
  awk '/^cpu / { total=0; for (i=2; i<=9 && i<=NF; i++) total+=$i; printf "cpu %.0f %.0f\n",total,$5+$6; exit }' /proc/stat
  awk '/^MemTotal:/ { total=$2 } /^MemAvailable:/ { available=$2; found=1 } END { if (total && found) print "mem",total,available }' /proc/meminfo
  ;;
Darwin)
  sysctl -n hw.memsize | awk '/^[0-9]+$/ { print "memtotal",$1 }'
  ;;
esac
df -P / | awk 'NR==2 && $5 ~ /^[0-9]+%$/ { print "disk",$5 }'`, "'", `'"'"'`) + "'",
	}
}

func (s Stats) Validate() error {
	if s.Interval <= 0 || s.Timeout <= 0 || strings.TrimSpace(s.Command) == "" {
		return errors.New("stats: interval and timeout must be positive and command must not be empty")
	}
	return nil
}

func (s *Stats) Configure(config plugin.Config) error {
	var settings struct {
		Enabled                                            bool
		Interval, Timeout, Command, Separator, Unavailable string
	}
	if _, err := config.Decode(&settings); err != nil {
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
	if err := configured.Validate(); err != nil {
		return err
	}
	*s = configured
	return nil
}

func (s Stats) Run(ctx context.Context, render plugin.Renderer, exec Exec) error {
	if err := s.Validate(); err != nil {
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
		var metrics []string
		if err == nil {
			for line := range strings.Lines(string(output)) {
				fields := strings.Fields(line)
				switch {
				case len(fields) >= 2 && fields[0] == "text":
					metrics = append(metrics, strings.Join(fields[1:], " "))
				case len(fields) == 3 && (fields[0] == "cpu" || fields[0] == "mem"):
					total, totalErr := strconv.ParseUint(fields[1], 10, 64)
					inactive, inactiveErr := strconv.ParseUint(fields[2], 10, 64)
					if totalErr != nil || inactiveErr != nil || inactive > total {
						continue
					}
					if fields[0] == "mem" && total > 0 {
						metrics = append(metrics, fmt.Sprintf("RAM %.0f%%", 100*float64(total-inactive)/float64(total)))
					} else if fields[0] == "cpu" {
						if previousTotal != 0 && total > previousTotal && inactive >= previousIdle && inactive-previousIdle <= total-previousTotal {
							metrics = append(metrics, fmt.Sprintf("CPU %.0f%%", 100*(1-float64(inactive-previousIdle)/float64(total-previousTotal))))
						}
						previousTotal, previousIdle = total, inactive
					}
				case len(fields) == 2 && fields[0] == "memtotal":
					if count, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
						metrics = append(metrics, fmt.Sprintf("RAM %.1f GiB total", float64(count)/(1<<30)))
					}
				case len(fields) == 2 && fields[0] == "disk" && strings.HasSuffix(fields[1], "%"):
					if percent, err := strconv.ParseUint(strings.TrimSuffix(fields[1], "%"), 10, 32); err == nil {
						metrics = append(metrics, fmt.Sprintf("Disk %d%%", percent))
					}
				}
			}
		}
		text := strings.Join(metrics, s.Separator)
		if text == "" {
			text = s.Unavailable
		}
		if err := widget.Update(text); err != nil {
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
