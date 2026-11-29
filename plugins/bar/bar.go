package bar

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Sn0wo2/sshw/pkg/plugin"
)

type Bar struct {
	Interval time.Duration
	Timeout  time.Duration
	Command  string
}

func Definition() plugin.Definition {
	return plugin.Definition{
		Metadata: plugin.Metadata{ID: "bar", Description: "Display command output in the terminal footer", Needs: []string{"renderer"}},
		Defaults: Defaults(),
		New:      func() any { return &Bar{} },
	}
}

func Defaults() map[string]any {
	return map[string]any{
		"Interval": "5s", "Timeout": "3s",
		"Command": `exec env "PATH=/bin:$PATH" bash --noprofile --norc -c '` + strings.ReplaceAll(`export LC_ALL=C
emit() {
  [ -n "$1" ] || return 0
  printf '%s%s' "$gap" "$1"
  gap='  '
}
gap=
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

func (s *Bar) Configure(config plugin.Config) error {
	var settings struct {
		Interval, Timeout, Command string
	}
	if err := config.Decode(&settings); err != nil {
		return err
	}
	interval, err := time.ParseDuration(settings.Interval)
	if err != nil || interval <= 0 {
		return errors.New("plugin bar: Interval must be a positive duration")
	}
	timeout, err := time.ParseDuration(settings.Timeout)
	if err != nil || timeout <= 0 {
		return errors.New("plugin bar: Timeout must be a positive duration")
	}
	configured := Bar{Interval: interval, Timeout: timeout, Command: settings.Command}
	if err := configured.validate(); err != nil {
		return err
	}
	*s = configured
	return nil
}

func (s Bar) Run(ctx context.Context, render plugin.Renderer, exec func(context.Context, string) ([]byte, error)) error {
	return s.run(ctx, render, func() (string, error) { return s.sample(ctx, exec), nil })
}

func (s Bar) sample(ctx context.Context, exec func(context.Context, string) ([]byte, error)) string {
	sample, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	output, err := exec(sample, s.Command)
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(output), "\r\n")
}

func (s Bar) run(ctx context.Context, render plugin.Renderer, sample func() (string, error)) error {
	if err := s.validate(); err != nil {
		return err
	}
	widget, err := render.Mount(plugin.Footer, "bar")
	if err != nil {
		return err
	}
	defer widget.Close()
	for ctx.Err() == nil {
		text, err := sample()
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			break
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

func (s Bar) validate() error {
	if s.Interval <= 0 || s.Timeout <= 0 || strings.TrimSpace(s.Command) == "" {
		return errors.New("bar: interval and timeout must be positive and command must not be empty")
	}
	return nil
}
