package bar

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Sn0wo2/sshw/internal/plugin"
)

type Bar struct {
	interval, timeout time.Duration
	command           string
}

func Definition() plugin.Definition {
	return plugin.Definition{
		Metadata: plugin.Metadata{ID: "bar", Description: "Display command output in the terminal footer", Needs: []string{"renderer"}},
		New:      func() any { return &Bar{} },
	}
}

func (b *Bar) Configure(cfg plugin.Config) error {
	settings := struct{ Interval, Timeout, Command string }{
		Interval: "5s", Timeout: "3s",
		Command: `exec env "PATH=/bin:$PATH" bash --noprofile --norc -c '` + strings.ReplaceAll(`export LC_ALL=C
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
	if err := cfg.Decode(&settings); err != nil {
		return err
	}

	interval, err := plugin.PositiveDuration("plugin bar: Interval", settings.Interval)
	if err != nil {
		return err
	}

	timeout, err := plugin.PositiveDuration("plugin bar: Timeout", settings.Timeout)
	if err != nil {
		return err
	}

	if strings.TrimSpace(settings.Command) == "" {
		return errors.New("plugin bar: Command must not be empty")
	}

	*b = Bar{interval: interval, timeout: timeout, command: settings.Command}

	return nil
}

func (b *Bar) Collect(ctx context.Context, render plugin.Renderer, key string, exec func(context.Context, string) ([]byte, error)) {
	if key == "" || b.runShared(ctx, render, key, exec) != nil && ctx.Err() == nil {
		_ = b.run(ctx, render, func() (string, error) { return b.sample(ctx, exec), nil })
	}
}

func (b *Bar) sample(ctx context.Context, exec func(context.Context, string) ([]byte, error)) string {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()

	output, err := exec(ctx, b.command)
	if err != nil {
		return ""
	}

	return strings.TrimRight(string(output), "\r\n")
}

func (b *Bar) run(ctx context.Context, render plugin.Renderer, sample func() (string, error)) error {
	widget, err := render.Mount("bar")
	if err != nil {
		return err
	}

	defer func() { _ = widget.Close() }()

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

		select {
		case <-ctx.Done():
		case <-time.After(b.interval):
		}
	}

	return ctx.Err()
}
