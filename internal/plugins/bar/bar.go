//go:build !sshw_minimal || sshw_bar

package bar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/veynu/nodus"
	"github.com/veynu/nodus/event"
	"github.com/veynu/nodus/plugin"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/plugins/renderer"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/internal/utils"

	"github.com/gofrs/flock"
)

var Factory plugin.Factory = func() plugin.Plugin {
	return plugin.Func(Enable)
}

func Enable(ctx *nodus.Context) error {
	render, err := ctx.Require[*renderer.Renderer]()
	if err != nil {
		return err
	}

	_, err = ctx.Listen(func(view renderer.Attached) error {
		if !view.Active {
			_, err := config.Decode(view.Context, "bar", nil, nil)

			return err
		}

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
		if on, err := config.Decode(view.Context, "bar", &settings, nil); err != nil || !on {
			return err
		}

		interval, err := utils.PositiveDuration("plugin bar: Interval", settings.Interval)
		if err != nil {
			return err
		}

		timeout, err := utils.PositiveDuration("plugin bar: Timeout", settings.Timeout)
		if err != nil {
			return err
		}

		if strings.TrimSpace(settings.Command) == "" {
			return errors.New("plugin bar: Command must not be empty")
		}

		b := Bar{render: render, interval: interval, timeout: timeout, command: settings.Command}
		_, err = view.Listen(func(ssh.Connected) error {
			session, err := view.Require[*ssh.Managed]()
			if err != nil {
				return err
			}

			return view.Go(func(ctx context.Context) error {
				key, exec := session.SharedExec()
				b.Collect(ctx, key, exec)

				return nil
			})
		}, event.Options{Priority: 1})

		return err
	})

	return err
}

type Bar struct {
	render            *renderer.Renderer
	interval, timeout time.Duration
	command           string
}

func (b *Bar) Collect(ctx context.Context, key string, exec func(context.Context, string) ([]byte, error)) {
	sample := func() string {
		ctx, cancel := context.WithTimeout(ctx, b.timeout)
		defer cancel()

		output, err := exec(ctx, b.command)
		if err != nil {
			return ""
		}

		return strings.TrimRight(string(output), "\r\n")
	}

	runShared := func() error {
		dir, err := os.UserCacheDir()
		if err != nil {
			return err
		}

		dir = filepath.Join(dir, "sshw", "bar")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}

		sum := sha256.Sum256([]byte(key + "\x00" + b.interval.String() + "\x00" + b.timeout.String() + "\x00" + b.command))
		base := filepath.Join(dir, hex.EncodeToString(sum[:]))
		collector, snapshot := flock.New(base+".collector"), flock.New(base+".lock")
		path := base + ".txt"
		wait := min(b.interval, 20*time.Millisecond)
		owner := false

		defer func() {
			if owner {
				if locked, _ := snapshot.TryLock(); locked {
					_ = os.Remove(path)
					_ = snapshot.Unlock()
				}
			}

			_ = snapshot.Close()
			_ = collector.Close()
		}()

		return b.run(ctx, func() (string, error) {
			if !owner {
				var err error

				owner, err = collector.TryLock()
				if err != nil {
					return "", err
				}
			}

			var text string

			lockCtx := ctx

			if owner {
				text = sample()

				var cancel context.CancelFunc

				lockCtx, cancel = context.WithTimeout(ctx, b.timeout)
				defer cancel()
			}

			locked, err := snapshot.TryLockContext(lockCtx, wait)
			if owner && errors.Is(err, context.DeadlineExceeded) {
				return text, nil
			}

			if err != nil {
				return "", err
			}

			if !locked {
				return text, nil
			}

			defer func() { _ = snapshot.Unlock() }()

			if owner {
				_ = os.WriteFile(path, []byte(text), 0o600)

				return text, nil
			}

			info, err := os.Stat(path)
			if err == nil && time.Since(info.ModTime()) <= b.interval+b.timeout {
				data, _ := os.ReadFile(path) //nolint:gosec // G304: the snapshot path is derived from the user cache directory.

				return string(data), nil
			}

			return "", nil
		})
	}

	if key == "" || runShared() != nil && ctx.Err() == nil {
		_ = b.run(ctx, func() (string, error) { return sample(), nil })
	}
}

func (b *Bar) run(ctx context.Context, sample func() (string, error)) error {
	widget, err := b.render.Mount("bar")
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
