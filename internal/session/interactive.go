package session

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/internal/terminal"

	"github.com/Sn0wo2/caelum"
)

//nolint:maintidx // single-use helpers are inlined into this entry point.
func RunInteractive(args ssh.Arguments, executable string, quiet bool, auth plugin.Authentication, cfg config.Config, view, footer, hook plugin.Loaded, reconnect ssh.Reconnect) (int, error) {
	signals := context.Background()
	if reconnect != "" {
		ctx, stop := signal.NotifyContext(signals, os.Interrupt, syscall.SIGTERM)
		defer stop()

		signals = ctx
	}

	shell, controlPath, err := args.Shell(signals, executable, reconnect)
	if signals.Err() != nil {
		return 130, nil
	}

	if err != nil {
		return 1, err
	}

	if shell == nil {
		cmd := exec.Command(executable, args...) //nolint:gosec // G204: runs the selected OpenSSH client.

		execution, err := ssh.Prepare(context.Background(), cmd, quiet, auth, cfg)
		if err != nil {
			return 1, err
		}

		return execution.Run(true)
	}

	destination, index := args.Destination()

	host, err := cfg.MatchHost(destination)
	if err != nil {
		return 1, err
	}

	view, err = view.Scope(cfg, host)
	if err != nil {
		return 1, err
	}

	footer, err = footer.Scope(cfg, host)
	if err != nil {
		return 1, err
	}

	size := terminal.CurrentSize()
	refresh := 250 * time.Millisecond

	var (
		render plugin.Display
		bar    plugin.Footer
	)

	if view.Instance != nil && view.Instance.Display != nil {
		interval, err := view.Instance.Display.Attach(view.Config, os.Stdout, size)
		if err != nil {
			return 1, err
		}

		if interval > 0 {
			render, refresh = view.Instance.Display, interval
			if footer.Instance != nil && footer.Instance.Footer != nil {
				bar = footer.Instance.Footer
				if err := bar.Configure(footer.Config); err != nil {
					return 1, err
				}
			}
		}
	}

	restore, err := terminal.Raw()
	if err != nil {
		return 1, err
	}

	defer restore()

	var stdout io.Writer = os.Stdout
	if render != nil {
		stdout = render

		defer func() { _ = render.Reset(terminal.CurrentSize().Height) }()

		size, err = render.Layout(size)
		if err != nil {
			return 1, err
		}
	}

	ready := make(chan struct{})

	s, err := args.Start(signals, executable, size, stdout, ready, quiet, auth, cfg, reconnect, shell, controlPath)
	if err != nil {
		if signals.Err() != nil {
			return 130, nil
		}

		return 1, err
	}

	mux := "-"
	ctx, cancel := context.WithCancel(context.Background())

	var (
		input      io.Writer = s.Stdin()
		sharing    *share
		collection sync.WaitGroup
	)

	defer func() {
		cancel()
		collection.Wait()
	}()
	{
		key, exec := s.SharedExec()
		if key != "" {
			sum := sha256.Sum256([]byte(key))
			mux = hex.EncodeToString(sum[:8])
		}

		var notify func(plugin.SessionEvent)

		if hook.Instance != nil && hook.Instance.Hooks != nil {
			callback, err := hook.Instance.Hooks.BindSession(ctx, hook.Config, cfg.HostPlugin(host, hook.Metadata.ID), mux, args[index], s.Exec)
			if err != nil {
				_ = caelum.Warn("session hooks disabled", caelum.Err(err))
			} else {
				notify = callback
			}
		}

		sharing, err = start(s, stdout, args[index], mux, notify)
		if err != nil {
			_ = caelum.Warn("local session unavailable", caelum.Err(err))
		} else {
			defer sharing.close()

			input = sharing
		}

		if bar != nil {
			collection.Go(func() { bar.Collect(ctx, render, key, exec) })
		}
	}

	close(ready)

	abort := make(chan struct{})

	go func() {
		defer func() { _ = s.Stdin().Close() }()

		if sharing != nil {
			defer sharing.close()
		}

		var (
			buf       [4096]byte
			interrupt time.Time
		)

		for {
			n, err := os.Stdin.Read(buf[:])
			for _, b := range buf[:n] {
				if reconnect != "" && b == 29 {
					close(abort)

					return
				}

				if runtime.GOOS != "windows" || b != 3 {
					interrupt = time.Time{}

					continue
				}

				if now := time.Now(); now.Sub(interrupt) >= time.Second {
					interrupt = now
				} else {
					close(abort)

					return
				}
			}

			if n > 0 {
				if _, err := input.Write(buf[:n]); err != nil && reconnect == "" {
					return
				}
			}

			if err != nil {
				return
			}
		}
	}()

	ticker := time.NewTicker(refresh)
	defer ticker.Stop()

	for {
		select {
		case <-abort:
		case <-signals.Done():
		case <-s.Done():
			cancel()

			if sharing != nil {
				sharing.finish()
			}

			return s.Wait()
		case <-ticker.C:
			next := terminal.CurrentSize()
			if render != nil {
				next, _ = render.Layout(next)
			}

			_ = s.Resize(next)

			continue
		}

		_ = s.Stop()
		<-s.Done()

		return 130, nil
	}
}
