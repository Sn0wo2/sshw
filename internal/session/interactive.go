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
	"syscall"
	"time"

	"github.com/Sn0wo2/sshw/internal/utils"

	"github.com/Sn0wo2/sshw/internal/config"

	"github.com/Sn0wo2/sshw/internal/plugins/renderer"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/internal/terminal"
	"github.com/veynu/nodus"
	"github.com/veynu/nodus/lifecycle"

	"github.com/Sn0wo2/caelum"
)

//nolint:maintidx // single-use helpers are inlined into this entry point.
func RunInteractive(app *nodus.Context) (int, error) {
	args := ssh.Arguments(app.LookupOr(config.Args, nil))
	executable := app.LookupOr(ssh.Binary, "ssh")
	reconnect, _ := app.Lookup(ssh.Mode)

	signals := app.Fork()
	defer func() { _ = signals.Close() }()

	if reconnect != "" {
		ctx, stop := signal.NotifyContext(app, os.Interrupt, syscall.SIGTERM)
		defer stop()

		defer context.AfterFunc(ctx, func() { signals.Stop(ctx.Err()) })()
	}

	shell, controlPath, err := args.Shell(signals, executable, reconnect)
	if signals.Err() != nil {
		return 130, nil
	}

	if err != nil {
		return 1, err
	}

	load, err := app.Require[config.Activate]()
	if err != nil {
		return 1, err
	}

	wanted := []string{"credential", "login", "prompt"}
	if shell != nil {
		wanted = append(wanted, "renderer", "bar", "hooks")
	}

	if err := load(wanted...); err != nil {
		return 1, err
	}

	if shell == nil {
		cmd := exec.Command(executable, args...) //nolint:gosec // G204: runs the selected OpenSSH client.

		execution, err := ssh.Prepare(signals, cmd)
		if err != nil {
			return 1, err
		}

		return execution.Run(true)
	}

	destination, index := args.Destination()

	cfg, err := app.Require[config.Config]()
	if err != nil {
		return 1, err
	}

	host, err := cfg.MatchHost(destination)
	if err != nil {
		return 1, err
	}

	size := terminal.CurrentSize()
	refresh := 250 * time.Millisecond

	ctx := app.Branch().With(config.CurrentHost, host)
	defer func() { _ = ctx.Close() }()

	if err := ctx.Join(app, nodus.SelectService[config.Config](), nodus.SelectService[*renderer.Renderer](),
		nodus.SelectEvent[renderer.Attached](), nodus.SelectEvent[ssh.Connected]()); err != nil {
		return 1, err
	}

	render, active := ctx.Get[*renderer.Renderer]()
	if active {
		interval, err := render.Attach(ctx, os.Stdout, size)
		if err != nil {
			return 1, err
		}

		if interval > 0 {
			refresh = interval
		} else {
			render = nil
		}
	}

	if err := ctx.Emit(renderer.Attached{Context: ctx, Active: render != nil}); err != nil {
		return 1, err
	}

	if err := terminal.Raw(ctx); err != nil {
		return 1, err
	}

	var stdout io.Writer = os.Stdout
	if render != nil {
		stdout = render

		if _, err := ctx.Register(lifecycle.CloseFunc(func() error { return render.Reset(terminal.CurrentSize().Height) })); err != nil {
			return 1, err
		}

		size, err = render.Layout(size)
		if err != nil {
			return 1, err
		}
	}

	ready := make(chan struct{})

	s, err := args.Start(signals, size, stdout, ready, shell, controlPath)
	if err != nil {
		if signals.Err() != nil {
			return 130, nil
		}

		return 1, err
	}

	mux := "-"

	if _, err := ctx.Provide(s); err != nil {
		close(ready)

		s.Stop()
		<-s.Done()

		return 1, err
	}

	var input io.Writer = s

	key, _ := s.SharedExec()
	if key != "" {
		sum := sha256.Sum256([]byte(key))
		mux = hex.EncodeToString(sum[:8])
	}

	connected := ssh.Connected{Context: ctx, Destination: args[index], Mux: mux}
	if err := ctx.Emit(connected); err != nil {
		_ = utils.HandleError(ctx, utils.WarningError{Message: "session plugin failed", Fields: []caelum.Field{caelum.Err(err)}})
	}

	sharing, err := start(connected, stdout)
	if err != nil {
		_ = utils.HandleError(ctx, utils.WarningError{Message: "local session unavailable", Fields: []caelum.Field{caelum.Err(err)}})
	} else {
		defer sharing.close()

		input = sharing
	}

	close(ready)

	abort := make(chan struct{})

	go func() {
		defer func() { _ = s.Close() }()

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
			if sharing != nil {
				sharing.finish()
			}

			ctx.Stop(nil)

			return s.Wait()
		case <-ticker.C:
			next := terminal.CurrentSize()
			if render != nil {
				next, _ = render.Layout(next)
			}

			_ = s.Resize(next)

			continue
		}

		s.Stop()
		<-s.Done()

		return 130, nil
	}
}
