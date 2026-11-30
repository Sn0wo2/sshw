package interactive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/session"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/internal/terminal"

	"github.com/Sn0wo2/caelum"
	"golang.org/x/term"
)

type display interface {
	plugin.Renderer
	io.Writer
	Attach(cfg plugin.Config, output io.Writer) (time.Duration, error)
	DrawFooter(width, height int) error
	Reset(height int) error
	Rows() int
}

type collector interface {
	Configure(cfg plugin.Config) error
	Collect(ctx context.Context, render plugin.Renderer, key string, exec func(context.Context, string) ([]byte, error))
}

type hooks interface {
	BindSession(ctx context.Context, global, host plugin.Config, mux, destination string, remote func(context.Context, string) ([]byte, error)) (func(event, id string), error)
}

type startupOutput struct {
	io.Writer

	ready chan struct{}
}

func (o startupOutput) Write(p []byte) (int, error) {
	<-o.ready

	return o.Writer.Write(p)
}

func Run(args ssh.Arguments, executable string, quiet bool, auth plugin.Authentication, cfg config.Config, view, footer, hook plugin.Loaded) (int, error) {
	if len(args) != 1 || args[0] == "" || args[0][0] == '-' ||
		!term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return args.Run(executable, quiet, auth, cfg)
	}

	host, err := cfg.MatchHost(args.ExecutableDestination())
	if err != nil {
		return 1, err
	}

	size := terminal.CurrentSize()

	render, bar, refresh, err := attachFooter(cfg, host, view, footer, size)
	if err != nil {
		return 1, err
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
	}

	remoteSize, err := layout(render, size)
	if err != nil {
		return 1, err
	}

	ready := make(chan struct{})

	s, err := args.Start(executable, remoteSize, startupOutput{Writer: stdout, ready: ready}, quiet, auth, cfg)
	if err != nil {
		return 1, err
	}

	probe, stop := context.WithTimeout(context.Background(), 3*time.Second)
	key, exec, probeErr := s.SharedExec(probe)

	stop()

	mux := "-"

	if key != "" {
		sum := sha256.Sum256([]byte(key))
		mux = hex.EncodeToString(sum[:8])
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var notify func(event, id string)
	if runner, ok := hook.Instance.(hooks); ok {
		if notify, err = runner.BindSession(ctx, hook.Config, cfg.HostPlugin(host, hook.Metadata.ID), mux, args[0], s.Exec); err != nil {
			_ = caelum.Warn("session hooks disabled", caelum.Err(err))
		}
	}

	sharing, err := session.Start(s, stdout, args[0], mux, notify)

	close(ready)

	var input io.Writer = s.Stdin()

	if err != nil {
		_ = caelum.Warn("local session unavailable", caelum.Err(err))
	} else {
		defer sharing.Close()

		input = sharing
	}

	var collection sync.WaitGroup
	if bar != nil && probeErr == nil {
		collection.Go(func() { bar.Collect(ctx, render, key, exec) })
	}

	abort := make(chan struct{})

	go func() {
		defer func() { _ = s.Stdin().Close() }()

		if sharing != nil {
			defer sharing.Close()
		}

		pump(input, abort)
	}()

	ticker := time.NewTicker(refresh)
	defer ticker.Stop()

	for {
		select {
		case <-abort:
			_ = s.Stop()

			return 130, nil
		case <-s.Done():
			cancel()

			if sharing != nil {
				sharing.Finish()
			}

			collection.Wait()

			return s.Wait()
		case <-ticker.C:
			next, _ := layout(render, terminal.CurrentSize())
			_ = s.Resize(next)
		}
	}
}

func attachFooter(cfg config.Config, host config.Host, view, footer plugin.Loaded, size terminal.Size) (display, collector, time.Duration, error) {
	view, err := cfg.ScopePlugin(host, view)
	if err != nil {
		return nil, nil, 0, err
	}

	footer, err = cfg.ScopePlugin(host, footer)
	if err != nil {
		return nil, nil, 0, err
	}

	render, ok := view.Instance.(display)
	if !ok || size.Height < 3 || size.Width < 2 {
		return nil, nil, 250 * time.Millisecond, nil
	}

	refresh, err := render.Attach(view.Config, os.Stdout)
	if err != nil {
		return nil, nil, 0, err
	}

	bar, ok := footer.Instance.(collector)
	if !ok {
		return render, nil, refresh, nil
	}

	return render, bar, refresh, bar.Configure(footer.Config)
}

func layout(render display, size terminal.Size) (terminal.Size, error) {
	if render == nil {
		return size, nil
	}

	if size.Height < 3 || size.Width < 2 {
		return size, render.Reset(size.Height)
	}

	err := render.DrawFooter(size.Width, size.Height)
	size.Height -= render.Rows()

	return size, err
}

func pump(input io.Writer, abort chan<- struct{}) {
	var (
		buf       [4096]byte
		interrupt time.Time
	)

	for {
		n, err := os.Stdin.Read(buf[:])

		for _, b := range buf[:n] {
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
			if _, err := input.Write(buf[:n]); err != nil {
				return
			}
		}

		if err != nil {
			return
		}
	}
}
