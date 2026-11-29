package interactive

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/pkg/terminal"

	"golang.org/x/term"
)

type Display interface {
	plugin.Renderer
	io.Writer
	Attach(plugin.Config, io.Writer) (time.Duration, error)
	DrawFooter(width, height int) error
	Reset(height int) error
	Rows() int
}

type Collector interface {
	Configure(plugin.Config) error
	Run(context.Context, plugin.Renderer, func(context.Context, string) ([]byte, error)) error
}

type sharedCollector interface {
	RunShared(context.Context, plugin.Renderer, string, func(context.Context, string) ([]byte, error)) error
}

func Run(args ssh.Arguments, executable string, quiet bool, auth plugin.Authentication, cfg config.Config, view, footer plugin.Loaded) (int, error) {
	if !view.Enabled || len(args) != 1 || args[0] == "" || args[0][0] == '-' ||
		!term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return args.Run(executable, quiet, auth, cfg)
	}
	render, ok := view.Instance.(Display)
	if !ok {
		return 1, errors.New("renderer plugin does not support interactive display")
	}
	refresh, err := render.Attach(view.Config, os.Stdout)
	if err != nil {
		return 1, err
	}
	collector, _ := footer.Instance.(Collector)
	if collector != nil {
		if err := collector.Configure(footer.Config); err != nil {
			return 1, err
		}
	}
	size := terminal.CurrentSize()
	if size.Height < 3 || size.Width < 2 {
		return args.Run(executable, quiet, auth, cfg)
	}
	restore, err := terminal.RawInput()
	if err != nil {
		return 1, err
	}
	defer restore()
	defer terminal.EnableOutput()()
	defer func() { _ = render.Reset(terminal.CurrentSize().Height) }()
	if err := render.DrawFooter(size.Width, size.Height); err != nil {
		return 1, err
	}
	remoteSize := terminal.Size{Width: size.Width, Height: size.Height - render.Rows()}
	session, err := args.Start(executable, remoteSize, render, quiet, auth, cfg)
	if err != nil {
		return 1, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var collection sync.WaitGroup
	if collector != nil {
		collection.Go(func() {
			if bar, ok := collector.(sharedCollector); ok {
				probe, stop := context.WithTimeout(ctx, 3*time.Second)
				key, exec, err := session.SharedExec(probe)
				stop()
				if err != nil {
					return
				}
				if key != "" {
					if err := bar.RunShared(ctx, render, key, exec); err != nil && ctx.Err() == nil {
						_ = collector.Run(ctx, render, exec)
					}
					return
				}
			}
			_ = collector.Run(ctx, render, session.Exec)
		})
	}
	go func() {
		input := session.Stdin()
		defer input.Close()
		_, _ = io.Copy(input, os.Stdin)
	}()
	ticker := time.NewTicker(refresh)
	defer ticker.Stop()
	for {
		select {
		case <-session.Done():
			cancel()
			collection.Wait()
			exit := session.Wait()
			return exit.Code, exit.Err
		case <-ticker.C:
			current := terminal.CurrentSize()
			next := current
			if current.Height >= 3 && current.Width >= 2 {
				_ = render.DrawFooter(current.Width, current.Height)
				next.Height -= render.Rows()
			} else if current != size {
				_ = render.Reset(current.Height)
			}
			if next != remoteSize && session.Resize(next) == nil {
				remoteSize = next
			}
			size = current
		}
	}
}
