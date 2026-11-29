package interactive

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/Sn0wo2/sshw/internal/config"
	shared "github.com/Sn0wo2/sshw/internal/session"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/pkg/terminal"

	"golang.org/x/term"
)

type display interface {
	plugin.Renderer
	io.Writer
	Attach(plugin.Config, io.Writer) (time.Duration, error)
	DrawFooter(width, height int) error
	Reset(height int) error
	Rows() int
}

type collector interface {
	Configure(plugin.Config) error
	Run(context.Context, plugin.Renderer, func(context.Context, string) ([]byte, error)) error
}

type sharedCollector interface {
	RunShared(context.Context, plugin.Renderer, string, func(context.Context, string) ([]byte, error)) error
}

func Run(args ssh.Arguments, executable string, quiet, share bool, auth plugin.Authentication, cfg config.Config, view, footer plugin.Loaded) (int, error) {
	if (!view.Enabled && !share) || len(args) != 1 || args[0] == "" || args[0][0] == '-' ||
		!term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		if share {
			return 1, errors.New("sshw share requires an interactive terminal and one destination")
		}
		return args.Run(executable, quiet, auth, cfg)
	}

	size := terminal.CurrentSize()
	if !share && (size.Height < 3 || size.Width < 2) {
		return args.Run(executable, quiet, auth, cfg)
	}

	var (
		render display
		bar    collector
		stdout io.Writer = os.Stdout
	)

	refresh := 250 * time.Millisecond

	if view.Enabled && size.Height >= 3 && size.Width >= 2 {
		var ok bool

		render, ok = view.Instance.(display)
		if !ok {
			return 1, errors.New("renderer plugin does not support interactive display")
		}

		var err error

		refresh, err = render.Attach(view.Config, os.Stdout)
		if err != nil {
			return 1, err
		}

		stdout = render

		bar, _ = footer.Instance.(collector)
		if bar != nil {
			if err := bar.Configure(footer.Config); err != nil {
				return 1, err
			}
		}
	}
	restore, err := terminal.RawInput()
	if err != nil {
		return 1, err
	}
	defer restore()
	defer terminal.EnableOutput()()

	remoteSize := size

	if render != nil {
		defer func() { _ = render.Reset(terminal.CurrentSize().Height) }()

		if err := render.DrawFooter(size.Width, size.Height); err != nil {
			return 1, err
		}

		remoteSize.Height -= render.Rows()
	}

	session, err := args.Start(executable, remoteSize, stdout, quiet, share, auth, cfg)
	if err != nil {
		return 1, err
	}

	var sharing *shared.Share
	if share {
		sharing, err = shared.Start(session, stdout)
		if err != nil {
			if session.Stop() == nil {
				_ = session.Wait()
			}

			return 1, err
		}
		defer sharing.Close()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var collection sync.WaitGroup
	if bar != nil {
		collection.Go(func() {
			if sharedBar, ok := bar.(sharedCollector); ok {
				probe, stop := context.WithTimeout(ctx, 3*time.Second)
				key, exec, err := session.SharedExec(probe)
				stop()
				if err != nil {
					return
				}
				if key != "" {
					if err := sharedBar.RunShared(ctx, render, key, exec); err != nil && ctx.Err() == nil {
						_ = bar.Run(ctx, render, exec)
					}
					return
				}
			}

			_ = bar.Run(ctx, render, session.Exec)
		})
	}
	go func() {
		input := session.Stdin()
		defer input.Close()

		if sharing != nil {
			defer sharing.Close()

			_, _ = io.Copy(sharing, os.Stdin)

			return
		}
		_, _ = io.Copy(input, os.Stdin)
	}()
	ticker := time.NewTicker(refresh)
	defer ticker.Stop()
	for {
		select {
		case <-session.Done():
			cancel()

			if sharing != nil {
				sharing.Finish()
			}
			collection.Wait()
			exit := session.Wait()
			return exit.Code, exit.Err
		case <-ticker.C:
			current := terminal.CurrentSize()
			next := current
			if render != nil && current.Height >= 3 && current.Width >= 2 {
				_ = render.DrawFooter(current.Width, current.Height)
				next.Height -= render.Rows()
			} else if render != nil && current != size {
				_ = render.Reset(current.Height)
			}
			if next != remoteSize && session.Resize(next) == nil {
				remoteSize = next
			}
			size = current
		}
	}
}
