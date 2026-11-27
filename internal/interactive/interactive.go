package interactive

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/pkg/terminal"
	"github.com/Sn0wo2/sshw/plugins/renderer"
	"github.com/Sn0wo2/sshw/plugins/stats"

	"golang.org/x/term"
)

func Run(args ssh.Arguments, quiet bool, auth plugin.Authentication, view, metrics plugin.Loaded) (int, error) {
	if !view.Enabled || len(args) != 1 || len(args[0]) == 0 || args[0][0] == '-' ||
		!term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return args.Run(quiet, auth)
	}
	render := view.Instance.(*renderer.Renderer)
	refresh, err := render.Configure(view.Config)
	if err != nil {
		return 1, err
	}
	if render.Mode != renderer.DECSTBM {
		return 1, errors.New("interactive OpenSSH requires decstbm; inline needs a renderer-owned output layout")
	}
	collector, _ := metrics.Instance.(*stats.Stats)
	if collector != nil {
		if err := collector.Configure(metrics.Config); err != nil {
			return 1, err
		}
	}
	size := terminal.CurrentSize()
	if size.Height < 3 || size.Width < 2 {
		return args.Run(quiet, auth)
	}
	restore, err := terminal.RawInput()
	if err != nil {
		return 1, err
	}
	defer restore()
	defer terminal.EnableOutput()()
	render.Output = os.Stdout
	defer func() { _ = render.Reset(terminal.CurrentSize().Height) }()
	if err := render.DrawFooter(size.Width, size.Height); err != nil {
		return 1, err
	}
	remoteSize := terminal.Size{Width: size.Width, Height: size.Height - render.Rows()}
	session, err := args.Start(remoteSize, render, nil, quiet, auth)
	if err != nil {
		return 1, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var collection sync.WaitGroup
	if collector != nil {
		collection.Go(func() {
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
