package terminal

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/veynu/nodus"
	"github.com/veynu/nodus/lifecycle"

	"github.com/Sn0wo2/sshw/internal/utils"

	"github.com/aymanbagabas/go-pty"
	"golang.org/x/term"
)

type Size struct{ Width, Height int }

func CurrentSize() Size {
	w, h, _ := term.GetSize(int(os.Stdout.Fd()))
	if w <= 0 || h <= 0 {
		return Size{80, 24}
	}

	return Size{w, h}
}

func Raw(ctx *nodus.Context) error {
	_, err := ctx.Initialize(func() (io.Closer, error) {
		fd := int(os.Stdin.Fd())

		var state *term.State

		if term.IsTerminal(fd) {
			var err error

			state, err = term.MakeRaw(fd)
			if err != nil {
				return nil, err
			}
		}

		restore := enableOutput()

		return lifecycle.CloseFunc(func() error {
			restore()

			if state != nil {
				return term.Restore(fd, state)
			}

			return nil
		}), nil
	})

	return err
}

type Terminal struct {
	io.ReadWriteCloser

	pty         pty.Pty
	process     *pty.Cmd
	mu          sync.Mutex
	size        Size
	exited      bool
	releaseStop func() bool
}

func Start(ctx *nodus.Context, cmd *exec.Cmd, size Size) (*Terminal, error) {
	if cmd.Err != nil {
		return nil, cmd.Err
	}

	p, err := pty.New()
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		_ = p.Close()

		return nil, err
	}

	t := &Terminal{pty: p, process: p.Command(cmd.Path)}
	if len(cmd.Args) > 0 {
		t.process.Args = slices.Clone(cmd.Args)
	}

	t.process.Dir, t.process.Env, t.process.SysProcAttr = cmd.Dir, cmd.Env, cmd.SysProcAttr
	if err := t.Resize(size); err != nil {
		_ = p.Close()

		return nil, err
	}

	if err := t.process.Start(); err != nil {
		_ = p.Close()

		return nil, err
	}

	t.ReadWriteCloser = stream(p)
	t.releaseStop = context.AfterFunc(ctx, func() { _ = t.Stop() })

	return t, nil
}

func (t *Terminal) Stop() error {
	if err := t.process.Process.Kill(); !errors.Is(err, syscall.EINVAL) {
		return err
	}

	return os.ErrProcessDone
}

func (t *Terminal) Resize(size Size) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	const maxDimension = 32767

	switch {
	case size.Width <= 0 || size.Height <= 0 || size.Width > maxDimension || size.Height > maxDimension:
		return errors.New("invalid PTY dimensions")
	case t.exited:
		return os.ErrProcessDone
	case size == t.size:
		return nil
	}

	if err := t.pty.Resize(size.Width, size.Height); err != nil {
		return err
	}

	t.size = size

	return nil
}

func (t *Terminal) Drain(consume func([]byte) error) (int, error) {
	done := make(chan error, 1)

	go func() {
		buf := make([]byte, 8192)

		for {
			n, err := t.Read(buf)
			if n > 0 {
				if consumeErr := consume(buf[:n]); consumeErr != nil {
					_ = t.Stop()
					_, _ = io.Copy(io.Discard, t)

					done <- consumeErr

					return
				}
			}

			if err != nil {
				if err = readError(err); err != nil {
					_ = t.Stop()
				}

				done <- err

				return
			}
		}
	}()

	code, err := utils.ExitCode(t.process.Wait())
	t.releaseStop()

	t.mu.Lock()
	t.exited = true
	t.mu.Unlock()

	go release(t.pty)

	select {
	case readErr := <-done:
		return code, errors.Join(err, readErr)
	case <-time.After(2 * time.Second):
		_ = t.Close()

		return code, errors.Join(err, errors.New("timed out draining PTY output"))
	}
}
