package terminal

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"sync"
	"syscall"
	"time"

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

func Raw() (func(), error) {
	fd := int(os.Stdin.Fd())
	restoreInput := func() {}

	if term.IsTerminal(fd) {
		state, err := term.MakeRaw(fd)
		if err != nil {
			return nil, err
		}

		restoreInput = func() { _ = term.Restore(fd, state) }
	}

	restoreOutput := enableOutput()

	return func() {
		restoreOutput()
		restoreInput()
	}, nil
}

type Terminal struct {
	io.ReadWriteCloser

	pty     pty.Pty
	process *pty.Cmd
	mu      sync.Mutex
	size    Size
	exited  bool
}

func Start(cmd *exec.Cmd, size Size) (*Terminal, error) {
	if cmd.Err != nil {
		return nil, cmd.Err
	}

	p, err := pty.New()
	if err != nil {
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

	return t, nil
}

func (t *Terminal) Wait() (int, error) {
	code, err := utils.ExitCode(t.process.Wait())

	t.mu.Lock()
	t.exited = true
	t.mu.Unlock()
	release(t.pty)

	return code, err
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

	code, err := t.Wait()

	select {
	case readErr := <-done:
		return code, errors.Join(err, readErr)
	case <-time.After(2 * time.Second):
		return code, errors.Join(err, errors.New("timed out draining PTY output"))
	}
}
