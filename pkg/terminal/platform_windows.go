package terminal

import (
	"errors"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/aymanbagabas/go-pty"
	"golang.org/x/sys/windows"
)

func finishStart(p pty.Pty, t *Terminal, size Size) {
	var mu sync.Mutex
	exited := false
	wait, stop, resize := t.Wait, t.Stop, t.Resize
	t.ReadWriteCloser = &conPtyStream{ConPty: p.(pty.ConPty)}
	t.Wait = func() (int, error) {
		code, err := wait()
		mu.Lock()
		exited = true
		mu.Unlock()
		windows.ClosePseudoConsole(windows.Handle(p.Fd()))
		return code, err
	}
	t.Stop = func() error {
		err := stop()
		if errors.Is(err, syscall.EINVAL) {
			return os.ErrProcessDone
		}
		return err
	}
	t.Resize = func(width, height int) error {
		mu.Lock()
		defer mu.Unlock()
		if exited {
			return os.ErrProcessDone
		}
		next := Size{Width: width, Height: height}
		if next == size {
			return nil
		}
		if err := resize(width, height); err != nil {
			return err
		}
		size = next
		return nil
	}
}

type conPtyStream struct {
	pty.ConPty
}

func (s *conPtyStream) Close() error {
	return errors.Join(s.InputPipe().Close(), s.OutputPipe().Close())
}

func ReadError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) || errors.Is(err, windows.ERROR_BROKEN_PIPE) {
		return nil
	}
	return err
}

func WatchSize(size Size, update func(Size)) func() {
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if next := CurrentSize(); next != size {
					size = next
					update(next)
				}
			}
		}
	}()
	return func() { close(done) }
}

func EnableOutput() func() {
	handle := windows.Handle(os.Stdout.Fd())
	var mode uint32
	if windows.GetConsoleMode(handle, &mode) != nil {
		return func() {}
	}
	if windows.SetConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) != nil {
		return func() {}
	}
	return func() {
		_, _ = os.Stdout.WriteString("\x1b[?9001l\x1b[?1004l")
		_ = windows.SetConsoleMode(handle, mode)
	}
}
