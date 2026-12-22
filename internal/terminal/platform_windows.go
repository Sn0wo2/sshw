package terminal

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/veynu/nodus"

	"github.com/aymanbagabas/go-pty"
	"golang.org/x/sys/windows"
)

func WatchSize(ctx *nodus.Context, size Size, update func(Size)) {
	_ = ctx.Go(func(ctx context.Context) error {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				if next := CurrentSize(); next != size {
					size = next
					update(next)
				}
			}
		}
	})
}

func enableOutput() func() {
	handle := windows.Handle(os.Stdout.Fd())

	var mode uint32
	if windows.GetConsoleMode(handle, &mode) != nil ||
		windows.SetConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) != nil {
		return func() {}
	}

	return func() {
		_, _ = os.Stdout.WriteString("\x1b[?9001l\x1b[?1004l")
		_ = windows.SetConsoleMode(handle, mode)
	}
}

type conPtyStream struct{ pty.ConPty }

func (s conPtyStream) Close() error {
	return errors.Join(s.InputPipe().Close(), s.OutputPipe().Close())
}

func stream(p pty.Pty) io.ReadWriteCloser {
	if console, ok := p.(pty.ConPty); ok {
		return conPtyStream{console}
	}

	return p
}

func release(p pty.Pty) {
	windows.ClosePseudoConsole(windows.Handle(p.Fd()))
}

func readError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) || errors.Is(err, windows.ERROR_BROKEN_PIPE) {
		return nil
	}

	return err
}
