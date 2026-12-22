//go:build linux || darwin

package terminal

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/veynu/nodus"

	"github.com/aymanbagabas/go-pty"
)

func WatchSize(ctx *nodus.Context, size Size, update func(Size)) {
	sig := make(chan os.Signal, 1)

	_ = ctx.Go(func(ctx context.Context) error {
		signal.Notify(sig, syscall.SIGWINCH)
		defer signal.Stop(sig)

		for {
			if next := CurrentSize(); next != size {
				size = next
				update(next)
			}

			select {
			case <-ctx.Done():
				return nil
			case <-sig:
			}
		}
	})
}

func enableOutput() func() { return func() {} }

func stream(p pty.Pty) io.ReadWriteCloser {
	unix, ok := p.(pty.UnixPty)
	if !ok {
		return p
	}

	_ = unix.Slave().Close()

	return unix.Master()
}

func release(pty.Pty) {}

func readError(err error) error {
	if errors.Is(err, syscall.EIO) || errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) {
		return nil
	}

	return err
}
