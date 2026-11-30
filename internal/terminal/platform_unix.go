//go:build linux || darwin

package terminal

import (
	"errors"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/aymanbagabas/go-pty"
)

func WatchSize(size Size, update func(Size)) func() {
	sig := make(chan os.Signal, 1)
	done := make(chan struct{})

	signal.Notify(sig, syscall.SIGWINCH)

	go func() {
		for {
			if next := CurrentSize(); next != size {
				size = next
				update(next)
			}

			select {
			case <-done:
				return
			case <-sig:
			}
		}
	}()

	return func() {
		signal.Stop(sig)
		close(done)
	}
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
