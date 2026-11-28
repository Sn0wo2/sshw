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

func finishStart(p pty.Pty, t *Terminal, _ Size) {
	unix := p.(pty.UnixPty)
	_ = unix.Slave().Close()
	t.ReadWriteCloser = unix.Master()
}

func ReadError(err error) error {
	if errors.Is(err, syscall.EIO) || errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) {
		return nil
	}
	return err
}

func WatchSize(initial Size, update func(Size)) func() {
	sig := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sig, syscall.SIGWINCH)
	go func() {
		for {
			if current := CurrentSize(); current != initial {
				initial = current
				update(current)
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

func EnableOutput() func() { return func() {} }
