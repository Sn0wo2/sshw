package ssh

import (
	"bytes"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sn0wo2/sshw/pkg/terminal"
	"github.com/Sn0wo2/sshw/pkg/utils"
)

func (run execution) terminal() (int, error) {
	restore, err := terminal.RawInput()
	if err != nil {
		return 1, err
	}
	defer restore()
	defer terminal.EnableOutput()()
	size := terminal.CurrentSize()
	t, err := terminal.Start(run.cmd, size)
	if err != nil {
		return 1, err
	}
	defer t.Close()
	defer terminal.WatchSize(size, func(s terminal.Size) { _ = t.Resize(s.Width, s.Height) })()
	input := &terminal.Input{Writer: t}
	go func() {
		_, _ = io.Copy(inputWriter(input.Send), os.Stdin)
	}()
	outputDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, err := t.Read(buf)
			if n != 0 {
				if outErr := (utils.IO{}).WriteAll(os.Stdout, buf[:n]); outErr != nil {
					_ = t.Stop()
					_, _ = io.Copy(io.Discard, t)
					outputDone <- outErr
					return
				}
				run.expect.Feed(buf[:n], input.Send)
			}
			if err != nil {
				outputDone <- terminal.ReadError(err)
				return
			}
		}
	}()
	code, waitErr := t.Wait()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case err := <-outputDone:
		return code, errors.Join(waitErr, err)
	case <-timer.C:
		return code, errors.Join(waitErr, errors.New("timed out draining SSH terminal output"))
	}
}

func (run execution) redirected(remoteTTY bool) (int, error) {
	cmd := run.cmd
	reader, writer, err := os.Pipe()
	if err != nil {
		return 1, err
	}
	defer reader.Close()
	defer writer.Close()
	cmd.Stdin = reader
	input := &terminal.Input{Writer: writer}
	responses := make(chan []byte, 16)
	done := make(chan struct{})
	ioErrors := make(chan error, 3)
	var inputClosed atomic.Bool
	var mu sync.Mutex
	observe := func(out io.Writer) inputWriter {
		return func(p []byte) error {
			if err := (utils.IO{}).WriteAll(out, p); err != nil {
				ioErrors <- err
				_ = cmd.Process.Kill()
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			if inputClosed.Load() {
				return nil
			}
			run.expect.Feed(p, func(secret []byte) error {
				if len(responses) == cap(responses) {
					return errors.New("SSH credential response queue is full")
				}
				response := bytes.Clone(secret)
				if !remoteTTY {
					response[len(response)-1] = '\n'
				}
				responses <- response
				return nil
			})
			return nil
		}
	}
	cmd.Stdout, cmd.Stderr = observe(os.Stdout), observe(os.Stderr)
	if err := cmd.Start(); err != nil {
		return 1, err
	}
	_ = reader.Close()
	go func() {
		for {
			select {
			case secret := <-responses:
				_ = input.Send(secret)
				clear(secret)
			case <-done:
				return
			}
		}
	}()
	go func() {
		var partial bool
		buf := make([]byte, 8192)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				if input.Send(buf[:n]) != nil {
					return
				}
				partial = buf[n-1] != '\n' && buf[n-1] != '\r'
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					ioErrors <- err
					_ = cmd.Process.Kill()
					return
				}
				if !remoteTTY {
					inputClosed.Store(true)
					_ = writer.Close()
					return
				}
				eof := []byte{4}
				if partial {
					eof = append(eof, 4)
				}
				_ = input.Send(eof)
				return
			}
		}
	}()
	err = cmd.Wait()
	close(done)
	_ = writer.Close()
	for len(responses) > 0 {
		select {
		case secret := <-responses:
			clear(secret)
		default:
		}
	}
	code, waitErr := (utils.Process{}).Result(err)
	for len(ioErrors) > 0 {
		waitErr = errors.Join(waitErr, <-ioErrors)
	}
	return code, waitErr
}

type inputWriter func([]byte) error

func (w inputWriter) Write(p []byte) (int, error) {
	if err := w(p); err != nil {
		return 0, err
	}
	return len(p), nil
}
