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

	"golang.org/x/term"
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
	var out io.Writer = os.Stdout
	var hint func(string) bool
	accept := func(p []byte) error { return run.rules.Input(p, input.Send) }
	if term.IsTerminal(int(os.Stdout.Fd())) {
		notice := &terminal.Notice{Output: out}
		out, hint = notice, notice.Show
		defer notice.Clear()
		accept = func(p []byte) error {
			_ = notice.Clear()
			return run.rules.Input(p, input.Send)
		}
	}
	out, flush := diagnosticOutput(out)
	go func() {
		_, _ = io.Copy(inputWriter(accept), os.Stdin)
	}()
	code, err := t.Drain(func(p []byte) error {
		if _, err := out.Write(p); err != nil {
			return err
		}
		run.rules.Feed(p, input.Send, hint)
		return nil
	}, drainTimeout)
	return code, errors.Join(err, flush())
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
			if _, err := out.Write(p); err != nil {
				ioErrors <- err
				_ = cmd.Process.Kill()
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			if inputClosed.Load() {
				return nil
			}
			run.rules.Feed(p, func(secret []byte) error {
				if len(responses) == cap(responses) {
					return errors.New("SSH credential response queue is full")
				}
				response := bytes.Clone(secret)
				if !remoteTTY {
					response[len(response)-1] = '\n'
				}
				responses <- response
				return nil
			}, nil)
			return nil
		}
	}
	stderr, flush := diagnosticOutput(os.Stderr)
	cmd.Stdout, cmd.Stderr = observe(os.Stdout), observe(stderr)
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
	code, waitErr := utils.ExitCode(err)
	for len(ioErrors) > 0 {
		waitErr = errors.Join(waitErr, <-ioErrors)
	}
	return code, errors.Join(waitErr, flush())
}

const drainTimeout = 2 * time.Second

type inputWriter func([]byte) error

func (w inputWriter) Write(p []byte) (int, error) {
	if err := w(p); err != nil {
		return 0, err
	}
	return len(p), nil
}
