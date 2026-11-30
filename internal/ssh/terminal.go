package ssh

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"

	"github.com/Sn0wo2/sshw/internal/expect"
	"github.com/Sn0wo2/sshw/internal/terminal"
	"github.com/Sn0wo2/sshw/internal/utils"

	"golang.org/x/term"
)

func runTerminal(cmd *exec.Cmd, rules *expect.Expect) (int, error) {
	restore, err := terminal.Raw()
	if err != nil {
		return 1, err
	}

	defer restore()

	size := terminal.CurrentSize()

	t, err := terminal.Start(cmd, size)
	if err != nil {
		return 1, err
	}

	defer func() { _ = t.Close() }()
	defer terminal.WatchSize(size, func(s terminal.Size) { _ = t.Resize(s) })()

	input := &sessionInput{sender: sender{out: t}, rules: rules}
	output := diagnosticOutput{out: os.Stdout}

	var hint func(string) bool

	if term.IsTerminal(int(os.Stdout.Fd())) {
		input.notice = &notice{out: os.Stdout}
		output.out, hint = input.notice, input.notice.Show

		defer func() { _ = input.notice.Clear() }()
	}

	go func() { _, _ = io.Copy(input, os.Stdin) }()

	code, err := t.Drain(func(p []byte) error {
		if _, err := output.Write(p); err != nil {
			return err
		}

		rules.Feed(p, input.Send, hint)

		return nil
	})

	return code, errors.Join(err, output.flush())
}

func runRedirected(cmd *exec.Cmd, rules *expect.Expect) (int, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return 1, err
	}

	defer func() { _ = reader.Close() }()
	defer func() { _ = writer.Close() }()

	input := &sender{out: writer}
	responses := make(chan []byte, 16)
	done := make(chan struct{})
	ioErrors := make(chan error, 3)

	var (
		inputClosed atomic.Bool
		mu          sync.Mutex
	)

	observe := func(out io.Writer) inputWriter {
		return func(p []byte) error {
			if _, err := out.Write(p); err != nil {
				ioErrors <- err
				_ = cmd.Process.Kill()

				return err
			}

			mu.Lock()
			defer mu.Unlock()

			if !inputClosed.Load() {
				rules.Feed(p, func(secret []byte) error {
					if len(responses) == cap(responses) {
						return errors.New("SSH credential response queue is full")
					}

					response := bytes.Clone(secret)

					response[len(response)-1] = '\n'
					responses <- response

					return nil
				}, nil)
			}

			return nil
		}
	}

	output := diagnosticOutput{out: os.Stderr}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = reader, observe(os.Stdout), observe(&output)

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
		buf := make([]byte, 8192)

		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 && input.Send(buf[:n]) != nil {
				return
			}

			switch {
			case errors.Is(err, io.EOF):
				inputClosed.Store(true)
				_ = writer.Close()

				return
			case err != nil:
				ioErrors <- err

				_ = cmd.Process.Kill()

				return
			}
		}
	}()

	code, err := utils.ExitCode(cmd.Wait())

	close(done)
	_ = writer.Close()

	for len(responses) > 0 {
		select {
		case secret := <-responses:
			clear(secret)
		default:
		}
	}

	for len(ioErrors) > 0 {
		err = errors.Join(err, <-ioErrors)
	}

	return code, errors.Join(err, output.flush())
}
