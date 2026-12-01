package ssh

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/terminal"
)

type Managed struct {
	input       *sessionInput
	stdout      broadcast
	pty         *terminal.Terminal
	destination string
	path        string
	fresh       bool
	lifetime    context.Context
	code        int
	err         error
}

func (args Arguments) Start(executable string, size terminal.Size, stdout io.Writer, quiet bool, auth plugin.Authentication, cfg config.Config) (*Managed, error) {
	cmd := exec.Command(executable, "-tt", "-e", "none", "--", args[0]) //nolint:gosec // G204: runs the selected OpenSSH client.

	rules, cleanup, err := args.configure(cmd, quiet, auth, cfg)
	if err != nil {
		return nil, err
	}

	t, err := terminal.Start(cmd, size)
	if err != nil {
		cleanup()

		return nil, err
	}

	input := &sessionInput{sender: sender{out: t}, rules: rules, notice: &notice{out: stdout}}
	lifetime, cancel := context.WithCancel(context.Background())
	s := &Managed{
		input: input, stdout: broadcast{subs: make(map[*Subscription]struct{})}, pty: t,
		destination: args[0], path: cmd.Path, fresh: rules.RequiresFreshConnection(), lifetime: lifetime,
	}

	go func() {
		output := diagnosticOutput{out: input.notice}
		code, err := t.Drain(func(p []byte) error {
			if _, err := output.Write(p); err != nil {
				return err
			}

			rules.Feed(p, input.Send, input.notice.Show)
			s.stdout.write(p)

			return nil
		})

		s.code, s.err = code, errors.Join(err, output.flush())
		_ = t.Close()
		_ = input.notice.Clear()

		cleanup()
		s.stdout.close()
		cancel()
	}()

	return s, nil
}

func (s *Managed) Stdin() io.WriteCloser { return s.input }

func (s *Managed) SubscribeStdout() *Subscription { return s.stdout.subscribe() }

func (s *Managed) Resize(size terminal.Size) error { return s.pty.Resize(size) }

func (s *Managed) Stop() error { return s.pty.Stop() }

func (s *Managed) Done() <-chan struct{} { return s.lifetime.Done() }

func (s *Managed) Wait() (int, error) {
	<-s.lifetime.Done()

	return s.code, s.err
}

func (s *Managed) Exec(ctx context.Context, command string) ([]byte, error) {
	return s.exec(ctx, command)
}

func (s *Managed) SharedExec(ctx context.Context) (string, func(context.Context, string) ([]byte, error), error) {
	if s.fresh {
		return "", s.Exec, nil
	}

	cmd := exec.CommandContext(ctx, s.path, "-G", "--", s.destination) //nolint:gosec // G204: queries the selected OpenSSH client.
	cmd.WaitDelay = time.Second

	data, err := cmd.Output()
	if err != nil {
		return "", s.Exec, err
	}

	for line := range strings.SplitSeq(string(data), "\n") {
		socket, ok := strings.CutPrefix(strings.TrimSpace(line), "controlpath ")
		if ok && socket != "" && !strings.EqualFold(socket, "none") {
			return s.path + "\x00" + socket, func(ctx context.Context, command string) ([]byte, error) {
				return s.exec(ctx, command, "-S", strings.ReplaceAll(socket, "%", "%%"), "-o", "ProxyCommand=false")
			}, nil
		}
	}

	return "", s.Exec, nil
}

func (s *Managed) exec(ctx context.Context, command string, options ...string) ([]byte, error) {
	if s.lifetime.Err() != nil {
		return nil, os.ErrProcessDone
	}

	if s.fresh {
		options = append(options, "-o", "ControlPath=none")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(s.lifetime, cancel)()

	cmd := exec.CommandContext(ctx, s.path, append(options, //nolint:gosec // G204: runs plugin commands through the selected OpenSSH client.
		"-T", "-n", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ControlMaster=no",
		"-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no", "-o", "RemoteCommand=none",
		"--", s.destination, command)...)
	cmd.WaitDelay = time.Second

	var response limitedBuffer

	cmd.Stdout = &response

	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	return response.buf.Bytes(), err
}

type limitedBuffer struct{ buf bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > 1<<20-b.buf.Len() {
		return 0, errors.New("SSH exec output exceeds 1 MiB")
	}

	return b.buf.Write(p)
}
