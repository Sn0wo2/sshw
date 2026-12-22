package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Sn0wo2/sshw/internal/terminal"
	"github.com/veynu/nodus"
	"github.com/veynu/nodus/lifecycle"
)

type SessionEventKind string

const (
	SessionStarted  SessionEventKind = "start"
	SessionAttached SessionEventKind = "attach"
)

type SessionEvent struct {
	Kind SessionEventKind
	ID   string
}

type Connected struct {
	*nodus.Context
	Destination, Mux string
}
type Output struct {
	Source *Managed
	Data   []byte
}
type Managed struct {
	mu        sync.Mutex
	session   *terminalSession
	size      terminal.Size
	reconnect bool

	args        Arguments
	controlPath string
	path        string
	lifetime    *nodus.Context
	code        int
	err         error
}

var transportFailure = regexp.MustCompile(`(?m)(?:^|[\r\n])(?:` +
	`ssh: connect to host [^\r\n]+ port [0-9]+: (?:Connection (?:timed out|refused|reset by peer)|Network is unreachable|No route to host)|` +
	`ssh: Could not resolve hostname [^\r\n]+: Temporary failure in name resolution|` +
	`client_loop: send disconnect: (?:Broken pipe|Connection (?:reset by peer|timed out)|Software caused connection abort)|` +
	`Timeout, server [^\r\n]+ not responding\.|Connection to [^\r\n]+ (?:closed by remote host|timed out)\.|` +
	`Connection (?:closed|reset) by [^\r\n]+ port [0-9]+|` +
	`(?:Read from|(?:ssh_dispatch_run_fatal: )?Connection to) [^\r\n]+: ` +
	`(?:Broken pipe|Connection (?:reset by peer|timed out)|Software caused connection abort|Operation timed out)|` +
	`(?:kex_exchange_identification: (?:Connection closed by remote host|read: Connection reset by peer)|` +
	`mux_client_read_packet: read header failed: (?:Broken pipe|Connection reset by peer)|Control master terminated unexpectedly)` +
	`)\r*$`)

func (args Arguments) Start(ctx *nodus.Context, size terminal.Size, stdout io.Writer, ready <-chan struct{}, shell Arguments, controlPath string) (*Managed, error) {
	ctx = ctx.Fork()
	executable := ctx.LookupOr(Binary, "ssh")
	reconnect, _ := ctx.Lookup(Mode)

	spawn := func(size terminal.Size) (*terminalSession, *Execution, error) {
		cmd := exec.Command(executable, shell...) //nolint:gosec // G204: runs the selected OpenSSH client.

		execution, err := Prepare(ctx, cmd)
		if err != nil {
			return nil, nil, err
		}

		if err := ctx.Err(); err != nil {
			execution.Close()

			return nil, nil, err
		}

		session, err := startTerminal(ctx, cmd, size, execution.Prompt, stdout, true)
		if err != nil {
			execution.Close()
		}

		return session, execution, err
	}

	session, execution, err := spawn(size)
	if err != nil {
		ctx.Stop(err)

		return nil, err
	}

	s := &Managed{
		session: session,
		args:    args, controlPath: controlPath, path: execution.cmd.Path, lifetime: ctx,
		size: size, reconnect: reconnect != "",
	}

	if err := ctx.Go(func(_ context.Context) error {
		select {
		case <-ready:
		case <-ctx.Done():
		}

		const retries = 4

		for attempt := 0; ; attempt++ {
			var tail []byte

			s.code, s.err = session.drain(func(p []byte) {
				if reconnect != "" {
					const limit = 8192

					chunk := p[len(p)-min(len(p), limit):]
					if excess := len(tail) + len(chunk) - limit; excess > 0 {
						tail = tail[:copy(tail, tail[excess:])]
					}

					tail = append(tail, chunk...)
				}

				_ = ctx.Emit(Output{Source: s, Data: p})
			})

			s.mu.Lock()
			s.session = nil
			s.mu.Unlock()

			_ = session.pty.Close()
			_ = session.notice.Clear()

			execution.Close()

			if reconnect == "" || ctx.Err() != nil || s.code != 255 || s.err != nil || !transportFailure.Match(tail) {
				break
			}

			if attempt == retries {
				s.err = fmt.Errorf("SSH reconnect exhausted after %d retries", retries)

				break
			}

			delay := time.Second << attempt
			message := fmt.Appendf(nil, "\r\nsshw: SSH connection lost; reconnecting in %s (%d/%d). Input is discarded; Ctrl+] cancels.\r\n", delay, attempt+1, retries)
			_, _ = stdout.Write(message)
			_ = ctx.Emit(Output{Source: s, Data: message})

			select {
			case <-ctx.Done():
			case <-time.After(delay):
			}

			if ctx.Err() != nil {
				break
			}

			s.mu.Lock()
			next := s.size
			s.mu.Unlock()

			session, execution, err = spawn(next)
			if err != nil {
				s.code, s.err = 1, err

				break
			}

			s.mu.Lock()
			if ctx.Err() != nil {
				_ = session.pty.Stop()
			}

			s.session = session
			_ = session.pty.Resize(s.size)
			s.mu.Unlock()
		}

		if ctx.Err() != nil {
			s.code, s.err = 130, nil
		}

		ctx.Stop(nil)

		return nil
	}); err != nil {
		_ = session.pty.Stop()
		_, _ = session.pty.Drain(func([]byte) error { return nil })
		_ = session.pty.Close()
		execution.Close()
		ctx.Stop(err)

		return nil, err
	}

	return s, nil
}

func (s *Managed) SubscribeStdout() (<-chan []byte, io.Closer, error) {
	ctx := s.lifetime.Fork()
	chunks := make(chan []byte, 33)

	if _, err := ctx.Register(lifecycle.CloseFunc(func() error {
		close(chunks)
		return nil
	})); err != nil {
		return nil, nil, err
	}

	lagged := false

	_, err := ctx.Listen(func(out Output) error {
		if out.Source == s && !lagged {
			if len(chunks) == cap(chunks)-1 {
				lagged = true

				chunks <- nil
			} else {
				chunks <- bytes.Clone(out.Data)
			}
		}

		return nil
	})
	if err != nil {
		ctx.Stop(err)

		return nil, nil, err
	}

	return chunks, ctx, nil
}

func (s *Managed) Write(p []byte) (int, error) {
	s.mu.Lock()
	session := s.session
	s.mu.Unlock()

	if session != nil {
		n, err := session.Write(p)
		if !s.reconnect || err == nil {
			return n, err
		}
	}

	if !s.reconnect {
		return 0, os.ErrProcessDone
	}

	return 0, errors.New("session unavailable")
}

func (s *Managed) Close() error {
	if s.reconnect {
		s.Stop()

		return nil
	}

	s.mu.Lock()
	session := s.session
	s.mu.Unlock()

	if session == nil {
		return nil
	}

	return session.Send([]byte{4})
}

func (s *Managed) Resize(size terminal.Size) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.session == nil {
		if size.Width <= 0 || size.Height <= 0 {
			return errors.New("invalid PTY dimensions")
		}
	} else if err := s.session.pty.Resize(size); err != nil {
		return err
	}

	s.size = size

	return nil
}

func (s *Managed) Stop() { s.lifetime.Stop(context.Canceled) }

func (s *Managed) Done() <-chan struct{} { return s.lifetime.Closed() }

func (s *Managed) Wait() (int, error) {
	<-s.lifetime.Closed()

	return s.code, s.err
}

func (s *Managed) Exec(ctx context.Context, command string) ([]byte, error) {
	return s.exec(ctx, command, "")
}

func (s *Managed) SharedExec() (string, func(context.Context, string) ([]byte, error)) {
	if socket := s.controlPath; socket != "" && !strings.EqualFold(socket, "none") {
		return s.path + "\x00" + socket, func(ctx context.Context, command string) ([]byte, error) {
			return s.exec(ctx, command, socket)
		}
	}

	return "", s.Exec
}

func (s *Managed) exec(ctx context.Context, command, socket string) ([]byte, error) {
	if s.lifetime.Err() != nil {
		return nil, os.ErrProcessDone
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(s.lifetime, cancel)()

	args := Arguments{
		"-T", "-n", "-a", "-x", "-o", "BatchMode=yes", "-o", "ControlMaster=no",
		"-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no", "-o", "RemoteCommand=none",
		"-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ControlPersist=no",
	}
	if socket != "" {
		args = append(args, "-S", strings.ReplaceAll(socket, "%", "%%"), "-o", "ProxyCommand=false")
	}

	for i := 0; i < len(s.args)-1 && s.args[i] != "--"; i++ {
		arg := s.args[i]
		for j := 1; j < len(arg); j++ {
			flag := arg[j]

			keep := strings.IndexByte("AaMtXxY", flag) < 0 && (socket == "" || flag != 'J' && flag != 'S')
			if strings.IndexByte(optionsWithOperand, flag) >= 0 {
				if j+1 < len(arg) {
					if keep {
						args = append(args, "-"+arg[j:])
					}
				} else {
					i++
					if keep {
						args = append(args, "-"+arg[j:], s.args[i])
					}
				}

				break
			}

			if keep {
				args = append(args, "-"+arg[j:j+1])
			}
		}
	}

	args = append(args, "--", s.args[len(s.args)-1], command)
	cmd := exec.CommandContext(ctx, s.path, args...) //nolint:gosec // G204: runs plugin commands through the selected OpenSSH client.
	cmd.WaitDelay = time.Second

	var response bytes.Buffer

	var limitErr error

	cmd.Stdout = streamWriter(func(p []byte) (int, error) {
		if len(p) > 1<<20-response.Len() {
			limitErr = errors.New("SSH exec output exceeds 1 MiB")

			cancel()

			return 0, limitErr
		}

		return response.Write(p)
	})

	err := cmd.Run()

	if limitErr != nil {
		return nil, limitErr
	}

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	return response.Bytes(), err
}
