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

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/terminal"
)

type Managed struct {
	mu          sync.Mutex
	session     *terminalSession
	size        terminal.Size
	reconnect   bool
	stop        context.CancelFunc
	stdoutMu    sync.Mutex
	subscribers map[*Subscription]struct{}
	args        Arguments
	controlPath string
	path        string
	lifetime    context.Context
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

func (args Arguments) Start(ctx context.Context, executable string, size terminal.Size, stdout io.Writer, ready <-chan struct{}, quiet bool, auth plugin.Authentication, cfg config.Config, reconnect Reconnect, shell Arguments, controlPath string) (*Managed, error) {
	ctx, stop := context.WithCancel(ctx)
	spawn := func(size terminal.Size) (*terminalSession, *Execution, error) {
		cmd := exec.Command(executable, shell...) //nolint:gosec // G204: runs the selected OpenSSH client.

		execution, err := Prepare(ctx, cmd, quiet, auth, cfg)
		if err != nil {
			return nil, nil, err
		}

		if err := ctx.Err(); err != nil {
			execution.Close()

			return nil, nil, err
		}

		session, err := startTerminal(cmd, size, execution.Prompt, stdout, true)
		if err != nil {
			execution.Close()
		}

		return session, execution, err
	}

	session, execution, err := spawn(size)
	if err != nil {
		stop()

		return nil, err
	}

	lifetime, cancel := context.WithCancel(context.Background())
	s := &Managed{
		session: session, subscribers: make(map[*Subscription]struct{}),
		args: args, controlPath: controlPath, path: execution.cmd.Path, lifetime: lifetime,
		size: size, reconnect: reconnect != "", stop: stop,
	}

	go func() {
		select {
		case <-ready:
		case <-ctx.Done():
		}

		publish := func(p []byte) {
			s.stdoutMu.Lock()
			defer s.stdoutMu.Unlock()

			for sub := range s.subscribers {
				if len(sub.chunks) == cap(sub.chunks) {
					sub.lagged.Store(true)
					delete(s.subscribers, sub)
					close(sub.chunks)

					continue
				}

				sub.chunks <- bytes.Clone(p)
			}
		}

		const retries = 4

		for attempt := 0; ; attempt++ {
			var tail []byte

			stopWhenCanceled := context.AfterFunc(ctx, func() { _ = session.pty.Stop() })

			s.code, s.err = session.drain(func(p []byte) {
				if reconnect != "" {
					const limit = 8192

					chunk := p[len(p)-min(len(p), limit):]
					if excess := len(tail) + len(chunk) - limit; excess > 0 {
						tail = tail[:copy(tail, tail[excess:])]
					}

					tail = append(tail, chunk...)
				}

				publish(p)
			})

			stopWhenCanceled()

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
			publish(message)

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

		stop()
		s.stdoutMu.Lock()
		for sub := range s.subscribers {
			close(sub.chunks)
		}

		s.subscribers = nil
		s.stdoutMu.Unlock()
		cancel()
	}()

	return s, nil
}

func (s *Managed) Stdin() io.WriteCloser { return s }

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
		return s.Stop()
	}
	s.mu.Lock()
	session := s.session
	s.mu.Unlock()

	if session == nil {
		return nil
	}

	return session.Send([]byte{4})
}

func (s *Managed) SubscribeStdout() *Subscription {
	s.stdoutMu.Lock()
	defer s.stdoutMu.Unlock()

	sub := &Subscription{source: s, chunks: make(chan []byte, 32)}
	if s.subscribers == nil {
		close(sub.chunks)
	} else {
		s.subscribers[sub] = struct{}{}
	}

	return sub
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

func (s *Managed) Stop() error {
	s.stop()
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.session == nil {
		return nil
	}

	return s.session.pty.Stop()
}

func (s *Managed) Done() <-chan struct{} { return s.lifetime.Done() }

func (s *Managed) Wait() (int, error) {
	<-s.lifetime.Done()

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
