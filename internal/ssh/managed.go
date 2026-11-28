package ssh

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/expect"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/pkg/sshconfig"
	"github.com/Sn0wo2/sshw/pkg/terminal"
	"github.com/Sn0wo2/sshw/pkg/utils"

	"golang.org/x/term"
)

const maxExecOutput = 1 << 20

type managed struct {
	input          io.WriteCloser
	stdout, stderr output
	pty            *terminal.Terminal
	mu             sync.Mutex
	size           terminal.Size
	initialSize    terminal.Size
	events         map[chan plugin.Event]struct{}
	host           plugin.Host
	path           string
	background     []string
	done           chan struct{}
	exit           plugin.Exit
}

var _ plugin.Session = (*managed)(nil)

func (args Arguments) Start(size terminal.Size, stdout, stderr io.Writer, quiet bool, auth plugin.Authentication, cfg config.Config) (plugin.Session, error) {
	if _, ok := args.target(); !ok || strings.HasPrefix(args[0], "-") {
		return nil, errors.New("managed SSH requires a single destination without command-line options")
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	usePTY := size != (terminal.Size{})
	flag := "-T"
	if usePTY {
		flag = "-tt"
	}
	cmd := exec.Command("ssh", flag, "--", args[0])
	rules, cleanup, err := args.configure(cmd, quiet, auth, cfg)
	if err != nil {
		return nil, err
	}
	started := false
	defer func() {
		if !started {
			cleanup()
		}
	}()
	resolved, err := sshconfig.Resolve(cmd)
	if err != nil {
		return nil, err
	}
	background := []string{
		"-T", "-n", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "ControlMaster=no", "-o", "ClearAllForwardings=yes",
		"-o", "PermitLocalCommand=no", "-o", "RemoteCommand=none",
	}
	if rules.RequiresFreshConnection() {
		background = append(background, "-o", "ControlPath=none")
	}
	s := &managed{
		size: size, initialSize: size, host: plugin.Host{Destination: args[0], Hostname: resolved.Hostname},
		path: cmd.Path, background: append(background, "--", args[0]), done: make(chan struct{}),
	}
	if usePTY {
		if err := s.startPTY(cmd, size, stdout, rules, cleanup); err != nil {
			return nil, err
		}
	} else if err := s.startPipe(cmd, stdout, stderr, rules, cleanup); err != nil {
		return nil, err
	}
	started = true
	return s, nil
}

func (s *managed) startPTY(cmd *exec.Cmd, size terminal.Size, stdout io.Writer, rules expect.Expect, cleanup func()) error {
	if !size.Valid() {
		return errors.New("invalid SSH terminal size")
	}
	t, err := terminal.Start(cmd, size)
	if err != nil {
		return err
	}
	s.pty = t
	input := &sessionInput{Input: terminal.Input{Writer: t}, filter: rules.Input}
	s.input = input
	var hint func(string) bool
	if term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) {
		notice := &terminal.Notice{Output: stdout}
		stdout, hint = notice, notice.Show
		input.notice = notice
	}
	out, flush := diagnosticOutput(stdout)
	writer := sink{primary: out, output: &s.stdout, observe: func(p []byte) {
		rules.Feed(p, input.Send, hint)
	}}
	go func() {
		code, err := t.Drain(writer.write, drainTimeout)
		_ = t.Close()
		if input.notice != nil {
			_ = input.notice.Clear()
		}
		cleanup()
		s.finish(code, errors.Join(err, flush()))
	}()
	return nil
}

func (s *managed) startPipe(cmd *exec.Cmd, stdout, stderr io.Writer, rules expect.Expect, cleanup func()) error {
	if rules.HasRemoteRules() {
		return errors.New("managed SSH with remote prompt rules requires a PTY")
	}
	input, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	s.input = input
	cmd.Stdout = sink{primary: stdout, output: &s.stdout}
	diagnostic, flush := diagnosticOutput(sink{primary: stderr, output: &s.stderr})
	cmd.Stderr = diagnostic
	if err := cmd.Start(); err != nil {
		_ = input.Close()
		return err
	}
	go func() {
		code, err := utils.ExitCode(cmd.Wait())
		cleanup()
		s.finish(code, errors.Join(err, flush()))
	}()
	return nil
}

type sink struct {
	primary io.Writer
	output  *output
	observe func([]byte)
}

func (s sink) Write(p []byte) (int, error) {
	if err := s.write(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s sink) write(p []byte) error {
	n, err := s.primary.Write(p)
	if err != nil {
		return err
	}
	if n != len(p) {
		return io.ErrShortWrite
	}
	if s.observe != nil {
		s.observe(p)
	}
	s.output.Write(p)
	return nil
}

type sessionInput struct {
	terminal.Input
	filter func([]byte, func([]byte) error) error
	notice *terminal.Notice
}

func (s *sessionInput) Write(p []byte) (int, error) {
	if s.notice != nil {
		_ = s.notice.Clear()
	}
	if err := s.filter(p, s.Send); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *sessionInput) Close() error { return s.Send([]byte{4}) }

func (s *managed) finish(code int, err error) {
	s.stdout.Close()
	s.stderr.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.exit = plugin.Exit{Code: code, Err: err}
	s.publish(plugin.Exited)
	close(s.done)
}

func (s *managed) Events() (<-chan plugin.Event, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch := make(chan plugin.Event, 3)
	ch <- plugin.Event{Kind: plugin.Started, Size: s.initialSize}
	select {
	case <-s.done:
		ch <- plugin.Event{Kind: plugin.Exited, Size: s.size, Exit: s.exit}
		close(ch)
	default:
		if s.size != s.initialSize {
			ch <- plugin.Event{Kind: plugin.Resized, Size: s.size}
		}
		if s.events == nil {
			s.events = make(map[chan plugin.Event]struct{})
		}
		s.events[ch] = struct{}{}
	}
	return ch, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.events[ch]; ok {
			delete(s.events, ch)
			close(ch)
		}
	}
}

func (s *managed) publish(kind plugin.EventKind) {
	for ch := range s.events {
		if kind == plugin.Exited || len(ch) < cap(ch)-1 {
			ch <- plugin.Event{Kind: kind, Size: s.size, Exit: s.exit}
		}
		if kind == plugin.Exited {
			close(ch)
		}
	}
	if kind == plugin.Exited {
		clear(s.events)
	}
}

func (s *managed) Stdin() io.WriteCloser          { return s.input }
func (s *managed) SubscribeStdout() plugin.Output { return s.stdout.Subscribe() }
func (s *managed) SubscribeStderr() (plugin.Output, error) {
	if s.pty != nil {
		return nil, errors.New("PTY stderr is combined with stdout")
	}
	return s.stderr.Subscribe(), nil
}

func (s *managed) Resize(size terminal.Size) error {
	if s.pty == nil {
		return errors.New("SSH session has no PTY")
	}
	if !size.Valid() {
		return errors.New("invalid SSH terminal size")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
		return os.ErrProcessDone
	default:
	}
	if s.size == size {
		return nil
	}
	if err := s.pty.Resize(size.Width, size.Height); err != nil {
		return err
	}
	s.size = size
	s.publish(plugin.Resized)
	return nil
}

func (s *managed) Size() (terminal.Size, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pty == nil {
		return terminal.Size{}, errors.New("SSH session has no PTY")
	}
	return s.size, nil
}

func (s *managed) Host() plugin.Host     { return s.host }
func (s *managed) Done() <-chan struct{} { return s.done }
func (s *managed) Wait() plugin.Exit     { <-s.done; return s.exit }

func (s *managed) Exec(ctx context.Context, command string) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	select {
	case <-s.done:
		return nil, os.ErrProcessDone
	default:
	}
	if command == "" {
		return nil, errors.New("SSH exec command cannot be empty")
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-s.done:
			cancel()
		case <-stop:
		}
	}()
	cmd := exec.CommandContext(ctx, s.path, slices.Concat(s.background, []string{command})...)
	cmd.WaitDelay = time.Second
	var response execOutput
	cmd.Stdout = &response
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return response.Bytes(), err
}

type execOutput struct{ bytes.Buffer }

func (o *execOutput) Write(p []byte) (int, error) {
	if len(p) > maxExecOutput-o.Len() {
		return 0, errors.New("SSH exec output exceeds 1 MiB")
	}
	return o.Buffer.Write(p)
}
