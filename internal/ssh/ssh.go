package ssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/terminal"
	"github.com/Sn0wo2/sshw/internal/utils"

	"github.com/Sn0wo2/caelum"
	"golang.org/x/term"
)

type Arguments []string

const optionsWithOperand = "BbcDEeFIiJLlmOoPpQRSWw"

type Reconnect string

const (
	ReconnectFresh Reconnect = "fresh"
	ReconnectTmux  Reconnect = "tmux"
)

func (args Arguments) Shell(ctx context.Context, executable string, mode Reconnect) (Arguments, string, error) {
	incompatible := func(reason string) (Arguments, string, error) {
		if mode == "" {
			return nil, "", nil
		}

		return nil, "", fmt.Errorf("--reconnect %s", reason)
	}

	host, index := args.Destination()
	if host == "" || index != len(args)-1 || !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return incompatible("requires an interactive SSH shell with no remote command")
	}

	for i := 0; i < index; i++ {
		arg := args[i]
		if arg == "--" {
			break
		}

		if len(arg) < 2 || arg[0] != '-' {
			return incompatible("requires OpenSSH options followed by a destination")
		}

		for j := 1; j < len(arg); j++ {
			flag := arg[j]
			if strings.IndexByte("46AaBCbcDeFgIiJKkLlMmoPpRqStvXxY", flag) < 0 {
				return incompatible(fmt.Sprintf("is incompatible with -%c", flag))
			}

			if strings.IndexByte(optionsWithOperand, flag) >= 0 {
				if j == len(arg)-1 {
					i++
				}

				break
			}
		}
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	query := exec.CommandContext(ctx, executable, append([]string{"-G"}, args...)...) //nolint:gosec // G204: queries the selected OpenSSH client.
	query.WaitDelay = time.Second

	output, err := query.Output()
	if err != nil {
		if mode == "" {
			return nil, "", nil
		}

		if failure, ok := errors.AsType[*exec.ExitError](err); ok && len(failure.Stderr) != 0 {
			return nil, "", fmt.Errorf("--reconnect could not resolve OpenSSH configuration: %w: %s", err, strings.TrimSpace(string(failure.Stderr)))
		}

		return nil, "", fmt.Errorf("--reconnect could not resolve OpenSSH configuration: %w", err)
	}

	options := make(map[string]string)

	for line := range strings.SplitSeq(string(output), "\n") {
		key, value, _ := strings.Cut(strings.TrimSuffix(line, "\r"), " ")
		options[key] = value
	}

	for _, option := range [...]struct{ key, value string }{
		{"requesttty", "no"},
		{"requesttty", "false"},
		{"sessiontype", "none"},
		{"sessiontype", "subsystem"},
		{"stdinnull", "yes"},
		{"forkafterauthentication", "yes"},
	} {
		if strings.EqualFold(options[option.key], option.value) {
			return incompatible(fmt.Sprintf("is incompatible with OpenSSH %s=%s", option.key, option.value))
		}
	}

	for _, key := range [...]string{"remotecommand", "localcommand"} {
		if value := options[key]; value != "" && !strings.EqualFold(value, "none") &&
			(key == "remotecommand" || options["permitlocalcommand"] == "yes") {
			return incompatible("is incompatible with OpenSSH " + key)
		}
	}

	result := Arguments{"-tt", "-e", "none"}

	if mode != "" {
		switch strings.ToLower(options["loglevel"]) {
		case "quiet", "fatal", "error":
			return incompatible("is incompatible with OpenSSH loglevel=" + options["loglevel"])
		}

		if options["serveraliveinterval"] == "" || options["serveraliveinterval"] == "0" {
			result = append(result, "-o", "ServerAliveInterval=15")
		}

		if options["serveralivecountmax"] == "" || options["serveralivecountmax"] == "0" {
			result = append(result, "-o", "ServerAliveCountMax=3")
		}

		if value := options["connecttimeout"]; value == "" || value == "none" || value == "0" {
			result = append(result, "-o", "ConnectTimeout=10")
		}
	}

	result = append(result, args...)

	if mode == ReconnectTmux {
		name := "sshw-" + rand.Text()
		result = append(result, `if ! command -v tmux >/dev/null 2>&1; then printf '%s\n' 'sshw: --reconnect=tmux requires tmux on the remote host' >&2; exit 127; fi; exec tmux new-session -A -s '`+name+`'`)
	}

	return result, options["controlpath"], nil
}

func (args Arguments) Run(executable string, quiet bool, auth plugin.Authentication, cfg config.Config) (int, error) {
	cmd := exec.Command(executable, args...) //nolint:gosec // G204: runs the selected OpenSSH client.

	execution, err := Prepare(context.Background(), cmd, quiet, auth, cfg)
	if err != nil {
		return 1, err
	}

	return execution.Run(true)
}

func (args Arguments) Destination() (string, int) {
	return args.destination(true)
}

func (args Arguments) ExecutableDestination() string {
	host, _ := args.destination(false)

	return host
}

func (args Arguments) destination(skipNative bool) (string, int) {
	host, index := "", len(args)

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if host == "" && i+1 < len(args) {
				host, index = args[i+1], i+1
			}

			break
		}

		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for j := 1; j < len(arg); j++ {
				if strings.ContainsRune("QV", rune(arg[j])) || skipNative && strings.ContainsRune("GO", rune(arg[j])) {
					return "", len(args)
				}

				if strings.IndexByte(optionsWithOperand, arg[j]) >= 0 {
					if j == len(arg)-1 {
						i++
					}

					break
				}
			}

			continue
		}

		if host != "" {
			break
		}

		host, index = arg, i
	}

	if !strings.HasPrefix(host, "ssh://") {
		return host[strings.LastIndexByte(host, '@')+1:], index
	}

	if uri, err := url.Parse(host); err == nil && uri.Hostname() != "" {
		return uri.Hostname(), index
	}

	return "", len(args)
}

type Execution struct {
	Prompt  plugin.PromptSession
	cmd     *exec.Cmd
	ctx     context.Context
	cleanup func()
	release func() bool
}

func Prepare(ctx context.Context, cmd *exec.Cmd, quiet bool, auth plugin.Authentication, cfg config.Config) (*Execution, error) {
	args := Arguments(cmd.Args[1:])
	host, _ := args.Destination()

	rules, err := auth.ForHost(host, quiet, cfg)
	if err != nil {
		return nil, err
	}

	execution := &Execution{Prompt: rules.Prompt, cmd: cmd, ctx: ctx}

	if host != "" && auth.Login != nil && (len(cfg.Plugins["login"]) != 0 || slices.ContainsFunc(cfg.Hosts, func(host config.Host) bool {
		return len(host.Plugins["login"]) != 0
	})) {
		endpoints, err := loginEndpoints(ctx, cmd, args, host)
		if err != nil {
			if !quiet {
				_ = caelum.Warn("Automatic login skipped: could not resolve OpenSSH configuration", caelum.Err(err))
			}

			return execution, nil
		}

		if len(endpoints) > 1 {
			counts := make(map[string]int, len(endpoints))
			unsafe := false

			for _, endpoint := range endpoints {
				counts[endpoint.passwordPrompt]++
				unsafe = unsafe || endpoint.keyboardInteractive
			}

			if unsafe {
				if !quiet {
					_ = caelum.Warn("ProxyJump automatic login skipped: keyboard-interactive prompts cannot be attributed to a host")
				}

				return execution, nil
			}

			for i, endpoint := range endpoints {
				if endpoint.passwordPrompt == "" || counts[endpoint.passwordPrompt] != 1 {
					if i == 0 {
						rules.DisableLogin()
					}

					continue
				}

				scoped := rules
				if i != 0 {
					scoped, err = (plugin.Authentication{Login: auth.Login, Credentials: auth.Credentials}).ForHost(endpoint.host, quiet, cfg)
					if err != nil {
						return nil, err
					}
				}

				rules.CollectLogin(endpoint.passwordPrompt, scoped)
			}
		}
	}

	execution.cleanup, err = rules.ConfigureAskpass(cmd)
	if err != nil {
		return nil, err
	}

	return execution, nil
}

func (e *Execution) Run(interactive bool) (int, error) {
	if interactive && e.Prompt != nil {
		defer e.Close()

		if term.IsTerminal(int(os.Stdin.Fd())) {
			restore, err := terminal.Raw()
			if err != nil {
				return 1, err
			}
			defer restore()

			size := terminal.CurrentSize()

			s, err := startTerminal(e.cmd, size, e.Prompt, os.Stdout, term.IsTerminal(int(os.Stdout.Fd())))
			if err != nil {
				return 1, err
			}

			defer func() { _ = s.pty.Close() }()
			defer terminal.WatchSize(size, func(size terminal.Size) { _ = s.pty.Resize(size) })()

			if s.notice != nil {
				defer func() { _ = s.notice.Clear() }()
			}

			go func() { _, _ = io.Copy(s, os.Stdin) }()

			return s.drain(nil)
		}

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

		observe := func(out io.Writer) streamWriter {
			return func(p []byte) (int, error) {
				if _, err := out.Write(p); err != nil {
					ioErrors <- err

					_ = e.cmd.Process.Kill()

					return 0, err
				}

				mu.Lock()
				defer mu.Unlock()

				if !inputClosed.Load() {
					e.Prompt.Feed(p, func(secret []byte) error {
						if len(responses) == cap(responses) {
							return errors.New("SSH credential response queue is full")
						}

						response := bytes.Clone(secret)

						response[len(response)-1] = '\n'
						responses <- response

						return nil
					}, nil)
				}

				return len(p), nil
			}
		}

		output := diagnosticOutput{out: os.Stderr}
		e.cmd.Stdin, e.cmd.Stdout, e.cmd.Stderr = reader, observe(os.Stdout), observe(&output)
		e.cmd.WaitDelay = time.Second

		if err := e.Start(nil); err != nil {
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

					_ = e.cmd.Process.Kill()

					return
				}
			}
		}()

		code, err := utils.ExitCode(e.Wait())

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

	e.cmd.Stdin, e.cmd.Stdout, e.cmd.Stderr = os.Stdin, os.Stdout, os.Stderr

	var output diagnosticOutput
	if runtime.GOOS == "windows" {
		output.out = os.Stderr
		e.cmd.Stderr = &output
	}

	err := e.Start(nil)
	if err == nil {
		err = e.Wait()
	}

	code, err := utils.ExitCode(err)
	if runtime.GOOS == "windows" {
		err = errors.Join(err, output.flush())
	}

	return code, err
}

func (e *Execution) Start(start func(*exec.Cmd) error) error {
	var err error
	if start == nil {
		err = e.cmd.Start()
	} else {
		err = start(e.cmd)
	}

	if err != nil {
		e.Close()

		return err
	}

	if e.ctx != nil && e.ctx.Done() != nil {
		e.release = context.AfterFunc(e.ctx, func() { _ = e.cmd.Process.Kill() })
	}

	return nil
}

func (e *Execution) ReleaseCancellation() {
	if e.release != nil {
		e.release()
		e.release = nil
	}
}

func (e *Execution) Wait() error {
	defer e.Close()

	return e.cmd.Wait()
}

func (e *Execution) Close() {
	e.ReleaseCancellation()

	if e.cleanup != nil {
		e.cleanup()
		e.cleanup = nil
	}
}

func RunNative(cmd *exec.Cmd) (int, error) {
	return (&Execution{cmd: cmd}).Run(false)
}
