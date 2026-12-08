package scp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/internal/utils"

	"github.com/pkg/sftp"
)

const programEnv = "SSHW_INTERNAL_SCP"

type Environment struct {
	SSHPath func(host string) (string, error)
	Load    func() (plugin.Authentication, config.Config, error)
	Quiet   bool
}

type Program struct {
	SSH   string `json:"ssh,omitempty"`
	Sudo  string `json:"sudo,omitempty"`
	Quiet bool   `json:"quiet,omitempty"`
}

type remote struct {
	executable string
	options    []string
	host       string
	quiet      bool
	auth       plugin.Authentication
	cfg        config.Config
	sudo       *sudo
	interrupts chan os.Signal
	sftp       []sftp.ClientOption
}

type process struct {
	stdin   io.WriteCloser
	wait    func() error
	release func() bool
}

func LoadProgram() (*Program, error) {
	spec, ok := os.LookupEnv(programEnv)
	if !ok {
		return nil, nil //nolint:nilnil // no scp program request is pending.
	}

	_ = os.Unsetenv(programEnv)

	p := &Program{}
	if err := json.Unmarshal([]byte(spec), p); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", programEnv, err)
	}

	return p, nil
}

func (p *Program) Run(args []string, env Environment) (int, error) {
	host, index := ssh.Arguments(args).Destination()
	if host == "" {
		return 1, fmt.Errorf("unexpected scp SSH arguments %q", args)
	}

	executable, err := env.SSHPath(host)
	if err != nil {
		return 1, err
	}

	auth, cfg, err := env.Load()
	if err != nil {
		return 1, err
	}

	r := &remote{executable: cmp.Or(executable, "ssh"), host: host, quiet: p.Quiet || env.Quiet, auth: auth, cfg: cfg}

	if p.Sudo == "" {
		cmd := exec.Command(r.executable, args...) //nolint:gosec // G204: runs the selected OpenSSH client for scp.

		_, stop, err := ssh.Configure(context.Background(), cmd, r.quiet, r.auth, r.cfg)
		if err != nil {
			return 1, err
		}

		defer stop()

		return ssh.RunNative(cmd)
	}

	r.sudo = newSudo(p.Sudo)

	cmd := exec.Command(r.executable, sudoArgs(args, index, r.sudo)...) //nolint:gosec // G204: runs the selected OpenSSH client for scp.
	cmd.Stdout = os.Stdout

	proc, err := r.start(context.Background(), cmd, os.Stderr)
	if err != nil {
		return 1, err
	}

	go func() {
		_, _ = io.Copy(proc.stdin, os.Stdin)
		_ = proc.stdin.Close()
	}()

	return utils.ExitCode(proc.wait())
}

func sudoArgs(args []string, index int, s *sudo) []string {
	options, script := slices.Clone(args[:index]), strings.Join(args[index+1:], " ")
	if i := slices.Index(options, "-s"); i >= 0 {
		options = slices.Delete(options, i, i+1)
		script = sftpServerScript
	}

	return append(options, args[index], s.command(script))
}

func (r *remote) command(subsystem bool, remoteCommand string) *exec.Cmd {
	args := slices.Concat([]string{
		"-x", "-oPermitLocalCommand=no", "-oClearAllForwardings=yes",
		"-oRemoteCommand=none", "-oRequestTTY=no", "-oControlMaster=no",
	}, r.options)
	if subsystem {
		args = append(args, "-s")
	}

	return exec.Command(r.executable, append(args, "--", r.host, remoteCommand)...) //nolint:gosec // G204: runs the selected OpenSSH client.
}

func (r *remote) start(ctx context.Context, cmd *exec.Cmd, errOut io.Writer) (*process, error) {
	rules, stop, err := ssh.Configure(ctx, cmd, r.quiet, r.auth, r.cfg)
	if err != nil {
		return nil, err
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		stop()

		return nil, err
	}

	var reader, writer *os.File

	if cmd.Stderr = errOut; r.sudo != nil {
		if reader, writer, err = os.Pipe(); err != nil {
			stop()

			return nil, err
		}

		cmd.Stderr = writer
	}

	err = r.launch(cmd)

	if writer != nil {
		_ = writer.Close()
	}

	if err != nil {
		if reader != nil {
			_ = reader.Close()
		}

		stop()

		return nil, err
	}

	proc := &process{stdin: stdin, release: context.AfterFunc(ctx, func() { _ = cmd.Process.Kill() })}
	proc.wait = func() error {
		defer stop()

		return cmd.Wait()
	}

	if r.sudo == nil {
		return proc, nil
	}

	rest, err := r.sudo.handshake(reader, stdin, errOut, rules)
	if err != nil {
		proc.release()

		_ = cmd.Process.Kill()
		_ = reader.Close()
		_ = proc.wait()

		return nil, err
	}

	go func() {
		_, _ = io.Copy(errOut, rest)
		_ = reader.Close()
	}()

	return proc, nil
}

func (r *remote) launch(cmd *exec.Cmd) error {
	if r.interrupts == nil {
		return cmd.Start()
	}

	return startShielded(cmd, r.interrupts)
}

func (r *remote) dial(ctx context.Context) (*sftp.Client, func() error, error) {
	cmd := r.command(true, "sftp")
	if r.sudo != nil {
		cmd = r.command(false, r.sudo.command(sftpServerScript))
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}

	proc, err := r.start(ctx, cmd, os.Stderr)
	if err != nil {
		return nil, nil, err
	}

	client, err := sftp.NewClientPipe(stdout, proc.stdin, r.sftp...)

	proc.release()

	if err != nil {
		_ = proc.stdin.Close()

		return nil, nil, errors.Join(fmt.Errorf("SFTP session: %w", err), proc.wait())
	}

	return client, func() error {
		_ = client.Close()

		return proc.wait()
	}, nil
}

func (r *remote) run(ctx context.Context, command string) error {
	if r.sudo != nil {
		command = r.sudo.command(command)
	}

	var output lockedBuffer

	cmd := r.command(false, command)
	cmd.Stdout = &output

	proc, err := r.start(ctx, cmd, &output)
	if err != nil {
		return err
	}

	_ = proc.stdin.Close()

	err = proc.wait()

	proc.release()

	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(output.String()))
	}

	return nil
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.buf.Len() > 64<<10 {
		return len(p), nil
	}

	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}
