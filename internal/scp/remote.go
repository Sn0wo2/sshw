//go:build !sshw_minimal || sshw_scp

package scp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Sn0wo2/sshw/internal/plugins/login/askpass"

	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/veynu/nodus"

	"github.com/pkg/sftp"
)

type remote struct {
	executable string
	options    []string
	host       string

	sudo       *sudo
	interrupts chan os.Signal
	sftp       []sftp.ClientOption
}

func (r *remote) Exec(ctx *nodus.Context, command string) error {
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

	err = proc.Wait()
	if err != nil {
		output.mu.Lock()
		message := output.buf.String()
		output.mu.Unlock()

		return fmt.Errorf("%w: %s", err, strings.TrimSpace(message))
	}

	return nil
}

func (r *remote) Dial(ctx *nodus.Context) (*sftp.Client, func() error, error) {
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
		_ = stdout.Close()

		return nil, nil, err
	}

	client, err := sftp.NewClientPipe(stdout, proc.stdin, r.sftp...)

	proc.ReleaseCancellation()

	if err != nil {
		_ = proc.stdin.Close()

		return nil, nil, errors.Join(fmt.Errorf("SFTP session: %w", err), proc.Wait())
	}

	return client, func() error {
		_ = client.Close()

		return proc.Wait()
	}, nil
}

type process struct {
	*ssh.Execution
	stdin io.WriteCloser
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

func (r *remote) start(ctx *nodus.Context, cmd *exec.Cmd, errOut io.Writer) (*process, error) {
	execution, err := ssh.Prepare(ctx, cmd)
	if err != nil {
		return nil, err
	}

	var reader, writer *os.File

	if cmd.Stderr = errOut; r.sudo != nil {
		if reader, writer, err = os.Pipe(); err != nil {
			execution.Close()

			return nil, err
		}

		cmd.Stderr = writer
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		execution.Close()

		if reader != nil {
			_ = reader.Close()
			_ = writer.Close()
		}

		return nil, err
	}

	var start func(*exec.Cmd) error
	if r.interrupts != nil {
		start = func(cmd *exec.Cmd) error { return startShielded(cmd, r.interrupts) }
	}

	err = execution.Start(start)

	if writer != nil {
		_ = writer.Close()
	}

	if err != nil {
		if reader != nil {
			_ = reader.Close()
		}

		return nil, err
	}

	proc := &process{Execution: execution, stdin: stdin}
	if r.sudo == nil {
		return proc, nil
	}

	var rest io.Reader

	ready, prefix := []byte(r.sudo.prefix+"ready\n"), []byte(r.sudo.prefix)

	var (
		buf     []byte
		sent    []byte
		attempt int
	)

	chunk := make([]byte, 4096)

	passwordPrompt := regexp.MustCompile(`(?i)password[^\n]*:\s*$`)

handshake:
	for {
		n, rerr := reader.Read(chunk)
		buf = append(buf, chunk[:n]...)

		for {
			if i := bytes.Index(buf, ready); i >= 0 {
				_, _ = errOut.Write(buf[:i])

				if sent != nil {
					r.sudo.mu.Lock()
					clear(r.sudo.cached)
					r.sudo.cached = bytes.Clone(sent)
					r.sudo.mu.Unlock()
				}

				rest = io.MultiReader(bytes.NewReader(bytes.Clone(buf[i+len(ready):])), reader)

				break handshake
			}

			var (
				pstart, pend int
				pok          bool
			)

			if i := bytes.Index(buf, prefix); i >= 0 {
				end := bytes.Index(buf[i:], []byte(": "))

				pstart, pend, pok = i, i+end+2, end >= 0
			} else {
				begin := bytes.LastIndexByte(buf, '\n') + 1

				pstart, pend, pok = begin, len(buf), passwordPrompt.Match(buf[begin:])
			}

			if !pok {
				break
			}

			_, _ = errOut.Write(buf[:pstart])
			prompt := strings.TrimPrefix(string(buf[pstart:pend]), string(prefix))
			buf = buf[pend:]

			clear(sent)

			var (
				secret []byte
				aerr   error
			)

			r.sudo.mu.Lock()
			if attempt == 0 && r.sudo.cached != nil {
				secret = bytes.Clone(r.sudo.cached)
			} else {
				clear(r.sudo.cached)
				r.sudo.cached = nil

				if execution.Prompt != nil {
					execution.Prompt.Feed([]byte(prompt), func(p []byte) error {
						secret = bytes.Clone(bytes.TrimRight(p, "\r\n"))

						return nil
					}, nil)
				}

				if secret == nil {
					secret, aerr = askpass.Console(prompt)
				}
			}
			r.sudo.mu.Unlock()

			if aerr != nil {
				err = fmt.Errorf("sudo: %w", aerr)

				break handshake
			}

			attempt++
			sent = secret

			line := append(bytes.Clone(secret), '\n')
			_, werr := stdin.Write(line)

			clear(line)

			if werr != nil {
				err = fmt.Errorf("sudo: %w", werr)

				break handshake
			}
		}

		if len(buf) > 64<<10 {
			err = errors.New("sudo: unexpected output before the remote side started")

			break
		}

		if rerr != nil {
			message := strings.TrimSpace(string(bytes.ReplaceAll(buf, prefix, nil)))
			if message == "" {
				message = "remote side exited before sudo finished"
			}

			err = fmt.Errorf("sudo: %s", message)

			break
		}
	}

	clear(sent)

	if err != nil {
		_ = cmd.Process.Kill()
		_ = reader.Close()
		_ = proc.Wait()

		return nil, err
	}

	go func() {
		_, _ = io.Copy(errOut, rest)
		_ = reader.Close()
	}()

	return proc, nil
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
