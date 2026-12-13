package scp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sn0wo2/caelum"
	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/scp/transfer"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/internal/utils"
	"github.com/pkg/sftp"
	"golang.org/x/term"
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

//nolint:maintidx // single-use helpers are inlined into this entry point.
func Run(args []string, env Environment, override string) (int, error) {
	o := &options{Options: transfer.Options{Parallel: 1}}

	i := 0
	for ; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			o.native = append(o.native, arg)
			i++

			break
		}

		if strings.HasPrefix(arg, "--") {
			name, value, inline := strings.Cut(arg[2:], "=")
			takes := name == "sudo-user" || name == "chmod" || name == "chown" || name == "validate" ||
				name == "parallel" || name == "retry" || name == "native-retry"

			if inline && !takes && name != "backup" {
				return 1, fmt.Errorf("option --%s does not take a value", name)
			}

			if takes && !inline {
				if i+1 >= len(args) {
					return 1, fmt.Errorf("option --%s requires a value", name)
				}

				i++
				value = args[i]
			}

			o.transfer = o.transfer || name != "sudo" && name != "sudo-user" && name != "help" && name != "native-retry"

			var err error

			switch name {
			case "sudo":
				if o.sudoUser == "" {
					o.sudoUser = "root"
				}
			case "sudo-user":
				if value == "" || strings.HasPrefix(value, "-") {
					return 1, fmt.Errorf("invalid --sudo-user %q", value)
				}

				o.sudoUser = value
			case "mkdir":
				o.Mkdir = true
			case "atomic":
				o.Atomic = true
			case "backup":
				if o.Backup = "~"; inline {
					o.Backup = value
				}

				if o.Backup == "" || strings.ContainsAny(o.Backup, `/\`) {
					return 1, fmt.Errorf("invalid --backup suffix %q", o.Backup)
				}
			case "chmod":
				mode, perr := strconv.ParseUint(value, 8, 32)
				if perr != nil || mode > 0o777 {
					return 1, fmt.Errorf("invalid --chmod %q: use an octal permission mode such as 0644", value)
				}

				perm := fs.FileMode(mode)
				o.Chmod = &perm
			case "chown":
				if user, group, _ := strings.Cut(value, ":"); user == "" && group == "" {
					return 1, fmt.Errorf("invalid --chown %q", value)
				}

				o.Chown = value
			case "validate":
				if strings.TrimSpace(value) == "" {
					return 1, errors.New("--validate requires a command")
				}

				o.Validate = value
			case "checksum":
				o.Checksum = true
			case "resume":
				o.Resume = true
			case "dry-run":
				o.DryRun = true
			case "parallel":
				o.Parallel, err = count("--parallel", value, 1)
			case "retry":
				o.Retry, err = count("--retry", value, 0)
			case "native-retry":
				o.nativeRetry, err = count("--native-retry", value, 0)
			case "help":
				o.help = true
			default:
				return 1, fmt.Errorf("unknown option --%s", name)
			}

			if err != nil {
				return 1, err
			}

			continue
		}

		if !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}

		cluster := []byte{'-'}

		for j := 1; j < len(arg); j++ {
			c := arg[j]
			if !strings.ContainsRune(`cDFiJlPSXo`, rune(c)) {
				if !strings.ContainsRune(`12346ABCOpqRrsTvdft`, rune(c)) {
					return 1, fmt.Errorf("unknown scp option -%c", c)
				}

				cluster = append(cluster, c)

				switch c {
				case '4', '6', 'C', 'v':
					o.sshOptions = append(o.sshOptions, "-"+string(c))
				case 'A':
					o.sshOptions = append(o.sshOptions, "-oForwardAgent=yes")
				case 'B':
					o.sshOptions = append(o.sshOptions, "-oBatchMode=yes")
				case 'q':
					o.Quiet = true
					o.sshOptions = append(o.sshOptions, "-q")
				case 'r':
					o.Recursive = true
				case 'p':
					o.Preserve = true
				case '3', 'O', 'R', 'd', 'f', 't':
					o.unsupported = append(o.unsupported, "-"+string(c))
				}

				continue
			}

			value := arg[j+1:]
			if value == "" {
				if i+1 >= len(args) {
					return 1, fmt.Errorf("scp option -%c requires a value", c)
				}

				i++
				value = args[i]
			}

			if c == 'S' {
				o.program = value
			} else {
				o.native = append(o.native, "-"+string(c), value)
			}

			switch c {
			case 'c', 'F', 'i', 'J', 'o':
				o.sshOptions = append(o.sshOptions, "-"+string(c), value)
			case 'P':
				o.port = value
			case 'D', 'l':
				o.unsupported = append(o.unsupported, "-"+string(c))
			case 'X':
				key, raw, _ := strings.Cut(value, "=")

				n, err := strconv.Atoi(raw)
				if err != nil || n < 1 {
					return 1, fmt.Errorf("invalid -X %q", value)
				}

				switch key {
				case "buffer":
					o.buffer = n
				case "nrequests":
					o.requests = n
				default:
					return 1, fmt.Errorf("unknown -X option %q", key)
				}
			}

			break
		}

		if len(cluster) > 1 {
			o.native = append(o.native, string(cluster))
		}
	}

	o.operands = args[i:]

	if o.help {
		_, err := os.Stdout.WriteString(`Usage: sshw scp [sshw options] [scp options] SOURCE... TARGET

Runs OpenSSH scp with sshw as its SSH program (scp -S), so sshw SSH settings,
login credentials, plugins and OpenSSH connection sharing apply to every copy.
All scp options keep their meaning; -S PROGRAM selects the OpenSSH client that
  sshw runs.

Native SCP mode:
  --native-retry N       Retry OpenSSH scp exit status 1 or 255 up to N times.
                         For one non-recursive local/remote SFTP copy only.
                         Specify explicit file paths, not a local directory
                         or a remote glob. Restarts the whole copy and may
                         overwrite partial output. Cannot be combined with
                         transfer mode.

Remote privileges (scp mode and transfer mode):
  --sudo                 Run the remote side as root through sudo.
  --sudo-user USER       Run the remote side as USER through sudo.
                         Sudo passwords come from prompt plugin rules matching
                         "[sudo] password for USER: " or a console prompt.

Transfer mode (any option below; one remote host, upload or download, SFTP):
  --mkdir                Create missing target directories.
  --atomic               Write to a temporary file and rename it into place.
  --backup[=SUFFIX]      Keep the replaced target as TARGET+SUFFIX (default ~).
  --chmod MODE           Set octal permissions on copied files.
  --chown OWNER[:GROUP]  Set owner and group (names or numeric IDs).
  --validate COMMAND     Check the staged file before committing it; %s is
                         replaced with the quoted staged path (implies staging).
                         Runs remotely for uploads and locally for downloads.
  --checksum             Verify SHA-256 of every copied file.
  --resume               Continue partial transfers.
  --parallel N           Copy N files at the same time (default 1).
  --retry N              Reconnect and retry failed files N times.
  --dry-run              Print the plan without changing anything.
  Supported scp options: -3 -O -R -D -l are rejected; -r -p -q -P -i -F -J -o
  -c -C -4 -6 -A -B -v -X buffer=N,nrequests=N work as in scp.
  Progress is shown on a terminal unless -q is given.` + "\n")

		return 0, err
	}

	var (
		localPath string
		download  bool
	)

	if o.nativeRetry > 0 {
		if o.transfer {
			return 1, errors.New("--native-retry cannot be combined with transfer mode options")
		}

		if len(o.operands) != 2 || o.Recursive {
			return 1, errors.New("--native-retry requires one non-recursive local/remote SFTP copy")
		}

		for _, flag := range o.unsupported {
			if flag != "-l" {
				return 1, fmt.Errorf("--native-retry does not support %s", flag)
			}
		}

		source, err := parseLocation(o.operands[0])
		if err != nil {
			return 1, err
		}

		target, err := parseLocation(o.operands[1])
		if err != nil {
			return 1, err
		}

		if source.remote() == target.remote() {
			return 1, errors.New("--native-retry requires exactly one remote operand")
		}

		local, remote := source, target
		if source.remote() {
			local, remote = target, source
		}

		if local.path == "" || local.path == "-" || strings.HasPrefix(local.path, "-") ||
			remote.path == "" || strings.ContainsAny(remote.path, `*?[\`) {
			return 1, errors.New("--native-retry requires explicit file paths without remote glob patterns")
		}

		localPath, download = local.path, source.remote()
	}

	if o.program != "" {
		var err error

		if override, err = exec.LookPath(o.program); err != nil {
			return 1, err
		}
	}

	if o.transfer {
		if len(o.unsupported) != 0 {
			return 1, fmt.Errorf("scp options %s are not supported with sshw transfer options", strings.Join(o.unsupported, " "))
		}

		if len(o.operands) < 2 {
			return 1, errors.New("transfer mode needs SOURCE... TARGET")
		}

		locations := make([]location, len(o.operands))
		for i, operand := range o.operands {
			l, err := parseLocation(operand)
			if err != nil {
				return 1, err
			}

			if l.remote() {
				switch {
				case l.path == "" || l.path == "~":
					l.path = "."
				case strings.HasPrefix(l.path, "~/"):
					l.path = "./" + l.path[2:]
				case strings.HasPrefix(l.path, "~"):
					return 1, fmt.Errorf("remote path %q: ~user paths are not supported in transfer mode", l.path)
				}
			}

			locations[i] = l
		}

		sources, target := locations[:len(locations)-1], locations[len(locations)-1]

		peer, upload := target, target.remote()
		if !upload {
			peer = sources[0]
		}

		t := &transfer.Transfer{
			Options: o.Options, Upload: upload, Out: os.Stdout, ErrOut: os.Stderr, Target: target.path,
			Live: !o.Quiet && term.IsTerminal(int(os.Stderr.Fd())),
		}

		for _, source := range sources {
			if source.remote() == upload || !upload && source.identity() != peer.identity() {
				return 1, errors.New("transfer mode copies between local paths and a single remote host")
			}

			t.Sources = append(t.Sources, source.path)
		}

		if !peer.remote() {
			return 1, errors.New("transfer mode needs a remote SOURCE or TARGET")
		}

		executable, err := env.SSHPath(peer.host)
		if err != nil {
			return 1, err
		}

		if override != "" {
			executable = override
		}

		auth, cfg, err := env.Load()
		if err != nil {
			return 1, err
		}

		r := &remote{
			executable: cmp.Or(executable, "ssh"), options: slices.Clone(o.sshOptions), host: peer.host,
			quiet: o.Quiet || env.Quiet, auth: auth, cfg: cfg, interrupts: make(chan os.Signal, 2),
		}

		if peer.user != "" {
			r.options = append(r.options, "-l", peer.user)
		}

		if port := cmp.Or(peer.port, o.port); port != "" {
			r.options = append(r.options, "-p", port)
		}

		if o.sudoUser != "" {
			r.sudo = newSudo(o.sudoUser)
		}

		r.sftp = []sftp.ClientOption{sftp.UseConcurrentWrites(!o.Resume)}
		if o.buffer != 0 {
			r.sftp = append(r.sftp, sftp.MaxPacketUnchecked(o.buffer))
		}

		if o.requests != 0 {
			r.sftp = append(r.sftp, sftp.MaxConcurrentRequestsPerFile(o.requests))
		}

		t.Label, t.Exec = peer.host+":", func(ctx context.Context, command string) error {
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

		t.Dial = func(ctx context.Context) (*sftp.Client, func() error, error) {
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

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		signal.Notify(r.interrupts, os.Interrupt)
		defer func() {
			signal.Stop(r.interrupts)
			close(r.interrupts)
		}()

		go func() {
			if _, ok := <-r.interrupts; !ok {
				return
			}

			cancel()

			_ = caelum.Warn("interrupted, cleaning up; interrupt again to exit now")

			if _, ok := <-r.interrupts; ok {
				os.Exit(130)
			}
		}()

		code, err := t.Run(ctx)
		if ctx.Err() != nil {
			return 130, errors.Join(err, ctx.Err())
		}

		return code, err
	}

	self, err := os.Executable()
	if err != nil {
		return 1, err
	}

	client := override
	if client == "" {
		if client, err = env.SSHPath(""); err != nil {
			return 1, err
		}
	}

	executable := "scp"

	if client != "" {
		if sibling, err := exec.LookPath(filepath.Join(filepath.Dir(client), "scp")); err == nil {
			executable = sibling
		}
	}

	spec, err := json.Marshal(Program{SSH: override, Sudo: o.sudoUser, Quiet: env.Quiet})
	if err != nil {
		return 1, err
	}

	args = append(append([]string{"-S", self}, o.native...), o.operands...)
	environ := append(os.Environ(), programEnv+"="+string(spec))

	ctx := context.Background()
	if o.nativeRetry > 0 {
		retryCtx, stop := signal.NotifyContext(ctx, os.Interrupt)
		defer stop()

		ctx = retryCtx
	} else {
		interrupts := make(chan os.Signal, 1)

		signal.Notify(interrupts, os.Interrupt)
		defer signal.Stop(interrupts)
	}

	delay := time.Second

	for remaining := o.nativeRetry; ; remaining-- {
		if ctx.Err() != nil {
			return 130, nil
		}

		if localPath != "" {
			info, err := os.Lstat(localPath)
			switch {
			case err == nil && !info.Mode().IsRegular():
				return 1, errors.New("--native-retry requires a regular local file or a new local destination file")
			case err != nil && (!download || !errors.Is(err, os.ErrNotExist)):
				return 1, err
			}
		}

		cmd := exec.CommandContext(ctx, executable, args...) //nolint:gosec // G204: runs OpenSSH scp with user-selected arguments.

		cmd.Env = environ
		if o.nativeRetry > 0 && os.PathSeparator == '/' {
			cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
			cmd.WaitDelay = 2 * time.Second
		}

		code, err := ssh.RunNative(cmd)

		if ctx.Err() != nil {
			return 130, nil
		}

		if err != nil || remaining == 0 || code != 1 && code != 255 {
			return code, err
		}

		if !o.Quiet && !env.Quiet {
			_, _ = fmt.Fprintf(os.Stderr, "sshw scp: exited with status %d; restarting copy in %s (%d retries remaining)\n", code, delay, remaining)
		}

		select {
		case <-ctx.Done():
			return 130, nil
		case <-time.After(delay):
		}

		delay = min(2*delay, 8*time.Second)
	}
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

	executable = cmp.Or(executable, "ssh")
	quiet := p.Quiet || env.Quiet

	if p.Sudo == "" {
		cmd := exec.Command(executable, args...) //nolint:gosec // G204: runs the selected OpenSSH client for scp.

		execution, err := ssh.Prepare(context.Background(), cmd, quiet, auth, cfg)
		if err != nil {
			return 1, err
		}

		return execution.Run(false)
	}

	r := &remote{quiet: quiet, auth: auth, cfg: cfg, sudo: newSudo(p.Sudo)}

	opts, script := slices.Clone(args[:index]), strings.Join(args[index+1:], " ")
	if i := slices.Index(opts, "-s"); i >= 0 {
		opts = slices.Delete(opts, i, i+1)
		script = sftpServerScript
	}

	cmd := exec.Command(executable, append(opts, args[index], r.sudo.command(script))...) //nolint:gosec // G204: runs the selected OpenSSH client for scp.
	cmd.Stdout = os.Stdout

	proc, err := r.start(context.Background(), cmd, os.Stderr)
	if err != nil {
		return 1, err
	}

	go func() {
		_, _ = io.Copy(proc.stdin, os.Stdin)
		_ = proc.stdin.Close()
	}()

	return utils.ExitCode(proc.Wait())
}
