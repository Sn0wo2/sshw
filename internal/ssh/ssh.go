package ssh

import (
	"errors"
	"os"
	"os/exec"
	"strings"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/expect"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/pkg/utils"

	"golang.org/x/term"
)

type Arguments []string

func (args Arguments) Explain(auth plugin.Authentication, cfg config.Config) (expect.Explanation, error) {
	host, ok := args.target()
	if !ok {
		return expect.Explanation{}, errors.New("config explain requires OpenSSH options followed by one destination")
	}
	rules, err := expect.Load(host, true, auth, cfg)
	if err != nil {
		return expect.Explanation{}, err
	}
	return rules.Explain(), nil
}

type execution struct {
	cmd   *exec.Cmd
	rules expect.Expect
}

func (args Arguments) Run(quiet bool, auth plugin.Authentication, cfg config.Config) (int, error) {
	cmd := exec.Command("ssh", args...)
	rules, stopAskpass, err := args.configure(cmd, quiet, auth, cfg)
	if err != nil {
		return 1, err
	}
	defer stopAskpass()
	if !rules.HasRemoteRules() {
		return runNative(cmd)
	}
	run := execution{cmd: cmd, rules: rules}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return run.terminal()
	}
	return run.redirected()
}

func (args Arguments) Native() (int, error) {
	return runNative(exec.Command("ssh", args...))
}

func runNative(cmd *exec.Cmd) (int, error) {
	stderr, flush := diagnosticOutput(os.Stderr)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, stderr
	code, err := utils.ExitCode(cmd.Run())
	return code, errors.Join(err, flush())
}

func (args Arguments) NativeOnly() bool {
	host, _ := args.Destination()
	return host == ""
}

// PrepareSession builds a persistent session ssh command with a requested
// remote TTY. An empty command requests the remote shell itself, so
// RemoteCommand, ForceCommand and non-POSIX hosts behave like plain ssh.
func (args Arguments) PrepareSession(dir string, quiet bool, command string, auth plugin.Authentication, cfg config.Config) (*exec.Cmd, expect.Expect, func(), error) {
	if _, ok := args.target(); !ok {
		return nil, expect.Expect{}, nil, errors.New("session requires OpenSSH options followed by exactly one destination")
	}
	argv := append([]string{"-tt"}, args...)
	if command != "" {
		argv = append(argv, command)
	}
	cmd := exec.Command("ssh", argv...)
	cmd.Dir = dir
	rules, stopAskpass, err := args.configure(cmd, quiet, auth, cfg)
	if err != nil {
		return nil, expect.Expect{}, nil, err
	}
	return cmd, rules, stopAskpass, nil
}

func (args Arguments) configure(cmd *exec.Cmd, quiet bool, auth plugin.Authentication, cfg config.Config) (expect.Expect, func(), error) {
	host, _ := args.Destination()
	rules, err := expect.Load(host, quiet, auth, cfg)
	if err != nil {
		return expect.Expect{}, nil, err
	}
	stopAskpass, err := rules.ConfigureAskpass(cmd)
	if err != nil {
		return expect.Expect{}, nil, err
	}
	return rules, stopAskpass, nil
}

func (args Arguments) target() (string, bool) {
	host, index := args.Destination()
	return host, host != "" && index == len(args)-1
}

func (args Arguments) Destination() (string, int) {
	host, index := "", len(args)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if host == "" && i+1 < len(args) {
				host, index = args[i+1], i+1
			}
			break
		} else if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for j := 1; j < len(arg); j++ {
				if strings.ContainsRune("GOQV", rune(arg[j])) {
					return "", len(args)
				}
				if strings.ContainsRune("BbcDEeFIiJLlmOoPpQRSWw", rune(arg[j])) {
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
		host = host[strings.LastIndexByte(host, '@')+1:]
	}
	return host, index
}
