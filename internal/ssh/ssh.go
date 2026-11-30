package ssh

import (
	"errors"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/expect"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/utils"

	"golang.org/x/term"
)

type Arguments []string

func (args Arguments) Run(executable string, quiet bool, auth plugin.Authentication, cfg config.Config) (int, error) {
	cmd := exec.Command(executable, args...) //nolint:gosec // G204: runs the selected OpenSSH client.

	rules, stop, err := args.configure(cmd, quiet, auth, cfg)
	if err != nil {
		return 1, err
	}

	defer stop()

	switch {
	case !rules.HasRemoteRules():
		return runNative(cmd)
	case term.IsTerminal(int(os.Stdin.Fd())):
		return runTerminal(cmd, rules)
	default:
		return runRedirected(cmd, rules)
	}
}

func (args Arguments) Native(executable string) (int, error) {
	return runNative(exec.Command(executable, args...)) //nolint:gosec // G204: runs the selected OpenSSH client.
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
		return host[strings.LastIndexByte(host, '@')+1:], index
	}

	if uri, err := url.Parse(host); err == nil && uri.Hostname() != "" {
		return uri.Hostname(), index
	}

	return "", len(args)
}

func (args Arguments) configure(cmd *exec.Cmd, quiet bool, auth plugin.Authentication, cfg config.Config) (*expect.Expect, func(), error) {
	host, _ := args.Destination()

	rules, err := expect.Load(host, quiet, auth, cfg)
	if err != nil {
		return nil, nil, err
	}

	stop, err := rules.ConfigureAskpass(cmd)
	if err != nil {
		return nil, nil, err
	}

	return rules, stop, nil
}

func runNative(cmd *exec.Cmd) (int, error) {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if runtime.GOOS != "windows" {
		return utils.ExitCode(cmd.Run())
	}

	output := &diagnosticOutput{out: os.Stderr}
	cmd.Stderr = output
	code, err := utils.ExitCode(cmd.Run())

	return code, errors.Join(err, output.flush())
}
