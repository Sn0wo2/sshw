package ssh

import (
	"context"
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

	"github.com/Sn0wo2/caelum"
	"golang.org/x/term"
)

type Arguments []string

func (args Arguments) Run(executable string, quiet bool, auth plugin.Authentication, cfg config.Config) (int, error) {
	cmd := exec.Command(executable, args...) //nolint:gosec // G204: runs the selected OpenSSH client.

	rules, stop, err := Configure(context.Background(), cmd, quiet, auth, cfg)
	if err != nil {
		return 1, err
	}

	defer stop()

	switch {
	case !rules.HasRemoteRules():
		return RunNative(cmd)
	case term.IsTerminal(int(os.Stdin.Fd())):
		return runTerminal(cmd, rules)
	default:
		return runRedirected(cmd, rules)
	}
}

func (args Arguments) Native(executable string) (int, error) {
	return RunNative(exec.Command(executable, args...)) //nolint:gosec // G204: runs the selected OpenSSH client.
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

func Configure(ctx context.Context, cmd *exec.Cmd, quiet bool, auth plugin.Authentication, cfg config.Config) (*expect.Expect, func(), error) {
	args := Arguments(cmd.Args[1:])
	host, _ := args.Destination()

	rules, err := expect.Load(host, quiet, auth, cfg)
	if err != nil {
		return nil, nil, err
	}

	if host != "" && auth.Login != nil && hasLoginSettings(cfg) {
		endpoints, err := loginEndpoints(ctx, cmd, args, host)
		if err != nil {
			if !quiet {
				_ = caelum.Warn("Automatic login skipped: could not resolve OpenSSH configuration", caelum.Err(err))
			}

			return rules, func() {}, nil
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

				return rules, func() {}, nil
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
					scoped, err = expect.Load(endpoint.host, quiet, plugin.Authentication{Login: auth.Login}, cfg)
					if err != nil {
						return nil, nil, err
					}
				}

				rules.CollectLogin(endpoint.passwordPrompt, scoped)
			}
		}
	}

	stop, err := rules.ConfigureAskpass(cmd)
	if err != nil {
		return nil, nil, err
	}

	return rules, stop, nil
}

func hasLoginSettings(cfg config.Config) bool {
	if len(cfg.Plugins["login"]) != 0 {
		return true
	}

	for _, host := range cfg.Hosts {
		if len(host.Plugins["login"]) != 0 {
			return true
		}
	}

	return false
}

func RunNative(cmd *exec.Cmd) (int, error) {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if runtime.GOOS != "windows" {
		return utils.ExitCode(cmd.Run())
	}

	output := &diagnosticOutput{out: os.Stderr}
	cmd.Stderr = output
	code, err := utils.ExitCode(cmd.Run())

	return code, errors.Join(err, output.flush())
}
