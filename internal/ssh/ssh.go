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
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/pkg/utils"

	"golang.org/x/term"
)

type Arguments []string

func (args Arguments) Explain(auth plugin.Authentication, cfg config.Config) (expect.Explanation, error) {
	host, index := args.Destination()
	if host == "" || index != len(args)-1 {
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

func (args Arguments) Run(executable string, quiet bool, auth plugin.Authentication, cfg config.Config) (int, error) {
	cmd := exec.Command(executable, args...)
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

func (args Arguments) Native(executable string) (int, error) {
	return runNative(exec.Command(executable, args...))
}

func (args Arguments) NativeOnly() bool {
	host, _ := args.Destination()
	return host == ""
}

func (args Arguments) Destination() (string, int) {
	return args.destination(true)
}

func (args Arguments) ExecutableDestination() string {
	host, _ := args.destination(false)
	if strings.HasPrefix(host, "ssh://") {
		if uri, err := url.Parse(host); err == nil {
			return uri.Hostname()
		}
	}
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
		} else if strings.HasPrefix(arg, "-") && len(arg) > 1 {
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
		host = host[strings.LastIndexByte(host, '@')+1:]
	}
	return host, index
}

func runNative(cmd *exec.Cmd) (code int, resultErr error) {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if runtime.GOOS == "windows" {
		output := &diagnosticOutput{out: os.Stderr}
		defer func() { resultErr = errors.Join(resultErr, output.flush()) }()
		cmd.Stderr = output
	}
	return utils.ExitCode(cmd.Run())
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
