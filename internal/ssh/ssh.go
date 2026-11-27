package ssh

import (
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/Sn0wo2/sshw/internal/expect"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/pkg/utils"

	"golang.org/x/term"
)

type Arguments []string

func (args Arguments) Explain(auth plugin.Authentication) (expect.Explanation, error) {
	host, index := args.destination()
	if host == "" || index != len(args)-1 {
		return expect.Explanation{}, errors.New("config explain requires OpenSSH options followed by one destination")
	}
	cmd := exec.Command("ssh", args...)
	rules, err := expect.Load(host, cmd, true, auth)
	if err != nil {
		return expect.Explanation{}, err
	}
	return rules.Explain(cmd)
}

type execution struct {
	cmd    *exec.Cmd
	expect expect.Expect
}

func (args Arguments) Run(quiet bool, auth plugin.Authentication) (int, error) {
	cmd := exec.Command("ssh", args...)
	host, _ := args.destination()
	e, err := expect.Load(host, cmd, quiet, auth)
	if err != nil {
		return 1, err
	}
	stopAskpass, err := e.ConfigureAskpass(cmd)
	if err != nil {
		return 1, err
	}
	defer stopAskpass()
	if !e.HasRemoteRules() {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return (utils.Process{}).Result(cmd.Run())
	}
	run := execution{cmd: cmd, expect: e}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return run.terminal()
	}
	return run.redirected(e.ForceTTY(cmd))
}

func (args Arguments) PrepareSession(dir string, quiet bool, command string, auth plugin.Authentication) (*exec.Cmd, expect.Expect, func(), error) {
	host, i := args.destination()
	if host == "" || i != len(args)-1 {
		return nil, expect.Expect{}, nil, errors.New("session requires OpenSSH options followed by exactly one destination")
	}
	cmd := exec.Command("ssh", slices.Concat([]string{"-tt"}, []string(args), []string{command})...)
	cmd.Dir = dir
	e, err := expect.Load(host, cmd, quiet, auth)
	if err != nil {
		return nil, expect.Expect{}, nil, err
	}
	stopAskpass, err := e.ConfigureAskpass(cmd)
	return cmd, e, stopAskpass, err
}

func (args Arguments) destination() (string, int) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			i++
			if i == len(args) {
				break
			}
			arg = args[i]
		} else if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if j := strings.IndexAny(arg[1:], "BbcDEeFIiJLlmOoPpQRSWw"); j == len(arg)-2 {
				i++
			}
			continue
		}
		if !strings.HasPrefix(arg, "ssh://") {
			if at := strings.LastIndexByte(arg, '@'); at >= 0 {
				arg = arg[at+1:]
			}
		}
		return arg, i
	}
	return "", len(args)
}
