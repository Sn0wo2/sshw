package scp

import (
	"encoding/json"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"

	"github.com/Sn0wo2/sshw/internal/ssh"
)

func Run(args []string, env Environment, override string) (int, error) {
	o, err := parse(args)
	if err != nil {
		return 1, err
	}

	if o.help {
		_, err := os.Stdout.WriteString(usage + "\n")

		return 0, err
	}

	if o.program != "" {
		if override, err = exec.LookPath(o.program); err != nil {
			return 1, err
		}
	}

	if o.transfer {
		return o.runTransfer(env, override)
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

	cmd := exec.Command(executable, o.nativeArgs(self)...) //nolint:gosec // G204: runs OpenSSH scp with user-selected arguments.

	cmd.Env = append(os.Environ(), programEnv+"="+string(spec))

	signal.Notify(make(chan os.Signal, 1), os.Interrupt)

	return ssh.RunNative(cmd)
}
