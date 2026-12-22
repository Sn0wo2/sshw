//go:build !sshw_minimal || sshw_scp

package scp

import (
	"os"
	"os/exec"
	"syscall"
)

func startShielded(cmd *exec.Cmd, _ chan os.Signal) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}

	return cmd.Start()
}
