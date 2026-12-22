//go:build !windows && (!sshw_minimal || sshw_scp)

package scp

import (
	"os"
	"os/exec"
	"os/signal"
	"sync"
)

var shield sync.Mutex

func startShielded(cmd *exec.Cmd, interrupts chan os.Signal) error {
	shield.Lock()
	defer shield.Unlock()

	signal.Ignore(os.Interrupt)
	defer signal.Notify(interrupts, os.Interrupt)

	return cmd.Start()
}
