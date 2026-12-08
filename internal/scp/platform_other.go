//go:build !windows

package scp

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
)

var shield sync.Mutex

func startShielded(cmd *exec.Cmd, interrupts chan os.Signal) error {
	shield.Lock()
	defer shield.Unlock()

	signal.Ignore(os.Interrupt)
	defer signal.Notify(interrupts, os.Interrupt)

	return cmd.Start()
}

func localOwner(info fs.FileInfo) (int, int, bool) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), int(st.Gid), true
	}

	return 0, 0, false
}

func shellCommand(ctx context.Context, command string) *exec.Cmd {
	return exec.CommandContext(ctx, "sh", "-c", command) //nolint:gosec // G204: runs the user-supplied --validate command.
}

func shellQuote(s string) string { return quote(s) }
