package scp

import (
	"cmp"
	"context"
	"io/fs"
	"os"
	"os/exec"
	"syscall"
)

func startShielded(cmd *exec.Cmd, _ chan os.Signal) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}

	return cmd.Start()
}

func localOwner(fs.FileInfo) (int, int, bool) { return 0, 0, false }

func shellCommand(ctx context.Context, command string) *exec.Cmd {
	shell := cmp.Or(os.Getenv("ComSpec"), "cmd.exe")
	cmd := exec.CommandContext(ctx, shell) //nolint:gosec // G204: runs the user-supplied --validate command.
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `"` + shell + `" /d /s /c "` + command + `"`}

	return cmd
}

func shellQuote(s string) string { return `"` + s + `"` }
