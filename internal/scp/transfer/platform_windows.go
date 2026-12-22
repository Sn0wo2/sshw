//go:build !sshw_minimal || sshw_scp

package transfer

import (
	"cmp"
	"context"
	"io/fs"
	"os"
	"os/exec"
	"syscall"
)

func localOwner(fs.FileInfo) (int, int, bool) { return 0, 0, false }

func shellCommand(ctx context.Context, command string) *exec.Cmd {
	shell := cmp.Or(os.Getenv("ComSpec"), "cmd.exe")
	cmd := exec.CommandContext(ctx, shell) //nolint:gosec
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `"` + shell + `" /d /v:off /s /c "` + command + `"`}

	return cmd
}
