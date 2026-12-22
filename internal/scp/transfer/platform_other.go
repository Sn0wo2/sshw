//go:build !windows && (!sshw_minimal || sshw_scp)

package transfer

import (
	"context"
	"io/fs"
	"os/exec"
	"syscall"
)

func localOwner(info fs.FileInfo) (int, int, bool) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), int(st.Gid), true
	}

	return 0, 0, false
}

func shellCommand(ctx context.Context, command string) *exec.Cmd {
	return exec.CommandContext(ctx, "sh", "-c", command) //nolint:gosec
}
