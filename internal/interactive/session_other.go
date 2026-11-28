//go:build !windows

package interactive

import (
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/plugin"
)

func sessionRun(args ssh.Arguments, quiet bool, auth plugin.Authentication, sessions plugin.Loaded) (int, error, bool) {
	return 0, nil, false
}
