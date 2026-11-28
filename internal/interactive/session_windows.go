//go:build windows

package interactive

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"

	"github.com/Sn0wo2/sshw/internal/session/client"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/plugin"

	"golang.org/x/term"
)

// sessionRun owns the default interactive Windows path: sshw with OpenSSH
// options followed by one destination reattaches the persistent daemon
// session, so repeated invocations share the same shell over one SSH
// connection. The session is plain: OpenSSH requests the remote shell
// itself, so RemoteCommand, ForceCommand and non-POSIX hosts behave exactly
// like a direct ssh invocation, and command execution or stats collection is
// rejected on the session. Any other invocation falls through to the
// standard interactive path.
func sessionRun(args ssh.Arguments, quiet bool, auth plugin.Authentication, sessions plugin.Loaded) (int, error, bool) {
	host, index := args.Destination()
	if !sessions.Enabled || host == "" || index != len(args)-1 ||
		!term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return 0, nil, false
	}
	id := reattachID(args)
	code, err := (client.Command{Operation: "open", Args: append([]string{id}, args...), Quiet: quiet, Plain: true}).Run()
	if err != nil {
		return code, err, true
	}
	code, err = (client.Command{Operation: "attach", Args: []string{id}, Quiet: quiet}).Run()
	return code, err, true
}

// reattachID derives the daemon session ID for an interactive invocation:
// a SHA-256 digest over the NUL-separated arguments, kept at 128 bits.
func reattachID(args ssh.Arguments) string {
	sum := sha256.Sum256([]byte(strings.Join(args, "\x00")))
	return "interactive-" + hex.EncodeToString(sum[:16])
}
