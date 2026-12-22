//go:build !sshw_minimal || sshw_scp

package scp

import (
	"crypto/rand"
	"strings"
	"sync"
)

const sftpServerScript = `for p in /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server /usr/lib/ssh/sftp-server ` +
	`/usr/libexec/sftp-server /usr/lib/sftp-server /usr/local/libexec/sftp-server /usr/lib/misc/sftp-server ` +
	`/usr/local/lib/sftp-server /opt/homebrew/libexec/sftp-server "$(command -v sftp-server)"; ` +
	`do [ -n "$p" ] && [ -x "$p" ] && exec "$p"; done; echo 'sshw: sftp-server not found' >&2; exit 127`

type sudo struct {
	user   string
	prefix string

	mu     sync.Mutex
	cached []byte
}

func newSudo(user string) *sudo {
	return &sudo{user: user, prefix: "sshw:" + rand.Text()[:16] + ":"}
}

func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (s *sudo) command(script string) string {
	return "sudo -S -p " + quote(s.prefix+"[sudo] password for %p: ") + " -u " + quote(s.user) +
		" -- sh -c " + quote("printf '%s\\n' "+quote(s.prefix+"ready")+" >&2; "+script)
}
