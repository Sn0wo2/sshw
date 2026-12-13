package scp

import (
	"bytes"
	"crypto/rand"
	"strings"
	"sync"

	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/plugins/login/askpass"
)

const sftpServerScript = `for p in /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server /usr/lib/ssh/sftp-server ` +
	`/usr/libexec/sftp-server /usr/lib/sftp-server /usr/local/libexec/sftp-server /usr/lib/misc/sftp-server ` +
	`/usr/local/lib/sftp-server /opt/homebrew/libexec/sftp-server "$(command -v sftp-server)"; ` +
	`do [ -n "$p" ] && [ -x "$p" ] && exec "$p"; done; echo 'sshw: sftp-server not found' >&2; exit 127`

type sudo struct {
	user  string
	nonce string
	ask   func(prompt string, rules plugin.PromptSession) ([]byte, error)

	mu     sync.Mutex
	cached []byte
}

func newSudo(user string) *sudo {
	return &sudo{user: user, nonce: rand.Text()[:16], ask: func(prompt string, rules plugin.PromptSession) ([]byte, error) {
		if rules != nil {
			var secret []byte

			rules.Feed([]byte(prompt), func(p []byte) error {
				secret = bytes.Clone(bytes.TrimRight(p, "\r\n"))

				return nil
			}, nil)

			if secret != nil {
				return secret, nil
			}
		}

		return askpass.Console(prompt)
	}}
}

func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (s *sudo) prefix() string { return "sshw:" + s.nonce + ":" }

func (s *sudo) command(script string) string {
	return "sudo -S -p " + quote(s.prefix()+"[sudo] password for %p: ") + " -u " + quote(s.user) +
		" -- sh -c " + quote("printf '%s\\n' "+quote(s.prefix()+"ready")+" >&2; "+script)
}
