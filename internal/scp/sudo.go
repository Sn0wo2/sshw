package scp

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"

	"github.com/Sn0wo2/sshw/internal/expect"
	"github.com/Sn0wo2/sshw/internal/plugins/login/askpass"
)

const sftpServerScript = `for p in /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server /usr/lib/ssh/sftp-server ` +
	`/usr/libexec/sftp-server /usr/lib/sftp-server /usr/local/libexec/sftp-server /usr/lib/misc/sftp-server ` +
	`/usr/local/lib/sftp-server /opt/homebrew/libexec/sftp-server "$(command -v sftp-server)"; ` +
	`do [ -n "$p" ] && [ -x "$p" ] && exec "$p"; done; echo 'sshw: sftp-server not found' >&2; exit 127`

const handshakeLimit = 64 << 10

var fallbackPrompt = regexp.MustCompile(`(?i)password[^\n]*:\s*$`)

type sudo struct {
	user  string
	nonce string
	ask   func(prompt string, rules *expect.Expect) ([]byte, error)

	mu     sync.Mutex
	cached []byte
}

func newSudo(user string) *sudo {
	return &sudo{user: user, nonce: rand.Text()[:16], ask: askSecret}
}

func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (s *sudo) prefix() string { return "sshw:" + s.nonce + ":" }

func (s *sudo) command(script string) string {
	return "sudo -S -p " + quote(s.prefix()+"[sudo] password for %p: ") + " -u " + quote(s.user) +
		" -- sh -c " + quote("printf '%s\\n' "+quote(s.prefix()+"ready")+" >&2; "+script)
}

func (s *sudo) handshake(stderr io.Reader, stdin io.Writer, diagnostics io.Writer, rules *expect.Expect) (io.Reader, error) {
	ready, prefix := []byte(s.prefix()+"ready\n"), []byte(s.prefix())

	var (
		buf     []byte
		sent    []byte
		attempt int
	)

	defer func() { clear(sent) }()

	chunk := make([]byte, 4096)

	for {
		n, err := stderr.Read(chunk)
		buf = append(buf, chunk[:n]...)

		for {
			if i := bytes.Index(buf, ready); i >= 0 {
				_, _ = diagnostics.Write(buf[:i])

				s.remember(sent)

				return io.MultiReader(bytes.NewReader(bytes.Clone(buf[i+len(ready):])), stderr), nil
			}

			start, end, ok := promptAt(buf, prefix)
			if !ok {
				break
			}

			_, _ = diagnostics.Write(buf[:start])
			prompt := strings.TrimPrefix(string(buf[start:end]), string(prefix))
			buf = buf[end:]

			clear(sent)

			secret, aerr := s.secret(prompt, attempt, rules)
			if aerr != nil {
				return nil, fmt.Errorf("sudo: %w", aerr)
			}

			attempt++
			sent = secret

			line := append(bytes.Clone(secret), '\n')
			_, werr := stdin.Write(line)

			clear(line)

			if werr != nil {
				return nil, fmt.Errorf("sudo: %w", werr)
			}
		}

		if len(buf) > handshakeLimit {
			return nil, errors.New("sudo: unexpected output before the remote side started")
		}

		if err != nil {
			message := strings.TrimSpace(string(bytes.ReplaceAll(buf, prefix, nil)))
			if message == "" {
				message = "remote side exited before sudo finished"
			}

			return nil, fmt.Errorf("sudo: %s", message)
		}
	}
}

func promptAt(buf, prefix []byte) (int, int, bool) {
	if i := bytes.Index(buf, prefix); i >= 0 {
		end := bytes.Index(buf[i:], []byte(": "))

		return i, i + end + 2, end >= 0
	}

	start := bytes.LastIndexByte(buf, '\n') + 1

	return start, len(buf), fallbackPrompt.Match(buf[start:])
}

func (s *sudo) secret(prompt string, attempt int, rules *expect.Expect) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if attempt == 0 && s.cached != nil {
		return bytes.Clone(s.cached), nil
	}

	clear(s.cached)
	s.cached = nil

	return s.ask(prompt, rules)
}

func (s *sudo) remember(secret []byte) {
	if secret == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	clear(s.cached)
	s.cached = bytes.Clone(secret)
}

func askSecret(prompt string, rules *expect.Expect) ([]byte, error) {
	var secret []byte

	rules.Feed([]byte(prompt), func(p []byte) error {
		secret = bytes.Clone(bytes.TrimRight(p, "\r\n"))

		return nil
	}, nil)

	if secret != nil {
		return secret, nil
	}

	return askpass.Console(prompt)
}
