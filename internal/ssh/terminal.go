package ssh

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/veynu/nodus"

	"github.com/charmbracelet/x/ansi"

	"github.com/Sn0wo2/sshw/internal/plugins/prompt"
	"github.com/Sn0wo2/sshw/internal/terminal"
)

type terminalSession struct {
	sender

	rules  *prompt.Session
	output diagnosticOutput
	notice *notice
	pty    *terminal.Terminal
}

func startTerminal(ctx *nodus.Context, cmd *exec.Cmd, size terminal.Size, rules *prompt.Session, out io.Writer, notices bool) (*terminalSession, error) {
	t, err := terminal.Start(ctx, cmd, size)
	if err != nil {
		return nil, err
	}

	s := &terminalSession{sender: sender{out: t}, rules: rules, output: diagnosticOutput{out: out}, pty: t}
	if notices {
		s.notice = &notice{out: out}
		s.output.out = s.notice
	}

	return s, nil
}

func (s *terminalSession) Write(p []byte) (int, error) {
	if s.notice != nil {
		_ = s.notice.Clear()
	}

	var err error
	if s.rules != nil {
		err = s.rules.Input(p, s.Send)
	} else {
		err = s.Send(p)
	}

	if err != nil {
		return 0, err
	}

	return len(p), nil
}

func (s *terminalSession) drain(publish func([]byte)) (int, error) {
	var hint func(string) bool
	if s.notice != nil {
		hint = func(text string) bool {
			s.notice.mu.Lock()
			defer s.notice.mu.Unlock()

			if s.notice.clear() != nil || !utf8.ValidString(text) || strings.ContainsFunc(text, unicode.IsControl) {
				return false
			}

			_, err := fmt.Fprintf(s.notice.out, "\x1b[?7l\x1b[2m%s\x1b[22m\x1b[?7h", text)
			s.notice.visible = err == nil
			s.notice.width = ansi.StringWidth(text)

			return s.notice.visible
		}
	}

	code, err := s.pty.Drain(func(p []byte) error {
		if _, err := s.output.Write(p); err != nil {
			return err
		}

		if s.rules != nil {
			s.rules.Feed(p, s.Send, hint)
		}

		if publish != nil {
			publish(p)
		}

		return nil
	})

	return code, errors.Join(err, s.output.flush())
}

type streamWriter func([]byte) (int, error)

func (w streamWriter) Write(p []byte) (int, error) { return w(p) }
