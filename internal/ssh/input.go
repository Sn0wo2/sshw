package ssh

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/Sn0wo2/sshw/internal/expect"
)

type inputWriter func([]byte) error

func (w inputWriter) Write(p []byte) (int, error) {
	if err := w(p); err != nil {
		return 0, err
	}

	return len(p), nil
}

type sender struct {
	mu  sync.Mutex
	out io.Writer
}

func (s *sender) Send(p []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, err := s.out.Write(p)

	return err
}

type sessionInput struct {
	sender

	rules  *expect.Expect
	notice *notice
}

func (s *sessionInput) Write(p []byte) (int, error) {
	if s.notice != nil {
		_ = s.notice.Clear()
	}

	if err := s.rules.Input(p, s.Send); err != nil {
		return 0, err
	}

	return len(p), nil
}

func (s *sessionInput) Close() error { return s.Send([]byte{4}) }

type notice struct {
	out     io.Writer
	mu      sync.Mutex
	visible bool
}

func (n *notice) Show(text string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()

	if n.clear() != nil || !utf8.ValidString(text) || strings.ContainsFunc(text, unicode.IsControl) {
		return false
	}

	_, err := fmt.Fprintf(n.out, "\x1b7\x1b[?7l\x1b[2m%s\x1b[22m\x1b[?7h\x1b8", text)
	n.visible = err == nil

	return n.visible
}

func (n *notice) Write(p []byte) (int, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if err := n.clear(); err != nil {
		return 0, err
	}

	return n.out.Write(p)
}

func (n *notice) Clear() error {
	n.mu.Lock()
	defer n.mu.Unlock()

	return n.clear()
}

func (n *notice) clear() error {
	if !n.visible {
		return nil
	}

	if _, err := io.WriteString(n.out, "\x1b[K"); err != nil {
		return err
	}

	n.visible = false

	return nil
}
