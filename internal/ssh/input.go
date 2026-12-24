package ssh

import (
	"fmt"
	"io"
	"sync"
)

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

type notice struct {
	out     io.Writer
	mu      sync.Mutex
	visible bool
	width   int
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
	if n == nil {
		return nil
	}

	n.mu.Lock()
	defer n.mu.Unlock()

	return n.clear()
}

func (n *notice) clear() error {
	if !n.visible {
		return nil
	}

	if _, err := fmt.Fprintf(n.out, "\x1b[%dD\x1b[K", n.width); err != nil {
		return err
	}

	n.visible = false

	return nil
}
