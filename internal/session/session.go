package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/expect"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/pkg/terminal"
)

const historyLimit = 8 << 20

type commandOutput struct {
	start, end      []byte
	pending, output []byte
	started, done   bool
	truncated       bool
	code            int
	err             error
}

func (c *commandOutput) collect(data []byte) {
	n := min(len(data), historyLimit-len(c.output))
	c.output = append(c.output, data[:n]...)
	c.truncated = c.truncated || n < len(data)
}

func (c *commandOutput) feed(data []byte, tail int64) (int64, bool) {
	c.pending = append(c.pending, data...)
	if !c.started {
		i := bytes.Index(c.pending, c.start)
		if i < 0 {
			c.pending = c.pending[:copy(c.pending, c.pending[max(0, len(c.pending)-len(c.start)+1):])]
			return 0, false
		}
		c.started = true
		c.pending = c.pending[:copy(c.pending, c.pending[i+len(c.start):])]
	}
	keep := max(0, len(c.pending)-len(c.end)+1)
	if i := bytes.Index(c.pending, c.end); i >= 0 {
		status := c.pending[i+len(c.end):]
		if j := bytes.IndexByte(status, ':'); j >= 0 && j <= 3 {
			c.collect(c.pending[:i])
			c.code, c.err = strconv.Atoi(string(status[:j]))
			c.done = true
			c.pending = nil
			return tail - int64(len(status)-j-1), true
		}
		if len(status) <= 3 {
			keep = i
		}
	}
	c.collect(c.pending[:keep])
	c.pending = c.pending[:copy(c.pending, c.pending[keep:])]
	return 0, false
}

type session struct {
	terminal *terminal.Terminal
	input    terminal.Input
	control  sync.Mutex
	mu       sync.Mutex
	changed  chan struct{}
	finished chan struct{}
	plain    bool
	shared   bool
	clients  int
	history  []byte
	capture  *commandOutput
	base     int64
	cursor   int64
	closed   bool
	ready    bool
	code     int
	err      error
}

// newSession starts a persistent ssh process. Plain sessions run OpenSSH
// without an injected remote command, so OpenSSH owns the remote shell;
// they reject command execution. Legacy sessions bootstrap a POSIX shell
// for the marker based exec protocol.
func newSession(args []string, dir string, size terminal.Size, quiet bool, auth plugin.Authentication, cfg config.Config, plain bool) (*session, error) {
	ready := ""
	if !plain {
		ready = ":sshw:" + rand.Text() + ":"
	}
	command := ""
	if !plain {
		command = "PS1='sshw$ ' PS2='> ' ENV=; export PS1 PS2 ENV; printf '%s' '" + ready + "'; exec sh -i"
	}
	cmd, e, stopAskpass, err := ssh.Arguments(args).PrepareSession(dir, quiet, command, auth, cfg)
	if err != nil {
		return nil, err
	}
	t, err := terminal.Start(cmd, size)
	if err != nil {
		stopAskpass()
		return nil, err
	}
	s := &session{terminal: t, changed: make(chan struct{}), finished: make(chan struct{}), plain: plain, ready: plain}
	s.input.Writer = t
	go func() {
		defer stopAskpass()
		s.pump(ready, e)
	}()
	return s, nil
}

func (s *session) pump(ready string, e expect.Expect) {
	defer s.terminal.Close()
	marker := []byte(ready)
	var pending []byte
	code, err := s.terminal.Drain(func(p []byte) error {
		s.mu.Lock()
		data := p
		if !s.ready {
			pending = append(pending, p...)
			if i := bytes.Index(pending, marker); i >= 0 {
				s.history = append(s.history, pending[:i]...)
				data = pending[i+len(marker):]
				pending = nil
				s.ready = true
			} else {
				offset := max(0, len(pending)-len(marker)+1)
				for offset < len(pending) && !bytes.HasPrefix(marker, pending[offset:]) {
					offset++
				}
				data = pending[:offset]
			}
		}
		s.history = append(s.history, data...)
		if c := s.capture; c != nil && !c.done {
			if offset, done := c.feed(data, s.base+int64(len(s.history))); done {
				s.cursor = offset
			}
		}
		if !s.ready {
			pending = pending[:copy(pending, pending[len(data):])]
		}
		if len(s.history) > historyLimit {
			const drop = historyLimit / 4
			s.history = s.history[:copy(s.history, s.history[drop:])]
			s.base += drop
		}
		close(s.changed)
		s.changed = make(chan struct{})
		s.mu.Unlock()
		e.Feed(p, s.input.Send, nil)
		return nil
	}, 0)
	s.mu.Lock()
	s.history = append(s.history, pending...)
	s.code, s.err, s.closed = code, err, true
	close(s.changed)
	close(s.finished)
	s.mu.Unlock()
}

func (s *session) output() ([]byte, int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.history[max(0, s.cursor-s.base):]), s.base + int64(len(s.history)), s.closed
}

func (s *session) commitOutput(offset int64) {
	s.mu.Lock()
	s.cursor = max(s.cursor, offset)
	s.mu.Unlock()
}

func (s *session) status() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.code, s.err
}

var (
	terminalControls = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[ -/]*[0-~])|\r`)
	errSessionBusy   = errors.New("session is busy")
)

func cleanOutput(p []byte) []byte { return terminalControls.ReplaceAll(p, nil) }

func (s *session) execute(ctx context.Context, command string) ([]byte, int, error) {
	if s.plain {
		return nil, 1, errors.New("exec is rejected on plain shell sessions")
	}
	if !s.control.TryLock() {
		return nil, 1, errSessionBusy
	}
	defer s.control.Unlock()
	if strings.ContainsRune(command, 0) {
		return nil, 1, errors.New("command cannot contain NUL")
	}
	nonce := rand.Text()
	tag := ":sshw:" + nonce
	line := fmt.Sprintf("PS1= PS2=; command printf '%%s%%s:s:' ':sshw:' '%s'; eval '%s'; command printf '%%s%%s:e:%%s:' ':sshw:' '%s' \"$?\"\n",
		nonce, strings.ReplaceAll(command, "'", `'\''`), nonce)
	for part := range strings.SplitSeq(line, "\n") {
		if len(part) > 3072 {
			return nil, 1, errors.New("command line exceeds PTY input limit")
		}
	}
	capture := &commandOutput{start: []byte(tag + ":s:"), end: []byte(tag + ":e:")}
	defer func() {
		s.mu.Lock()
		s.capture = nil
		s.mu.Unlock()
	}()
	for {
		s.mu.Lock()
		ready, closed, changed := s.ready, s.closed, s.changed
		if ready && !closed {
			s.capture = capture
		}
		s.mu.Unlock()
		if closed {
			p, offset, _ := s.output()
			s.commitOutput(offset)
			code, err := s.status()
			return p, max(1, code), errors.Join(errors.New("SSH exited before command started"), err)
		}
		if ready {
			break
		}
		select {
		case <-ctx.Done():
			return nil, 1, ctx.Err()
		case <-changed:
		}
	}
	s.input.Lock()
	if err := ctx.Err(); err != nil {
		s.input.Unlock()
		return nil, 1, err
	}
	_, err := s.input.Writer.Write([]byte(line))
	s.input.Unlock()
	if err != nil {
		_ = s.terminal.Stop()
		return nil, 1, err
	}
	for {
		s.mu.Lock()
		closed, changed := s.closed, s.changed
		if capture.done || closed {
			code, err := capture.code, capture.err
			if !capture.done {
				code, err = s.code, s.err
				s.cursor = s.base + int64(len(s.history))
				if capture.started {
					capture.collect(capture.pending)
				} else {
					code = max(1, code)
					err = errors.Join(errors.New("SSH exited before command started"), err)
				}
			}
			if capture.truncated {
				err = errors.Join(err, fmt.Errorf("command output truncated at %d bytes", historyLimit))
				if code == 0 {
					code = 1
				}
			}
			s.mu.Unlock()
			return cleanOutput(capture.output), code, err
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			_ = s.terminal.Stop()
			return nil, 1, ctx.Err()
		case <-changed:
		}
	}
}
