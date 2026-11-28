package terminal

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Sn0wo2/sshw/pkg/utils"

	"github.com/aymanbagabas/go-pty"
	"golang.org/x/term"
)

type Terminal struct {
	io.ReadWriteCloser
	Wait   func() (int, error)
	Stop   func() error
	Resize func(int, int) error
}

const maxDimension = 32767

type Size struct{ Width, Height int }

func (s Size) Valid() bool {
	return s.Width > 0 && s.Height > 0 && s.Width <= maxDimension && s.Height <= maxDimension
}

func (s Size) Clamp() Size {
	return Size{Width: min(maxDimension, max(1, s.Width)), Height: min(maxDimension, max(1, s.Height))}
}

func Hint(out io.Writer, text string) bool {
	if out == nil || !utf8.ValidString(text) || strings.ContainsFunc(text, unicode.IsControl) {
		return false
	}
	_, err := fmt.Fprintf(out, "\x1b7\x1b[?7l\x1b[2m%s\x1b[22m\x1b[?7h\x1b8", text)
	return err == nil
}

type Notice struct {
	Output io.Writer

	mu      sync.Mutex
	visible bool
}

func (n *Notice) Show(text string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.clear(); err != nil {
		return false
	}
	n.visible = Hint(n.Output, text)
	return n.visible
}

func (n *Notice) Write(p []byte) (int, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.clear(); err != nil {
		return 0, err
	}
	return n.Output.Write(p)
}

func (n *Notice) Clear() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.clear()
}

func (n *Notice) clear() error {
	if !n.visible {
		return nil
	}
	if _, err := io.WriteString(n.Output, "\x1b[K"); err != nil {
		return err
	}
	n.visible = false
	return nil
}

func Start(cmd *exec.Cmd, size Size) (*Terminal, error) {
	if cmd.Err != nil {
		return nil, cmd.Err
	}
	p, err := pty.New()
	if err != nil {
		return nil, err
	}
	child := p.Command(cmd.Path)
	if len(cmd.Args) > 0 {
		child.Args = slices.Clone(cmd.Args)
	}
	child.Dir, child.Env, child.SysProcAttr = cmd.Dir, cmd.Env, cmd.SysProcAttr
	t := &Terminal{
		ReadWriteCloser: p,
		Wait:            func() (int, error) { return utils.ExitCode(child.Wait()) },
		Resize: func(w, h int) error {
			if !(Size{Width: w, Height: h}).Valid() {
				return errors.New("invalid PTY dimensions")
			}
			return p.Resize(w, h)
		},
		Stop: func() error { return child.Process.Kill() },
	}
	if err := t.Resize(size.Width, size.Height); err != nil {
		_ = p.Close()
		return nil, err
	}
	if err := child.Start(); err != nil {
		_ = p.Close()
		return nil, err
	}
	finishStart(p, t, size)
	return t, nil
}

func (t *Terminal) Drain(consume func([]byte) error, timeout time.Duration) (int, error) {
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, err := t.Read(buf)
			if n > 0 {
				if consumeErr := consume(buf[:n]); consumeErr != nil {
					_ = t.Stop()
					_, _ = io.Copy(io.Discard, t)
					done <- consumeErr
					return
				}
			}
			if err != nil {
				readErr := ReadError(err)
				if readErr != nil {
					_ = t.Stop()
				}
				done <- readErr
				return
			}
		}
	}()
	code, waitErr := t.Wait()
	if timeout <= 0 {
		return code, errors.Join(waitErr, <-done)
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case readErr := <-done:
		return code, errors.Join(waitErr, readErr)
	case <-timer.C:
		return code, errors.Join(waitErr, errors.New("timed out draining PTY output"))
	}
}

type Input struct {
	sync.Mutex
	Writer io.Writer
}

func (i *Input) Send(data []byte) error {
	i.Lock()
	defer i.Unlock()
	_, err := i.Writer.Write(data)
	return err
}

func CurrentSize() Size {
	w, h, _ := term.GetSize(int(os.Stdout.Fd()))
	if w <= 0 || h <= 0 {
		return Size{80, 24}
	}
	return Size{w, h}
}

func RawInput() (func(), error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return func() {}, nil
	}
	old, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	return func() { _ = term.Restore(fd, old) }, nil
}
