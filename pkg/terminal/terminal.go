package terminal

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"sync"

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

type Size struct{ Width, Height int }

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
		Wait:            func() (int, error) { return (utils.Process{}).Result(child.Wait()) },
		Resize: func(w, h int) error {
			if w < 1 || h < 1 || w > 32767 || h > 32767 {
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
	finishStart(p, t)
	return t, nil
}

type Input struct {
	sync.Mutex
	Writer io.Writer
}

func (i *Input) Send(data []byte) error {
	i.Lock()
	defer i.Unlock()
	return (utils.IO{}).WriteAll(i.Writer, data)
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
