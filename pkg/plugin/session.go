package plugin

import (
	"context"
	"io"

	"github.com/Sn0wo2/sshw/pkg/terminal"
)

type Host struct {
	Destination string
	Hostname    string
}

type Exit struct {
	Code int
	Err  error
}

type EventKind uint8

const (
	Started EventKind = iota + 1
	Resized
	Exited
)

type Event struct {
	Kind EventKind
	Size terminal.Size
	Exit Exit
}

type Output interface {
	Chunks() <-chan []byte
	Err() error
	Close() error
}

type Session interface {
	Stdin() io.WriteCloser
	SubscribeStdout() Output
	SubscribeStderr() (Output, error)
	Resize(terminal.Size) error
	Size() (terminal.Size, error)
	Host() Host
	Exec(context.Context, string) ([]byte, error)
	Events() (events <-chan Event, unsubscribe func())
	Done() <-chan struct{}
	Wait() Exit
}
