package ssh

import (
	"testing"

	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/pkg/terminal"
)

func TestSessionEventOrder(t *testing.T) {
	start := terminal.Size{Width: 80, Height: 24}
	s := managed{
		initialSize: start, size: start, done: make(chan struct{}),
		pty: &terminal.Terminal{Resize: func(int, int) error { return nil }},
	}
	events, unsubscribe := s.Events()
	defer unsubscribe()
	size := terminal.Size{Width: 100, Height: 30}
	if err := s.Resize(size); err != nil {
		t.Fatal(err)
	}
	s.finish(7, nil)
	for _, want := range []plugin.Event{
		{Kind: plugin.Started, Size: start},
		{Kind: plugin.Resized, Size: size},
		{Kind: plugin.Exited, Size: size, Exit: plugin.Exit{Code: 7}},
	} {
		if got := <-events; got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
	if _, ok := <-events; ok {
		t.Fatal("event stream remained open after exit")
	}
}
