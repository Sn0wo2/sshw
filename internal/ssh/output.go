package ssh

import (
	"bytes"
	"errors"
	"sync"

	"github.com/Sn0wo2/sshw/pkg/plugin"
)

type output struct {
	mu     sync.Mutex
	subs   map[*subscription]struct{}
	closed bool
}

type subscription struct {
	output *output
	chunks chan []byte
	err    error
}

func (o *output) Subscribe() plugin.Output {
	o.mu.Lock()
	defer o.mu.Unlock()
	s := &subscription{output: o, chunks: make(chan []byte, 32)}
	if o.closed {
		close(s.chunks)
	} else {
		if o.subs == nil {
			o.subs = make(map[*subscription]struct{})
		}
		o.subs[s] = struct{}{}
	}
	return s
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for s := range o.subs {
		if len(s.chunks) == cap(s.chunks) {
			s.err = errors.New("SSH output subscriber fell behind")
			delete(o.subs, s)
			close(s.chunks)
			continue
		}
		s.chunks <- bytes.Clone(p)
	}
	return len(p), nil
}

func (o *output) Close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	for s := range o.subs {
		close(s.chunks)
	}
	clear(o.subs)
}

func (s *subscription) Chunks() <-chan []byte { return s.chunks }

func (s *subscription) Err() error {
	s.output.mu.Lock()
	defer s.output.mu.Unlock()
	return s.err
}

func (s *subscription) Close() error {
	o := s.output
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.subs[s]; ok {
		delete(o.subs, s)
		close(s.chunks)
	}
	return nil
}
