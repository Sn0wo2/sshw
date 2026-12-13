package ssh

import "sync/atomic"

type Subscription struct {
	source *Managed
	chunks chan []byte
	lagged atomic.Bool
}

func (s *Subscription) Chunks() <-chan []byte { return s.chunks }

func (s *Subscription) Lagged() bool { return s.lagged.Load() }

func (s *Subscription) Close() {
	m := s.source

	m.stdoutMu.Lock()
	defer m.stdoutMu.Unlock()

	if _, ok := m.subscribers[s]; ok {
		delete(m.subscribers, s)
		close(s.chunks)
	}
}
