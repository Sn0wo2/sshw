package ssh

import (
	"bytes"
	"sync"
	"sync/atomic"
)

type broadcast struct {
	mu   sync.Mutex
	subs map[*Subscription]struct{}
}

func (b *broadcast) subscribe() *Subscription {
	b.mu.Lock()
	defer b.mu.Unlock()

	s := &Subscription{source: b, chunks: make(chan []byte, 32)}
	if b.subs == nil {
		close(s.chunks)
	} else {
		b.subs[s] = struct{}{}
	}

	return s
}

func (b *broadcast) write(p []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()

	for s := range b.subs {
		if len(s.chunks) == cap(s.chunks) {
			s.lagged.Store(true)
			delete(b.subs, s)
			close(s.chunks)

			continue
		}

		s.chunks <- bytes.Clone(p)
	}
}

func (b *broadcast) close() {
	b.mu.Lock()
	defer b.mu.Unlock()

	for s := range b.subs {
		close(s.chunks)
	}

	b.subs = nil
}

type Subscription struct {
	source *broadcast
	chunks chan []byte
	lagged atomic.Bool
}

func (s *Subscription) Chunks() <-chan []byte { return s.chunks }

func (s *Subscription) Lagged() bool { return s.lagged.Load() }

func (s *Subscription) Close() {
	b := s.source

	b.mu.Lock()
	defer b.mu.Unlock()

	if _, ok := b.subs[s]; ok {
		delete(b.subs, s)
		close(s.chunks)
	}
}
