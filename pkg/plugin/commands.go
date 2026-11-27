package plugin

import (
	"context"
	"fmt"
	"sync"
)

type Command func(context.Context, []string) error

type Commands interface {
	Register(namespace, name string, handler Command) error
	Invoke(ctx context.Context, namespace, name string, args ...string) error
}

type Registry struct {
	mu     sync.RWMutex
	items  map[[2]string]Command
	closed bool
}

func (r *Registry) Register(namespace, name string, handler Command) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || namespace == "" || name == "" || handler == nil {
		return fmt.Errorf("cannot register plugin command %q/%q", namespace, name)
	}
	key := [2]string{namespace, name}
	if _, ok := r.items[key]; ok {
		return fmt.Errorf("duplicate plugin command %q/%q", namespace, name)
	}
	if r.items == nil {
		r.items = make(map[[2]string]Command)
	}
	r.items[key] = handler
	return nil
}

func (r *Registry) Invoke(ctx context.Context, namespace, name string, args ...string) error {
	r.mu.RLock()
	handler := r.items[[2]string{namespace, name}]
	r.mu.RUnlock()
	if handler == nil {
		return fmt.Errorf("unknown plugin command %q/%q", namespace, name)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return handler(ctx, args)
}

func (r *Registry) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	clear(r.items)
}
