package plugin

import (
	"context"
	"io"
	"time"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/terminal"
)

type Capabilities struct {
	Credentials Credentials
	Login       Login
	Prompt      Prompt
	Display     Display
	Footer      Footer
	Hooks       SessionHooks
}

type Credentials interface {
	CredentialLookup
	Set(name string, quiet bool) error
	Delete(name string) error
}

type Display interface {
	Renderer
	io.Writer
	Attach(cfg config.PluginConfig, output io.Writer, size terminal.Size) (time.Duration, error)
	Layout(size terminal.Size) (terminal.Size, error)
	Reset(height int) error
}

type Footer interface {
	Configure(cfg config.PluginConfig) error
	Collect(ctx context.Context, render Renderer, key string, exec func(context.Context, string) ([]byte, error))
}

type SessionHooks interface {
	BindSession(ctx context.Context, global, host config.PluginConfig, mux, destination string, remote func(context.Context, string) ([]byte, error)) (func(SessionEvent), error)
}

type SessionEventKind string

const (
	SessionStarted  SessionEventKind = "start"
	SessionAttached SessionEventKind = "attach"
)

type SessionEvent struct {
	Kind SessionEventKind
	ID   string
}

type Widget interface {
	Update(text string) error
	Close() error
}

type Renderer interface {
	Mount(id string) (Widget, error)
}

type Metadata struct {
	ID          string
	Description string
	Needs       []string
	DefaultOn   bool
}

type Definition struct {
	Metadata Metadata
	New      func() *Capabilities
}

type Loaded struct {
	Metadata Metadata
	Config   config.PluginConfig
	Instance *Capabilities
	Enabled  bool
}

func (item Loaded) Scope(cfg config.Config, host config.Host) (Loaded, error) {
	if !item.Enabled {
		return item, nil
	}

	id := item.Metadata.ID
	local := cfg.HostPlugin(host, id)

	enabled, explicit, err := local.Enabled()
	switch {
	case err != nil:
		return item, err
	case explicit && !enabled:
		item.Enabled, item.Instance = false, nil
	default:
		if merged, ok := cfg.Plugin(id).Overlay(local); ok {
			item.Config = merged
		}
	}

	return item, nil
}
