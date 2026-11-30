package hooks

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"time"

	"github.com/Sn0wo2/caelum"
	"github.com/Sn0wo2/sshw/internal/plugin"
)

type command struct {
	Mode    string
	Command string
	Args    []string
}

type runner struct{}

func Definition() plugin.Definition {
	return plugin.Definition{
		Metadata: plugin.Metadata{ID: "hooks", Description: "Run local or remote commands on session start and attach"},
		New:      func() any { return runner{} },
	}
}

func (runner) BindSession(ctx context.Context, global, host plugin.Config, mux, destination string, remote func(context.Context, string) ([]byte, error)) (func(event, id string), error) {
	settings := struct {
		Timeout           string
		OnStart, OnAttach []command
	}{Timeout: "2s"}

	var local struct{ OnStart, OnAttach []command }
	if enabled, err := plugin.DecodeScoped(global, host, &settings, &local); !enabled || err != nil {
		return nil, err
	}

	timeout, err := plugin.PositiveDuration("plugin hooks: Timeout", settings.Timeout)
	if err != nil {
		return nil, err
	}

	events := map[string][]command{
		"start":  slices.Concat(settings.OnStart, local.OnStart),
		"attach": slices.Concat(settings.OnAttach, local.OnAttach),
	}

	return func(event, id string) {
		if commands := events[event]; len(commands) != 0 {
			env := []string{"SSHW_SESSION_ID=" + id, "SSHW_MUX_ID=" + mux, "SSHW_DESTINATION=" + destination}

			go func() {
				for _, hook := range commands {
					if ctx.Err() != nil {
						return
					}

					if err := hook.run(ctx, timeout, env, remote); err != nil {
						_ = caelum.Warn("hook command failed", caelum.String("event", event), caelum.String("session", id), caelum.Err(err))
					}
				}
			}()
		}
	}, nil
}

func (c command) run(ctx context.Context, timeout time.Duration, env []string, remote func(context.Context, string) ([]byte, error)) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var err error

	switch {
	case c.Command == "":
		err = errors.New("hook Command is required")
	case c.Mode == "" || c.Mode == "local":
		cmd := exec.CommandContext(ctx, c.Command, c.Args...) //nolint:gosec // G204: hooks run user-configured commands.
		cmd.Env = append(cmd.Environ(), env...)
		err = cmd.Run()
	case c.Mode != "remote":
		err = errors.New("hook Mode must be local or remote")
	case len(c.Args) != 0:
		err = errors.New("remote hook takes a shell command in Command, without Args")
	case remote == nil:
		err = errors.New("remote hook execution is unavailable")
	default:
		_, err = remote(ctx, c.Command)
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}

	return err
}
