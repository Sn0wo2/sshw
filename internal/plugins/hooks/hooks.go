package hooks

import (
	"context"
	"errors"
	"os/exec"
	"slices"

	"github.com/Sn0wo2/caelum"
	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/utils"
)

type runner struct{}

func Definition() plugin.Definition {
	return plugin.Definition{
		Metadata: plugin.Metadata{ID: "hooks", Description: "Run local or remote commands on session start and attach"},
		New:      func() *plugin.Capabilities { return &plugin.Capabilities{Hooks: runner{}} },
	}
}

func (runner) BindSession(ctx context.Context, global, host config.PluginConfig, mux, destination string, remote func(context.Context, string) ([]byte, error)) (func(plugin.SessionEvent), error) {
	type command struct {
		Mode    string
		Command string
		Args    []string
	}

	settings := struct {
		Timeout           string
		OnStart, OnAttach []command
	}{Timeout: "2s"}

	var local struct{ OnStart, OnAttach []command }
	if enabled, err := config.DecodeScopedPlugin(global, host, &settings, &local); !enabled || err != nil {
		return nil, err
	}

	timeout, err := (utils.Duration{}).Positive("plugin hooks: Timeout", settings.Timeout)
	if err != nil {
		return nil, err
	}

	events := map[plugin.SessionEventKind][]command{
		plugin.SessionStarted:  slices.Concat(settings.OnStart, local.OnStart),
		plugin.SessionAttached: slices.Concat(settings.OnAttach, local.OnAttach),
	}

	return func(event plugin.SessionEvent) {
		if commands := events[event.Kind]; len(commands) != 0 {
			env := []string{"SSHW_SESSION_ID=" + event.ID, "SSHW_MUX_ID=" + mux, "SSHW_DESTINATION=" + destination}

			go func() {
				run := func(hook command) error {
					ctx, cancel := context.WithTimeout(ctx, timeout)
					defer cancel()

					var err error

					switch {
					case hook.Command == "":
						err = errors.New("hook Command is required")
					case hook.Mode == "" || hook.Mode == "local":
						cmd := exec.CommandContext(ctx, hook.Command, hook.Args...) //nolint:gosec // G204: hooks run user-configured commands.
						cmd.Env = append(cmd.Environ(), env...)
						err = cmd.Run()
					case hook.Mode != "remote":
						err = errors.New("hook Mode must be local or remote")
					case len(hook.Args) != 0:
						err = errors.New("remote hook takes a shell command in Command, without Args")
					case remote == nil:
						err = errors.New("remote hook execution is unavailable")
					default:
						_, err = remote(ctx, hook.Command)
					}

					if ctx.Err() != nil {
						return ctx.Err()
					}

					return err
				}

				for _, hook := range commands {
					if ctx.Err() != nil {
						return
					}

					if err := run(hook); err != nil {
						_ = caelum.Warn("hook command failed", caelum.String("event", string(event.Kind)), caelum.String("session", event.ID), caelum.Err(err))
					}
				}
			}()
		}
	}, nil
}
