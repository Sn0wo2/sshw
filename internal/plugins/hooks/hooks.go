package hooks

import (
	"context"
	"errors"
	"os/exec"
	"slices"

	"github.com/veynu/nodus"

	"github.com/Sn0wo2/caelum"
	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/ssh"

	"github.com/Sn0wo2/sshw/internal/utils"
)

func Enable(parent *nodus.Context) error {
	_, err := parent.Listen(func(connected ssh.Connected) error {
		ctx := connected.Context

		session, err := ctx.Require[*ssh.Managed]()
		if err != nil {
			return err
		}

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
		if enabled, err := config.Decode(ctx, "hooks", &settings, &local); !enabled || err != nil {
			return err
		}

		timeout, err := utils.PositiveDuration("plugin hooks: Timeout", settings.Timeout)
		if err != nil {
			return err
		}

		events := map[ssh.SessionEventKind][]command{
			ssh.SessionStarted:  slices.Concat(settings.OnStart, local.OnStart),
			ssh.SessionAttached: slices.Concat(settings.OnAttach, local.OnAttach),
		}

		_, err = ctx.Listen(func(event ssh.SessionEvent) error {
			if commands := events[event.Kind]; len(commands) != 0 {
				env := []string{"SSHW_SESSION_ID=" + event.ID, "SSHW_MUX_ID=" + connected.Mux, "SSHW_DESTINATION=" + connected.Destination}

				return ctx.Go(func(ctx context.Context) error {
					for _, hook := range commands {
						if ctx.Err() != nil {
							return ctx.Err()
						}

						task, cancel := context.WithTimeout(ctx, timeout)

						var err error

						switch {
						case hook.Command == "":
							err = errors.New("hook Command is required")
						case hook.Mode == "" || hook.Mode == "local":
							cmd := exec.CommandContext(task, hook.Command, hook.Args...) //nolint:gosec // G204: hooks run user-configured commands.
							cmd.Env = append(cmd.Environ(), env...)
							err = cmd.Run()
						case hook.Mode != "remote":
							err = errors.New("hook Mode must be local or remote")
						case len(hook.Args) != 0:
							err = errors.New("remote hook takes a shell command in Command, without Args")
						default:
							_, err = session.Exec(task, hook.Command)
						}

						if task.Err() != nil {
							err = task.Err()
						}

						cancel()

						if err != nil {
							_ = utils.HandleError(connected.Context, utils.WarningError{Message: "hook command failed", Fields: []caelum.Field{caelum.String("event", string(event.Kind)), caelum.String("session", event.ID), caelum.Err(err)}})
						}
					}

					return nil
				})
			}

			return nil
		})

		return err
	})

	return err
}
