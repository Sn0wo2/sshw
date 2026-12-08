package main

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Sn0wo2/sshw/internal/credential"
	"github.com/Sn0wo2/sshw/internal/expect"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/plugins/configinfo"
	"github.com/Sn0wo2/sshw/internal/plugins/credentials"
	"github.com/Sn0wo2/sshw/internal/session"
	"github.com/Sn0wo2/sshw/internal/ssh"

	"github.com/spf13/cobra"
)

func newRoot(load func() (application, error), quiet bool) *cobra.Command {
	root := &cobra.Command{
		Use:          "sshw [--quiet] [--ssh-path PATH] [OpenSSH options...] HOST [COMMAND...]",
		Short:        "OpenSSH with local access to live shells",
		SilenceUsage: true, SilenceErrors: true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
		Run:               func(cmd *cobra.Command, _ []string) { _ = cmd.Help() },
	}

	defaultHelp := root.HelpFunc()
	root.SetHelpFunc(func(cmd *cobra.Command, args []string) {
		if cmd != root {
			defaultHelp(cmd, args)

			return
		}

		_, _ = fmt.Fprintln(cmd.OutOrStdout(), `sshw runs OpenSSH and lets you attach to a live shell locally.

Connect:
  sshw user@host                  Open a shell and print its Session ID.
  sshw -p 2222 user@host uptime   Pass options and a command to OpenSSH.
  sshw -G user@host               Show OpenSSH's effective configuration.
  sshw scp [options] SRC... DST   Copy files through sshw (see sshw scp --help).
  Put sshw options first: --ssh-path PATH selects OpenSSH; --quiet (or a
  leading -q) quiets sshw. Set SSHBinPath in ~/.ssh/sshw/config.toml to keep
  the executable choice.

Host trust:
  OpenSSH controls host verification and connection sharing. For first use,
  use StrictHostKeyChecking=ask and verify each displayed fingerprint
  against a trusted source before accepting it. OpenSSH reads jump hosts'
  options from their respective Host entries. Automatic ProxyJump passwords
  require keyboard-interactive authentication to be disabled or excluded
  by PreferredAuthentications for the destination and each jump host.

Attach from the same OS account (replace ID with the printed Session ID):
  sshw list                       List live local sessions as JSON.
  sshw attach ID                  Use the live shell. Ctrl+] detaches.
  printf 'pwd\n' | sshw attach ID   Run a command from a pipe.
  sshw revoke ID                  End local access without closing SSH.
  Attach shows new output only. After piped input ends, three seconds
  without output detaches. On Windows, press Ctrl+C twice within one second
  in the original terminal to stop a stuck SSH client.

Manage:
  sshw credential set NAME        Save or replace a credential.
  sshw credential delete NAME    Delete a saved credential.
  sshw config explain HOST        Show matching authentication settings.
  sshw plugin list                List built-in plugins and enabled states.
  sshw COMMAND --help             Show help for a subcommand.`)
	})
	root.SetHelpCommand(&cobra.Command{Hidden: true})

	enabled := func(id string) (application, error) {
		app, err := load()
		if err == nil && !app.plugins[id].Enabled {
			err = fmt.Errorf("plugin %q is disabled", id)
		}

		return app, err
	}

	plugins := &cobra.Command{Use: "plugin", Short: "Inspect built-in plugins"}
	plugins.AddCommand(&cobra.Command{
		Use: "list", Short: "Print plugin metadata and enabled states as JSON", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			app, err := load()
			if err != nil {
				return err
			}

			list := make(map[string]any, len(app.plugins))
			for id, item := range app.plugins {
				list[id] = struct {
					plugin.Metadata

					Enabled bool
				}{item.Metadata, item.Enabled}
			}

			return encode(cmd, list)
		},
	})

	root.AddCommand(
		&cobra.Command{
			Use: "list", Short: "List live local sessions as JSON", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				items, err := session.List()
				if err != nil {
					return err
				}

				return encode(cmd, items)
			},
		},
		&cobra.Command{
			Use: "attach ID", Short: "Access a live shell", Args: cobra.ExactArgs(1),
			Long: `Access a live shell from the same OS account. Press Ctrl+] to detach.
With piped input, sshw detaches after stdin closes and no output arrives for
three seconds. Detaching leaves the shell open.`,
			RunE: func(_ *cobra.Command, args []string) error { return session.Attach(args[0]) },
		},
		&cobra.Command{
			Use: "revoke ID", Short: "End local access without closing SSH", Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error { return session.Revoke(args[0]) },
		},
		credentials.Command(
			func(name string) error {
				app, err := enabled("credential")
				if err != nil {
					return err
				}

				return credential.Store(app.config.CredentialCommand).Set(name, quiet)
			},
			func(name string) error {
				app, err := enabled("credential")
				if err != nil {
					return err
				}

				return credential.Store(app.config.CredentialCommand).Delete(name)
			},
		),
		configinfo.Command(func(args []string) (any, error) {
			app, err := enabled("config")
			if err != nil {
				return nil, err
			}

			host, index := ssh.Arguments(args).Destination()
			if host == "" || index != len(args)-1 {
				return nil, errors.New("config explain expects OpenSSH options followed by one destination")
			}

			rules, err := expect.Load(host, true, app.auth, app.config)
			if err != nil {
				return nil, err
			}

			return rules.Explain(), nil
		}, encode),
		plugins,
	)

	return root
}

func encode(cmd *cobra.Command, value any) error {
	encoder := json.NewEncoder(cmd.OutOrStdout())
	encoder.SetIndent("", "  ")

	return encoder.Encode(value)
}
