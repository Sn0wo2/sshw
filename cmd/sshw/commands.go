package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Sn0wo2/sshw/internal/credential"
	"github.com/Sn0wo2/sshw/internal/session"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/plugin"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func newRoot(load func() (application, error), quiet bool, share func(string) error) *cobra.Command {
	root := &cobra.Command{
		Use:          "sshw [OpenSSH arguments...]",
		Short:        "OpenSSH with optional live terminal sharing",
		SilenceUsage: true, SilenceErrors: true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
		Long: `sshw HOST           Open SSH normally.
sshw share HOST     Open SSH and print a private ticket.
sshw attach         In a local PTY, enter the ticket to control the same shell.
sshw revoke         Enter the ticket to end sharing without closing SSH.

Share only with trusted agents: they inherit your shell's privileges.
Use --ssh-path PATH before HOST or share to choose an OpenSSH binary.`,
		Run: func(cmd *cobra.Command, _ []string) { _ = cmd.Help() },
	}
	root.SetHelpCommand(&cobra.Command{Hidden: true})
	root.AddCommand(&cobra.Command{
		Use: "share HOST", Short: "Open SSH and print a private ticket", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error { return share(args[0]) },
	})

	for _, action := range []struct{ name, summary string }{
		{"attach", "Enter a ticket to control the live shell (Ctrl+] detaches)"},
		{"revoke", "Enter a ticket to end sharing without closing SSH"},
	} {
		root.AddCommand(&cobra.Command{
			Use: action.name, Short: action.summary, Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				fd := int(os.Stdin.Fd())
				if !term.IsTerminal(fd) {
					return fmt.Errorf("sshw %s requires a local terminal; enter the ticket at the hidden prompt", action.name)
				}

				if _, err := fmt.Fprint(cmd.ErrOrStderr(), "Ticket (hidden): "); err != nil {
					return err
				}

				ticket, err := term.ReadPassword(fd)
				defer clear(ticket)

				_, _ = fmt.Fprintln(cmd.ErrOrStderr())

				if err != nil {
					return err
				}

				return session.Attach(ticket, action.name == "revoke", os.Stdin, cmd.OutOrStdout())
			},
		})
	}
	credentials := &cobra.Command{Use: "credential", Short: "Manage stored credentials"}
	credentials.AddCommand(&cobra.Command{
		Use: "set NAME", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			app, err := load()
			if err != nil {
				return err
			}
			return credential.Store(app.config.CredentialCommand).Set(args[0], quiet)
		},
	}, &cobra.Command{
		Use: "delete NAME", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			app, err := load()
			if err != nil {
				return err
			}
			return credential.Store(app.config.CredentialCommand).Delete(args[0])
		},
	})
	configuration := &cobra.Command{Use: "config", Short: "Inspect sshw settings"}
	configuration.AddCommand(&cobra.Command{
		Use: "explain [ssh options...] HOST", DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
				return cmd.Help()
			}
			app, err := load()
			if err != nil {
				return err
			}
			result, err := ssh.Arguments(args).Explain(app.plugins.Auth(), app.config)
			if err != nil {
				return err
			}
			return encode(cmd, result)
		},
	})
	for _, cmd := range []*cobra.Command{credentials, configuration} {
		cmd.PersistentPreRunE = func(_ *cobra.Command, _ []string) error {
			app, err := load()
			if err != nil {
				return err
			}
			if !app.plugins[cmd.Name()].Enabled {
				return fmt.Errorf("plugin %q is disabled", cmd.Name())
			}
			return nil
		}
	}
	plugins := &cobra.Command{Use: "plugin", Short: "Inspect built-in plugins"}
	plugins.AddCommand(&cobra.Command{
		Use: "list", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			app, err := load()
			if err != nil {
				return err
			}
			list := make(map[string]info, len(app.plugins))
			for id, item := range app.plugins {
				list[id] = info{item.Metadata, item.Enabled}
			}
			return encode(cmd, list)
		},
	})
	root.AddCommand(credentials, configuration, plugins)
	return root
}

func encode(cmd *cobra.Command, value any) error {
	encoder := json.NewEncoder(cmd.OutOrStdout())
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

type info struct {
	plugin.Metadata
	Enabled bool
}
