package main

import (
	"encoding/json"
	"fmt"

	"github.com/Sn0wo2/sshw/internal/credential"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/plugin"

	"github.com/spf13/cobra"
)

func newRoot(load func() (application, error), quiet bool) *cobra.Command {
	root := &cobra.Command{
		Use:          "sshw [-q|--quiet] [--ssh-path PATH] [ssh arguments...]",
		Short:        "Run OpenSSH with optional credentials and a terminal footer",
		SilenceUsage: true, SilenceErrors: true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
		Long: `OpenSSH reads its own SSH configuration. sshw plugin settings live in
~/.ssh/sshw/config.toml or ~/.ssh/sshw/config.json (TOML takes precedence).

Set SSHBinPath globally or for an exact [[Hosts]] alias, or pass
--ssh-path PATH before SSH arguments to override it.
OpenSSH manages connection multiplexing according to its own configuration.

Credential automation trusts matched prompts; enable it only for trusted hosts.`,
		Run: func(cmd *cobra.Command, _ []string) { _ = cmd.Help() },
	}
	root.SetHelpCommand(&cobra.Command{Hidden: true})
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
