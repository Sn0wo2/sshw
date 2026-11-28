package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/Sn0wo2/sshw/internal/config/transformer"
	"github.com/Sn0wo2/sshw/internal/credential"
	"github.com/Sn0wo2/sshw/internal/session/client"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/plugin"

	"github.com/spf13/cobra"
)

func newRoot(load func() (application, error), quiet bool, code *int) *cobra.Command {
	root := &cobra.Command{
		Use:          "sshw [-q|--quiet] [ssh arguments...]",
		Short:        "Run OpenSSH with optional credentials and shared terminals",
		SilenceUsage: true, SilenceErrors: true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
		Long: `OpenSSH reads its own SSH configuration. sshw plugin settings live in
~/.ssh/sshw/config.toml or ~/.ssh/sshw/config.json (TOML takes precedence).

On Windows, simultaneous interactive invocations with the same SSH arguments
share one shell while clients remain connected. Shared shells do not run
background commands or Stats. Explicit session open/exec requires a POSIX
shell on the remote host.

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
	sessions := &cobra.Command{Use: "session", Short: "Manage persistent SSH sessions"}
	var listJSON bool
	list := &cobra.Command{
		Use: "list", Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			var err error
			*code, err = (client.Command{Operation: "list", JSON: listJSON}).Run()
			return err
		},
	}
	list.Flags().BoolVar(&listJSON, "json", false, "Print JSON")
	sessions.AddCommand(list)
	for operation, usage := range map[string]string{
		"open": "ID [ssh arguments...]", "exec": "ID COMMAND [ssh arguments...]",
		"attach": "ID", "read": "ID", "close": "ID",
	} {
		validate := cobra.ExactArgs(1)
		if operation == "open" || operation == "exec" {
			minimum := 1
			if operation == "exec" {
				minimum = 2
			}
			validate = cobra.MinimumNArgs(minimum)
		}
		sessions.AddCommand(&cobra.Command{
			Use: operation + " " + usage, DisableFlagParsing: operation == "open" || operation == "exec",
			RunE: func(cmd *cobra.Command, args []string) error {
				if cmd.DisableFlagParsing && len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
					return cmd.Help()
				}
				if err := validate(cmd, args); err != nil {
					return err
				}
				var err error
				*code, err = (client.Command{Operation: operation, Args: args, Quiet: quiet}).Run()
				return err
			},
		})
	}
	configuration := &cobra.Command{Use: "config", Short: "Inspect sshw settings and convert connection lists"}
	var from, to, file string
	convert := &cobra.Command{
		Use: "convert FROM TO [FILE]", Args: cobra.MaximumNArgs(3),
		Short: "Convert connection lists",
		Long: `Read FILE or stdin and write the converted connection list to stdout.
This command does not load or modify runtime configuration.

Formats: csv, json, openssh, tabby, putty, kitty, winscp, winscp-reg,
termius, finalshell, electerm, windterm, xshell, securecrt, mobaxterm (INI/.mxtsessions).
Remote Desktop Manager: rdm (XML) and rdm-json.
Termius output is an OpenSSH config for Termius's SSH config importer.
Passwords and private key contents are not transferred. OpenSSH input
supports static Host blocks, not Include or Match.`,
		Example:           "  sshw config convert tabby openssh profiles.yaml > ssh_config",
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 0 {
				if len(args) < 2 || from != "" || to != "" || len(args) == 3 && file != "" {
					return fmt.Errorf("use convert FROM TO [FILE] or --from FORMAT --to FORMAT [-F FILE]")
				}
				from, to = args[0], args[1]
				if len(args) == 3 {
					file = args[2]
				}
			}
			source, err := transformer.Lookup(from)
			if err != nil {
				return err
			}
			destination, err := transformer.Lookup(to)
			if err != nil {
				return err
			}
			input := cmd.InOrStdin()
			if file != "" && file != "-" {
				sourceFile, err := os.Open(file)
				if err != nil {
					return err
				}
				defer sourceFile.Close()
				input = sourceFile
			}
			targets, err := source.Parse(input)
			if err != nil {
				return fmt.Errorf("read %s input: %w", from, err)
			}
			output, err := destination.Marshal(targets)
			if err != nil {
				return fmt.Errorf("write %s output: %w", to, err)
			}
			_, err = io.Copy(cmd.OutOrStdout(), bytes.NewReader(output))
			return err
		},
	}
	convert.Flags().StringVar(&from, "from", "", "Input format")
	convert.Flags().StringVar(&to, "to", "", "Output format")
	convert.Flags().StringVarP(&file, "input", "F", "", "Input file (default: stdin)")
	configuration.AddCommand(convert)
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
	for _, cmd := range []*cobra.Command{credentials, sessions, configuration} {
		cmd.PersistentPreRunE = func(_ *cobra.Command, _ []string) error {
			app, err := load()
			if err != nil {
				return err
			}
			return app.plugins.Require(cmd.Name())
		}
	}
	plugins := &cobra.Command{Use: "plugin", Short: "Inspect built-in plugins"}
	for _, operation := range []string{"list", "info"} {
		usage, validate := operation, cobra.NoArgs
		if operation == "info" {
			usage, validate = "info ID", cobra.ExactArgs(1)
		}
		plugins.AddCommand(&cobra.Command{
			Use: usage, Args: validate,
			RunE: func(cmd *cobra.Command, args []string) error {
				app, err := load()
				if err != nil {
					return err
				}
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				if operation == "info" {
					item, err := lookup(app, args[0])
					if err != nil {
						return err
					}
					return encoder.Encode(item)
				}
				list := make(map[string]info, len(app.plugins))
				for id, item := range app.plugins {
					list[id] = info{item.Metadata, item.Enabled}
				}
				return encoder.Encode(list)
			},
		})
	}
	root.AddCommand(credentials, sessions, configuration, plugins)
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

func lookup(app application, id string) (info, error) {
	item, ok := app.plugins[id]
	if !ok {
		return info{}, fmt.Errorf("unknown plugin %q", id)
	}
	return info{item.Metadata, item.Enabled}, nil
}
