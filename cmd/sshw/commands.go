package main

import (
	"encoding/json"
	"fmt"

	"github.com/Sn0wo2/sshw/internal/credential"
	"github.com/Sn0wo2/sshw/internal/session/client"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/plugin"

	"github.com/spf13/cobra"
)

func newRoot(load func() (application, error), quiet bool, code *int) *cobra.Command {
	root := &cobra.Command{
		Use:          "sshw [-q|--quiet] [ssh arguments...]",
		Short:        "Run OpenSSH with optional credentials and persistent sessions",
		SilenceUsage: true, SilenceErrors: true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
		Long: `Expect and plugin configuration: ~/.ssh/sshw/config.toml or ~/.ssh/sshw/config.json (TOML takes precedence).
{"Hosts":[{"Host":"alias","Prompts":[{"Pattern":"Password: $","Credential":"name","Hint":" [Enter to autofill]","Triggers":["\r","\n","\r\n"]}],"Login":[{"Pattern":"password: $","Mode":"auto","Credential":"name"}]}]}
Prompts and Login use explicitly configured Go regexps. Mode defaults to manual.
Manual Prompts with a Credential can set Triggers to exact terminal input sequences; Hint is optional.
Auto Login uses SSH_ASKPASS, requires preverified host keys and disables keyboard-interactive authentication.
Remote prompt rules trust terminal output; enable only for trusted destinations.
Limit bounds credential submissions per rule per connection (PromptLimit defaults to 1).
Optional Timeout limits how long a rule can match after setup (for example, "30s").
Optional CredentialCommand: absolute executable and fixed arguments, followed
by get|set|delete sshw NAME. Secrets use stdin/stdout, without a newline.
With redirected input and no remote TTY, Expect can answer stdin prompts
only until stdin reaches EOF. For terminal prompts or prompts after EOF,
request a remote TTY with ssh -tt.
Local PTY mode combines stdout and stderr. With redirected input and a
requested remote TTY, SSH uses pipes locally and EOF sends Ctrl-D to the
remote terminal. This requires canonical input and the default EOF key.
Persistent sessions require a POSIX shell on the remote host.`,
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
	configuration := &cobra.Command{Use: "config", Short: "Inspect effective SSH wrapper configuration"}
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
