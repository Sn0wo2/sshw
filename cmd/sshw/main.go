package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"github.com/Sn0wo2/sshw/internal/askpass"
	"github.com/Sn0wo2/sshw/internal/credential"
	"github.com/Sn0wo2/sshw/internal/interactive"
	"github.com/Sn0wo2/sshw/internal/session"
	"github.com/Sn0wo2/sshw/internal/session/client"
	"github.com/Sn0wo2/sshw/internal/session/local"
	"github.com/Sn0wo2/sshw/internal/ssh"

	"github.com/spf13/cobra"
)

func main() {
	args := os.Args[1:]
	if handled, err := askpass.Handle(args); handled {
		if err != nil {
			os.Exit(1)
		}
		return
	}
	load := sync.OnceValues(loadPlugins)
	if len(args) == 1 && args[0] == local.DaemonFlag {
		items, err := load()
		if err == nil {
			err = items.Require("session")
		}
		if err == nil {
			err = session.Serve(items.Auth())
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "sshw:", err)
			os.Exit(1)
		}
		return
	}
	quiet := false
	for len(args) > 0 && (args[0] == "-q" || args[0] == "--quiet") {
		quiet = true
		args = args[1:]
	}
	root := &cobra.Command{
		Use:          "sshw [-q|--quiet] [--] [ssh arguments...]",
		Short:        "Run OpenSSH with optional credentials and persistent sessions",
		SilenceUsage: true, SilenceErrors: true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
		Long: `Expect and plugin configuration: ~/.ssh/sshw/config.toml or ~/.ssh/sshw/config.json (TOML takes precedence).
{"Hosts":[{"Host":"alias","Rules":[{"Kind":"password","Credential":"name","Limit":1}]}]}
Default kinds: password, passphrase, sudo, su.
PromptPatterns customizes named Go regexps; a rule's Pattern takes precedence.
Password/passphrase use SSH_ASKPASS and require preverified host keys.
They disable keyboard-interactive SSH authentication.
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
	for _, operation := range []string{"set", "delete"} {
		credentials.AddCommand(&cobra.Command{
			Use: operation + " NAME", Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				return credential.Command(operation, args[0], quiet)
			},
		})
	}
	code := 0
	sessions := &cobra.Command{Use: "session", Short: "Manage persistent SSH sessions"}
	var listJSON bool
	list := &cobra.Command{
		Use: "list", Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			var err error
			code, err = (client.Command{Operation: "list", JSON: listJSON}).Run()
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
				code, err = (client.Command{Operation: operation, Args: args, Quiet: quiet}).Run()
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
			items, err := load()
			if err != nil {
				return err
			}
			result, err := ssh.Arguments(args).Explain(items.Auth())
			if err != nil {
				return err
			}
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			return encoder.Encode(result)
		},
	})
	for _, cmd := range []*cobra.Command{credentials, sessions, configuration} {
		cmd.PersistentPreRunE = func(_ *cobra.Command, _ []string) error {
			items, err := load()
			if err != nil {
				return err
			}
			return items.Require(cmd.Name())
		}
	}
	root.AddCommand(credentials, sessions, configuration, pluginCommand(load))
	root.AddCommand(&cobra.Command{
		Use: "ssh-passthrough", Hidden: true, DisableFlagParsing: true,
		RunE: func(_ *cobra.Command, args []string) error {
			items, err := load()
			if err != nil {
				code = 1
				return err
			}
			code, err = interactive.Run(ssh.Arguments(args), quiet, items.Auth(), items["renderer"], items["stats"])
			return err
		},
	})
	if len(args) == 0 || (args[0] != "--help" && args[0] != "credential" && args[0] != "session" && args[0] != "config" && args[0] != "plugin") {
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		args = append([]string{"ssh-passthrough"}, args...)
	}
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "sshw:", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}
