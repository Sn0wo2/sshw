package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/plugins/bar"
	"github.com/Sn0wo2/sshw/internal/plugins/credentials"
	"github.com/Sn0wo2/sshw/internal/plugins/hooks"
	"github.com/Sn0wo2/sshw/internal/plugins/login"
	"github.com/Sn0wo2/sshw/internal/plugins/login/askpass"
	"github.com/Sn0wo2/sshw/internal/plugins/prompt"
	"github.com/Sn0wo2/sshw/internal/plugins/renderer"
	"github.com/Sn0wo2/sshw/internal/scp"
	"github.com/Sn0wo2/sshw/internal/session"
	"github.com/Sn0wo2/sshw/internal/ssh"

	"github.com/Sn0wo2/caelum"
	"github.com/spf13/cobra"
)

type application struct {
	config  config.Config
	plugins map[string]plugin.Loaded
	auth    plugin.Authentication
}

func main() {
	formatter := caelum.DefaultFormatter()
	formatter.ShowPath = false

	cfg := caelum.DefaultConfig()
	cfg.Writer = os.Stderr
	cfg.DisableCaller = true
	cfg.Stacktrace = []caelum.Level{}
	cfg.Writers[0].Compact = &formatter

	if _, err := caelum.Init(cfg); err != nil {
		panic(err)
	}

	code, err := func() (int, error) {
		args := os.Args[1:]

		readConfig := sync.OnceValues(config.Load)
		load := sync.OnceValues(func() (application, error) {
			cfg, err := readConfig()
			if err != nil {
				return application{}, err
			}

			definitions := []plugin.Definition{
				login.Definition(),
				prompt.Definition(),
				{Metadata: plugin.Metadata{ID: "renderer", Description: "Render terminal widgets"}, New: func() *plugin.Capabilities { return &plugin.Capabilities{Display: &renderer.Renderer{}} }},
				{Metadata: plugin.Metadata{ID: "bar", Description: "Display command output in the terminal footer", Needs: []string{"renderer"}}, New: func() *plugin.Capabilities { return &plugin.Capabilities{Footer: &bar.Bar{}} }},
				hooks.Definition(),
				credentials.Definition(cfg.CredentialCommand),
				{Metadata: plugin.Metadata{ID: "config", Description: "Inspect sshw authentication settings", DefaultOn: true}},
			}

			plugins := make(map[string]plugin.Loaded, len(definitions))
			explicit := make(map[string]bool, len(definitions))

			for _, definition := range definitions {
				meta := definition.Metadata
				if _, exists := plugins[meta.ID]; meta.ID == "" || exists {
					return application{}, fmt.Errorf("invalid or duplicate plugin ID %q", meta.ID)
				}

				settings := cfg.Plugin(meta.ID)

				enabled, set, err := settings.Enabled()
				if err != nil {
					return application{}, err
				}

				if set {
					explicit[meta.ID] = true
				} else {
					enabled = meta.DefaultOn
				}

				plugins[meta.ID] = plugin.Loaded{Metadata: meta, Config: settings, Enabled: enabled}
			}

			var enable func(string)

			enable = func(id string) {
				for _, need := range plugins[id].Metadata.Needs {
					if item, ok := plugins[need]; ok && !explicit[need] && !item.Enabled {
						item.Enabled = true
						plugins[need] = item

						enable(need)
					}
				}
			}

			for _, definition := range definitions {
				if plugins[definition.Metadata.ID].Enabled {
					enable(definition.Metadata.ID)
				}
			}

			for _, definition := range definitions {
				item := plugins[definition.Metadata.ID]
				if !item.Enabled {
					continue
				}

				for _, need := range item.Metadata.Needs {
					if !plugins[need].Enabled {
						return application{}, fmt.Errorf("plugin %q requires enabled plugin %q", item.Metadata.ID, need)
					}
				}

				if definition.New != nil {
					item.Instance = definition.New()
					plugins[item.Metadata.ID] = item
				}
			}

			var auth plugin.Authentication
			if credentials := plugins["credential"].Instance; credentials != nil {
				auth.Credentials = credentials.Credentials
			}

			if login := plugins["login"].Instance; login != nil {
				auth.Login = login.Login
			}

			if prompt := plugins["prompt"].Instance; prompt != nil {
				auth.Prompt = prompt.Prompt
			}

			return application{config: cfg, plugins: plugins, auth: auth}, nil
		})

		loadAuth := func() (plugin.Authentication, config.Config, error) {
			app, err := load()

			return app.auth, app.config, err
		}

		if handled, err := askpass.Handle(args); handled {
			return 0, err
		}

		program, err := scp.LoadProgram()
		if err != nil {
			return 1, err
		}

		quiet, override := false, ""

		var reconnect ssh.Reconnect

		if program != nil {
			quiet, override = program.Quiet, program.SSH
		}

	options:
		for ; program == nil && len(args) > 0; args = args[1:] {
			switch {
			case args[0] == "-q" || args[0] == "--quiet":
				quiet = true
			case args[0] == "--reconnect" || strings.HasPrefix(args[0], "--reconnect="):
				_, mode, inline := strings.Cut(args[0], "=")
				if !inline {
					mode = string(ssh.ReconnectFresh)
					if len(args) > 1 && (ssh.Reconnect(args[1]) == ssh.ReconnectFresh || ssh.Reconnect(args[1]) == ssh.ReconnectTmux) {
						args = args[1:]
						mode = args[0]
					}
				}

				reconnect = ssh.Reconnect(mode)
				if reconnect != ssh.ReconnectFresh && reconnect != ssh.ReconnectTmux {
					return 1, errors.New("--reconnect expects fresh or tmux")
				}
			case args[0] == "--ssh-path" || strings.HasPrefix(args[0], "--ssh-path="):
				_, path, inline := strings.Cut(args[0], "=")
				if !inline && len(args) > 1 {
					args = args[1:]
					path = args[0]
				}

				if path == "" {
					return 1, errors.New("--ssh-path requires an OpenSSH executable")
				}

				resolved, err := exec.LookPath(path)
				if err != nil {
					return 1, err
				}

				override = resolved
			default:
				break options
			}
		}

		sshPath := func(host string) (string, error) {
			if override != "" {
				return override, nil
			}

			cfg, err := readConfig()
			if err != nil {
				return "", err
			}

			path := cfg.SSHBinPath
			if host != "" {
				for _, entry := range cfg.Hosts {
					if entry.SSHBinPath != "" && strings.EqualFold(entry.Host, host) {
						path = entry.SSHBinPath

						break
					}
				}
			}

			if path == "" {
				return "", nil
			}

			return exec.LookPath(path)
		}

		dispatch := ""
		if len(args) > 0 {
			dispatch = args[0]
		}

		env := scp.Environment{SSHPath: sshPath, Quiet: quiet, Load: loadAuth}

		if program != nil {
			return program.Run(args, env)
		}

		if dispatch == "scp" {
			if reconnect != "" {
				return 1, errors.New("--reconnect applies only to interactive SSH shells")
			}

			return scp.Run(args[1:], env, override)
		}

		encode := func(cmd *cobra.Command, value any) error {
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")

			return encoder.Encode(value)
		}

		root := &cobra.Command{
			Use:          "sshw [--quiet] [--ssh-path PATH] [--reconnect[=fresh|tmux]] [OpenSSH options...] HOST [COMMAND...]",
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
  sshw --reconnect=fresh user@host Reconnect to a new shell after connection loss.
  sshw --reconnect=tmux user@host  Resume the same shell using remote tmux.
  sshw scp [options] SRC... DST   Copy files through sshw (see sshw scp --help).
  Put sshw options first: --ssh-path PATH selects OpenSSH; --quiet (or a
  leading -q) quiets sshw. Set SSHBinPath in ~/.ssh/sshw/config.toml to keep
  the executable choice.
  Auto-reconnect works only for interactive shells. Ctrl+] cancels;
  input is discarded while waiting to reconnect.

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

		credentials := &cobra.Command{Use: "credential", Short: "Manage saved credentials"}
		for _, action := range [...]struct{ name, summary string }{
			{"set", "Save or replace a credential"},
			{"delete", "Delete a saved credential"},
		} {
			credentials.AddCommand(&cobra.Command{
				Use: action.name + " NAME", Short: action.summary, Args: cobra.ExactArgs(1),
				RunE: func(_ *cobra.Command, args []string) error {
					app, err := enabled("credential")
					if err != nil {
						return err
					}

					store := app.plugins["credential"].Instance.Credentials
					if action.name == "set" {
						return store.Set(args[0], quiet)
					}

					return store.Delete(args[0])
				},
			})
		}

		configInfo := &cobra.Command{Use: "config", Short: "Inspect sshw authentication settings"}
		configInfo.AddCommand(&cobra.Command{
			Use: "explain [OpenSSH options...] HOST", Short: "Print the matching authentication settings as JSON", DisableFlagParsing: true,
			RunE: func(cmd *cobra.Command, args []string) error {
				if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
					return cmd.Help()
				}

				app, err := enabled("config")
				if err != nil {
					return err
				}

				host, index := ssh.Arguments(args).Destination()
				if host == "" || index != len(args)-1 {
					return errors.New("config explain expects OpenSSH options followed by one destination")
				}

				rules, err := app.auth.ForHost(host, true, app.config)
				if err != nil {
					return err
				}

				return encode(cmd, rules.Explain())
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
			credentials,
			configInfo,
			plugins,
		)

		if command, _, _ := root.Find([]string{dispatch}); dispatch == "" || dispatch == "-h" || dispatch == "--help" ||
			command != nil && command != root && command.Name() != "help" {
			if reconnect != "" && dispatch != "-h" && dispatch != "--help" {
				return 1, errors.New("--reconnect applies only to interactive SSH shells")
			}

			if override != "" && dispatch != "-h" && dispatch != "--help" {
				return 0, errors.New("--ssh-path applies only to SSH invocations")
			}

			root.SetArgs(args)

			return 0, root.Execute()
		}

		sshArgs := ssh.Arguments(args)

		executable, err := sshPath(sshArgs.ExecutableDestination())
		if err != nil {
			return 1, err
		}

		if executable == "" {
			executable = "ssh"
		}

		if host, _ := sshArgs.Destination(); host == "" {
			if reconnect != "" {
				return 1, errors.New("--reconnect applies only to interactive SSH shells")
			}

			return ssh.RunNative(exec.Command(executable, sshArgs...)) //nolint:gosec // G204: runs the selected OpenSSH client.
		}

		app, err := load()
		if err != nil {
			return 1, err
		}

		return session.RunInteractive(sshArgs, executable, quiet, app.auth, app.config, app.plugins["renderer"], app.plugins["bar"], app.plugins["hooks"], reconnect)
	}()
	if err != nil {
		_ = caelum.Error("sshw", caelum.Err(err))

		if code == 0 {
			code = 1
		}
	}

	_ = caelum.Close()

	os.Exit(code)
}
