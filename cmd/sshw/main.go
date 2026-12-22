package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"github.com/veynu/nodus"
	"github.com/veynu/nodus/plugin"

	"github.com/Sn0wo2/sshw/internal/config"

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
	"github.com/Sn0wo2/sshw/internal/utils"

	"github.com/Sn0wo2/caelum"
	"github.com/spf13/cobra"
)

func main() {
	formatter := caelum.DefaultFormatter()
	formatter.ShowPath = false

	cfg := caelum.DefaultConfig()
	cfg.Writer = os.Stderr
	cfg.DisableCaller = true
	cfg.Stacktrace = []caelum.Level{}
	cfg.Writers[0].Compact = &formatter

	ctx := nodus.New(nodus.Options{ErrorHandler: utils.HandleError})
	if _, err := caelum.Init(cfg); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		_ = ctx.Close()

		os.Exit(1)
	}

	code, err := func() (int, error) {
		args := os.Args[1:]
		if handled, err := askpass.Handle(ctx.With(config.Args, args)); handled {
			return 0, err
		}

		readConfig := sync.OnceValues(config.Load)

		var manager *plugin.Manager

		const storeSummary = "Manage saved credentials"

		type builtin struct {
			id, summary string
			defaultOn   bool
			factory     plugin.Factory
		}

		builtins := []builtin{
			{"credential", storeSummary, true, func() plugin.Plugin { return credentials.Store{} }},
			{"login", "Fill OpenSSH password and passphrase prompts", true, func() plugin.Plugin { return &login.Login{} }},
			{"prompt", "Respond to user-defined remote prompts", true, func() plugin.Plugin { return prompt.Prompt{} }},
			{"config", "Inspect sshw authentication settings", true, func() plugin.Plugin {
				return plugin.Func(func(c *nodus.Context) error {
					_, err := c.Provide[ssh.Inspect](ssh.ForHost)

					return err
				})
			}},
			{"renderer", "Render terminal widgets", false, func() plugin.Plugin { return &renderer.Renderer{} }},
			{"hooks", "Run local or remote commands on session start and attach", false, func() plugin.Plugin { return plugin.Func(hooks.Enable) }},
		}
		if bar.Factory != nil {
			builtins = append(builtins, builtin{"bar", "Display command output in the terminal footer", false, bar.Factory})
		}

		load := func(wanted ...string) error {
			cfg, err := readConfig()
			if err != nil {
				return err
			}

			if _, err := ctx.Provide(cfg); err != nil {
				return err
			}

			manager = plugin.New(ctx)

			barOn, _, err := config.Enabled("bar", cfg.Plugins["bar"])
			if err != nil {
				return err
			}

			if barOn && bar.Factory == nil {
				return errors.New("bar is unavailable in this build (enable sshw_bar)")
			}

			for _, item := range builtins {
				id := item.id

				on, explicit, err := config.Enabled(id, cfg.Plugins[id])
				if err != nil {
					return err
				}

				if !explicit {
					on = item.defaultOn || id == "renderer" && barOn
				}

				if id == "renderer" && barOn && !on {
					return errors.New(`plugin "bar" requires enabled plugin "renderer"`)
				}

				if len(wanted) > 0 && (!on || !slices.Contains(wanted, id)) {
					continue
				}

				if err := manager.RegisterFactory(id, item.factory); err != nil {
					return err
				}

				if on {
					if err := manager.Enable(id); err != nil {
						return err
					}
				}
			}

			return nil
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

		ctx.Set(config.Quiet, quiet)
		ctx.Set(config.Args, args)
		ctx.Set(ssh.Binary, override)
		ctx.Set(ssh.Mode, reconnect)

		if program != nil || dispatch == "scp" {
			if _, err := ctx.Provide[ssh.ResolvePath](sshPath); err != nil {
				return 1, err
			}

			if _, err := ctx.Provide[config.Activate](load); err != nil {
				return 1, err
			}

			if program != nil {
				return scp.Run(ctx.With(scp.Request, program))
			}

			if reconnect != "" {
				return 1, errors.New("--reconnect applies only to interactive SSH shells")
			}

			return scp.Run(ctx.With(config.Args, args[1:]))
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
`+scp.Help+`  Put sshw options first: --ssh-path PATH selects OpenSSH; --quiet (or a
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

		inspection := &cobra.Command{Use: "plugin", Short: "Inspect built-in plugins"}
		inspection.AddCommand(&cobra.Command{
			Use: "list", Short: "Print plugin metadata and enabled states as JSON", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				if err := load(); err != nil {
					return err
				}

				list := make(map[string]any, len(builtins))
				for _, item := range builtins {
					id := item.id
					state, _ := manager.State(id)

					var needs []string
					if id == "bar" {
						needs = []string{"renderer"}
					}

					list[id] = struct {
						ID, Description    string
						Needs              []string
						DefaultOn, Enabled bool
					}{id, item.summary, needs, item.defaultOn, state == plugin.Enabled}
				}

				return encode(cmd, list)
			},
		})

		credentialCmd := &cobra.Command{Use: "credential", Short: storeSummary}
		for _, action := range [...]struct{ name, summary string }{
			{"set", "Save or replace a credential"},
			{"delete", "Delete a saved credential"},
		} {
			credentialCmd.AddCommand(&cobra.Command{
				Use: action.name + " NAME", Short: action.summary, Args: cobra.ExactArgs(1),
				RunE: func(_ *cobra.Command, args []string) error {
					if err := load("credential"); err != nil {
						return err
					}

					store, ok := ctx.Get[credentials.Store]()
					if !ok {
						return errors.New(`plugin "credential" is disabled`)
					}

					if action.name == "set" {
						return store.Set(ctx, args[0])
					}

					return store.Delete(ctx, args[0])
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

				if err := load("config", "credential", "login", "prompt"); err != nil {
					return err
				}

				explain, ok := ctx.Get[ssh.Inspect]()
				if !ok {
					return errors.New(`plugin "config" is disabled`)
				}

				host, index := ssh.Arguments(args).Destination()
				if host == "" || index != len(args)-1 {
					return errors.New("config explain expects OpenSSH options followed by one destination")
				}

				rules, err := explain(ctx.With(config.Quiet, true), host)
				if err != nil {
					return err
				}

				return encode(cmd, rules.Explanation)
			},
		})

		root.AddCommand(
			&cobra.Command{
				Use: "list", Short: "List live local sessions as JSON", Args: cobra.NoArgs,
				RunE: func(cmd *cobra.Command, _ []string) error {
					items, err := session.List(ctx)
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
				RunE: func(_ *cobra.Command, args []string) error { return session.Attach(ctx, args[0]) },
			},
			&cobra.Command{
				Use: "revoke ID", Short: "End local access without closing SSH", Args: cobra.ExactArgs(1),
				RunE: func(_ *cobra.Command, args []string) error { return session.Revoke(ctx, args[0]) },
			},
			credentialCmd,
			configInfo,
			inspection,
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

			return 0, root.ExecuteContext(ctx)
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

			return ssh.RunNative(ctx, exec.Command(executable, sshArgs...)) //nolint:gosec // G204: runs the selected OpenSSH client.
		}

		if _, err := ctx.Provide[config.Activate](load); err != nil {
			return 1, err
		}

		return session.RunInteractive(ctx.With(ssh.Binary, executable))
	}()
	if err != nil {
		_ = utils.HandleError(ctx, err)

		if code == 0 {
			code = 1
		}
	}

	if err := ctx.Close(); err != nil && code == 0 {
		code = 1
	}

	_ = caelum.Close()

	os.Exit(code)
}
