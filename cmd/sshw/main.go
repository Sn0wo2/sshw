package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/interactive"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/plugins/bar"
	"github.com/Sn0wo2/sshw/internal/plugins/configinfo"
	"github.com/Sn0wo2/sshw/internal/plugins/credentials"
	"github.com/Sn0wo2/sshw/internal/plugins/hooks"
	"github.com/Sn0wo2/sshw/internal/plugins/login"
	"github.com/Sn0wo2/sshw/internal/plugins/login/askpass"
	"github.com/Sn0wo2/sshw/internal/plugins/prompt"
	"github.com/Sn0wo2/sshw/internal/plugins/renderer"
	"github.com/Sn0wo2/sshw/internal/scp"
	"github.com/Sn0wo2/sshw/internal/ssh"

	"github.com/Sn0wo2/caelum"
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

	code, err := run(os.Args[1:])
	if err != nil {
		_ = caelum.Error("sshw", caelum.Err(err))

		if code == 0 {
			code = 1
		}
	}

	_ = caelum.Close()

	os.Exit(code)
}

func run(args []string) (int, error) {
	readConfig := sync.OnceValues(config.Load)
	load := sync.OnceValues(func() (application, error) {
		cfg, err := readConfig()
		if err != nil {
			return application{}, err
		}

		plugins, err := plugin.Load(cfg.Plugin, login.Definition(), prompt.Definition(), renderer.Definition(),
			bar.Definition(), hooks.Definition(), credentials.Definition(), configinfo.Definition())
		if err != nil {
			return application{}, err
		}

		local, _ := plugins["login"].Instance.(plugin.Login)
		remote, _ := plugins["prompt"].Instance.(plugin.Prompt)

		return application{config: cfg, plugins: plugins, auth: plugin.Authentication{Login: local, Prompt: remote}}, nil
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
	if program != nil {
		quiet, override = program.Quiet, program.SSH
	}

options:
	for ; program == nil && len(args) > 0; args = args[1:] {
		switch {
		case args[0] == "-q" || args[0] == "--quiet":
			quiet = true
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
		return scp.Run(args[1:], env, override)
	}

	root := newRoot(load, quiet)

	if command, _, _ := root.Find([]string{dispatch}); dispatch == "" || dispatch == "-h" || dispatch == "--help" ||
		command != nil && command != root && command.Name() != "help" {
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
		return sshArgs.Native(executable)
	}

	app, err := load()
	if err != nil {
		return 1, err
	}

	return interactive.Run(sshArgs, executable, quiet, app.auth, app.config, app.plugins["renderer"], app.plugins["bar"], app.plugins["hooks"])
}
