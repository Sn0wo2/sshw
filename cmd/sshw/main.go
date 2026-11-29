package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/Sn0wo2/sshw/internal/askpass"
	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/interactive"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/plugins/bar"
	"github.com/Sn0wo2/sshw/plugins/login"
	"github.com/Sn0wo2/sshw/plugins/prompt"
	"github.com/Sn0wo2/sshw/plugins/renderer"

	"github.com/Sn0wo2/caelum"
)

type application struct {
	plugins installed
	config  config.Config
}

func main() {
	formatter := caelum.DefaultFormatter()
	formatter.ShowPath = false
	cfg := caelum.DefaultConfig()
	cfg.Writer = os.Stderr
	cfg.DisableCaller = true
	cfg.Stacktrace = []caelum.Level{}
	cfg.Writers[0].Compact = &formatter
	cfg.Writers[0].Stacktrace = []caelum.Level{}
	if _, err := caelum.Init(cfg); err != nil {
		panic(err)
	}
	code := run(os.Args[1:])
	_ = caelum.Close()
	os.Exit(code)
}

func run(args []string) int {
	if handled, err := askpass.Handle(args); handled {
		if err != nil {
			caelum.Error("sshw", caelum.Err(err))
			return 1
		}
		return 0
	}
	loader := plugin.Loader{
		login.Definition(),
		prompt.Definition(),
		renderer.Definition(),
		bar.Definition(),
		{Metadata: plugin.Metadata{ID: "credential", Description: "Manage saved credentials", DefaultOn: true}},
		{Metadata: plugin.Metadata{ID: "config", Description: "Explain effective OpenSSH configuration", DefaultOn: true}},
	}
	readConfig := sync.OnceValues(func() (config.Config, error) { return config.Load(loader.Defaults()) })
	load := sync.OnceValues(func() (application, error) {
		cfg, err := readConfig()
		if err != nil {
			return application{}, err
		}
		items, err := loader.Load(cfg.Plugin)
		if err != nil {
			return application{}, err
		}
		plugins := make(installed, len(items))
		for _, item := range items {
			plugins[item.Metadata.ID] = item
		}
		return application{plugins: plugins, config: cfg}, nil
	})
	quiet := false
	override := ""
options:
	for len(args) > 0 {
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
				_ = caelum.Error("sshw", caelum.Err(errors.New("--ssh-path requires an OpenSSH executable")))

				return 1
			}

			resolved, err := exec.LookPath(path)
			if err != nil {
				caelum.Error("sshw", caelum.Err(err))
				return 1
			}

			override = resolved
		default:
			break options
		}
		args = args[1:]
	}
	dispatch := ""
	if len(args) > 0 {
		dispatch = args[0]
	}

	runSSH := func(sshArgs ssh.Arguments, share bool) (int, error) {
		executable := override
		if executable == "" {
			cfg, err := readConfig()
			if err != nil {
				return 1, err
			}

			path := cfg.SSHBinPath
			if host := sshArgs.ExecutableDestination(); host != "" {
				for _, entry := range cfg.Hosts {
					if entry.SSHBinPath != "" && strings.EqualFold(entry.Host, host) {
						path = entry.SSHBinPath
						break
					}
				}
			}

			executable = "ssh"
			if path != "" {
				executable, err = exec.LookPath(path)
				if err != nil {
					return 1, err
				}
			}
		}

		if !share && sshArgs.NativeOnly() {
			return sshArgs.Native(executable)
		}

		app, err := load()
		if err != nil {
			return 1, err
		}

		return interactive.Run(sshArgs, executable, quiet, share, app.plugins.Auth(), app.config, app.plugins["renderer"], app.plugins["bar"])
	}

	var (
		code int
		err  error
	)

	switch dispatch {
	case "", "-h", "--help", "share", "attach", "revoke", "credential", "config", "plugin":
		if override != "" && dispatch != "share" && dispatch != "-h" && dispatch != "--help" {
			err = errors.New("--ssh-path applies only to SSH invocations")

			break
		}

		root := newRoot(load, quiet, func(host string) error {
			var shareErr error

			code, shareErr = runSSH(ssh.Arguments{host}, true)

			return shareErr
		})
		root.SetArgs(args)
		err = root.Execute()
	default:
		code, err = runSSH(ssh.Arguments(args), false)
	}

	if err != nil {
		caelum.Error("sshw", caelum.Err(err))

		if code == 0 {
			code = 1
		}
	}

	return code
}
