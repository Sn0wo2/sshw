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
	executable := "ssh"
	customSSH := false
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
			var err error
			if path == "" {
				err = errors.New("--ssh-path requires an OpenSSH executable")
			} else {
				executable, err = exec.LookPath(path)
			}
			if err != nil {
				caelum.Error("sshw", caelum.Err(err))
				return 1
			}
			customSSH = true
		default:
			break options
		}
		args = args[1:]
	}
	dispatch := ""
	if len(args) > 0 {
		dispatch = args[0]
	}
	switch dispatch {
	case "--help", "credential", "config", "plugin":
	default:
		sshArgs := ssh.Arguments(args)
		var code int
		var err error
		if !customSSH {
			var cfg config.Config
			cfg, err = readConfig()
			if err == nil {
				path := cfg.SSHBinPath
				host := sshArgs.ExecutableDestination()
				for _, entry := range cfg.Hosts {
					if host != "" && entry.SSHBinPath != "" && strings.EqualFold(entry.Host, host) {
						path = entry.SSHBinPath
						break
					}
				}
				if path != "" {
					executable, err = exec.LookPath(path)
				}
			}
		}
		if err != nil {
			code = 1
		} else if sshArgs.NativeOnly() {
			code, err = sshArgs.Native(executable)
		} else {
			var app application
			app, err = load()
			if err == nil {
				code, err = interactive.Run(sshArgs, executable, quiet, app.plugins.Auth(), app.config, app.plugins["renderer"], app.plugins["bar"])
			}
		}
		if err != nil {
			caelum.Error("sshw", caelum.Err(err))
			if code == 0 {
				code = 1
			}
		}
		return code
	}
	if customSSH && dispatch != "--help" {
		caelum.Error("sshw", caelum.String("error", "--ssh-path applies only to SSH invocations"))
		return 1
	}
	root := newRoot(load, quiet)
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		caelum.Error("sshw", caelum.Err(err))
		return 1
	}
	return 0
}
