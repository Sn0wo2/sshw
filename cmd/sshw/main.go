package main

import (
	"os"
	"sync"

	"github.com/Sn0wo2/sshw/internal/askpass"
	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/interactive"
	"github.com/Sn0wo2/sshw/internal/logging"
	"github.com/Sn0wo2/sshw/internal/session"
	"github.com/Sn0wo2/sshw/internal/session/local"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/plugins/login"
	"github.com/Sn0wo2/sshw/plugins/prompt"
	"github.com/Sn0wo2/sshw/plugins/renderer"
	"github.com/Sn0wo2/sshw/plugins/stats"

	"github.com/Sn0wo2/caelum"
)

type application struct {
	plugins installed
	config  config.Config
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if handled, err := askpass.Handle(args); handled {
		if err != nil {
			logging.Logger.Error("sshw", caelum.Field{Key: "error", Value: err})
			return 1
		}
		return 0
	}
	loader := plugin.Loader{
		login.Definition(),
		prompt.Definition(),
		renderer.Definition(),
		stats.Definition(),
		{Metadata: plugin.Metadata{ID: "session", Description: "Manage persistent OpenSSH sessions", DefaultOn: true}, Defaults: map[string]any{"DetachKey": "Ctrl+Alt+D"}},
		{Metadata: plugin.Metadata{ID: "credential", Description: "Manage saved credentials", DefaultOn: true}},
		{Metadata: plugin.Metadata{ID: "config", Description: "Explain effective OpenSSH configuration", DefaultOn: true}},
	}
	loadConfig := func() (config.Config, error) { return config.Load(loader.Defaults()) }
	load := sync.OnceValues(func() (application, error) {
		cfg, err := loadConfig()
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
	if len(args) == 1 && args[0] == local.DaemonFlag {
		app, err := load()
		if err == nil {
			err = app.plugins.Require("session")
		}
		if err == nil {
			err = session.Serve(app.plugins.Auth(), loadConfig)
		}
		if err != nil {
			logging.Logger.Error("sshw", caelum.Field{Key: "error", Value: err})
			return 1
		}
		return 0
	}
	quiet := false
	for len(args) > 0 && (args[0] == "-q" || args[0] == "--quiet") {
		quiet = true
		args = args[1:]
	}
	dispatch := ""
	if len(args) > 0 {
		dispatch = args[0]
	}
	switch dispatch {
	case "--help", "credential", "session", "config", "plugin":
	default:
		sshArgs := ssh.Arguments(args)
		var code int
		var err error
		if sshArgs.NativeOnly() {
			code, err = sshArgs.Native()
		} else {
			var app application
			app, err = load()
			if err == nil {
				code, err = interactive.Run(sshArgs, quiet, app.plugins.Auth(), app.config, app.plugins["renderer"], app.plugins["stats"], app.plugins["session"])
			}
		}
		if err != nil {
			logging.Logger.Error("sshw", caelum.Field{Key: "error", Value: err})
			if code == 0 {
				code = 1
			}
		}
		return code
	}
	code := 0
	root := newRoot(load, quiet, &code)
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		logging.Logger.Error("sshw", caelum.Field{Key: "error", Value: err})
		if code == 0 {
			code = 1
		}
	}
	return code
}
