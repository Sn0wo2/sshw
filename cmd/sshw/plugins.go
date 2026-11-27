package main

import (
	"encoding/json"
	"fmt"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/plugins/login"
	"github.com/Sn0wo2/sshw/plugins/prompt"
	"github.com/Sn0wo2/sshw/plugins/renderer"
	"github.com/Sn0wo2/sshw/plugins/stats"

	"github.com/spf13/cobra"
)

type installed map[string]plugin.Loaded

func loadPlugins() (installed, error) {
	loader := plugin.Loader{
		login.Definition(),
		prompt.Definition(),
		renderer.Definition(),
		stats.Definition(),
		{Metadata: plugin.Metadata{ID: "session", Description: "Manage persistent OpenSSH sessions", DefaultOn: true}},
		{Metadata: plugin.Metadata{ID: "credential", Description: "Manage saved credentials", DefaultOn: true}},
		{Metadata: plugin.Metadata{ID: "config", Description: "Explain effective OpenSSH configuration", DefaultOn: true}},
	}
	cfg, err := config.Load(loader.Defaults())
	if err != nil {
		return nil, err
	}
	items, err := loader.Load(cfg.Plugin)
	if err != nil {
		return nil, err
	}
	result := make(installed, len(items))
	for _, item := range items {
		result[item.Metadata.ID] = item
	}
	return result, nil
}

func (items installed) Auth() plugin.Authentication {
	local, _ := items["login"].Instance.(plugin.Login)
	remote, _ := items["prompt"].Instance.(plugin.Prompt)
	return plugin.Authentication{Login: local, Prompt: remote}
}

func (items installed) Require(id string) error {
	if !items[id].Enabled {
		return fmt.Errorf("plugin %q is disabled", id)
	}
	return nil
}

func pluginCommand(load func() (installed, error)) *cobra.Command {
	root := &cobra.Command{Use: "plugin", Short: "Inspect built-in plugins"}
	type info struct {
		plugin.Metadata
		Enabled bool
	}
	for _, operation := range []string{"list", "info"} {
		usage, args := operation, cobra.NoArgs
		if operation == "info" {
			usage, args = "info ID", cobra.ExactArgs(1)
		}
		root.AddCommand(&cobra.Command{
			Use: usage, Args: args,
			RunE: func(cmd *cobra.Command, args []string) error {
				items, err := load()
				if err != nil {
					return err
				}
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				if operation == "info" {
					item, ok := items[args[0]]
					if !ok {
						return fmt.Errorf("unknown plugin %q", args[0])
					}
					return encoder.Encode(info{item.Metadata, item.Enabled})
				}
				list := make(map[string]info, len(items))
				for id, item := range items {
					list[id] = info{item.Metadata, item.Enabled}
				}
				return encoder.Encode(list)
			},
		})
	}
	return root
}
