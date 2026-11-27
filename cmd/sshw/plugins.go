package main

import (
	"fmt"

	"github.com/Sn0wo2/sshw/pkg/plugin"
)

type installed map[string]plugin.Loaded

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
