package main

import (
	"github.com/Sn0wo2/sshw/pkg/plugin"
)

type installed map[string]plugin.Loaded

func (items installed) Auth() plugin.Authentication {
	local, _ := items["login"].Instance.(plugin.Login)
	remote, _ := items["prompt"].Instance.(plugin.Prompt)
	return plugin.Authentication{Login: local, Prompt: remote}
}
