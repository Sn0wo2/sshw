package sshconfig

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"time"
)

type Config struct {
	Hostname    string
	RequestTTY  string
	ControlPath string
}

func Resolve(cmd *exec.Cmd) (Config, error) {
	if cmd.Err != nil {
		return Config{}, cmd.Err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, cmd.Path, slices.Concat([]string{"-G"}, cmd.Args[min(1, len(cmd.Args)):])...)
	probe.Dir = cmd.Dir
	probe.Env = cmd.Env
	probe.WaitDelay = time.Second
	output, err := probe.Output()
	if err != nil {
		return Config{}, err
	}
	var config Config
	for line := range strings.SplitSeq(string(output), "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch key {
		case "hostname":
			config.Hostname = strings.TrimSpace(value)
		case "requesttty":
			config.RequestTTY = strings.TrimSpace(value)
		case "controlpath":
			config.ControlPath = strings.TrimSpace(value)
		}
	}
	return config, nil
}
