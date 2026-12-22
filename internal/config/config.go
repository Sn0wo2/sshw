package config

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"

	"github.com/veynu/nodus"
	"github.com/veynu/nodus/key"

	"github.com/Sn0wo2/ordo"
	"github.com/Sn0wo2/ordo/format"
	"github.com/pelletier/go-toml/v2"
)

var jsonOptions = []jsonv2.Options{json.DefaultOptionsV1(), jsonv2.RejectUnknownMembers(true)}

type Activate func(...string) error

var (
	Args        = key.New[[]string]("sshw", "args")
	CurrentHost = key.New[Host]("ssh", "host")
	Quiet       = key.New[bool]("sshw", "quiet")
)

type Config struct {
	SSHBinPath        string
	Hosts             []Host
	CredentialCommand []string
	Plugins           map[string]map[string]any
	format            string
}

type Host struct {
	Host          string
	SSHBinPath    string
	HostRegex     string
	HostnameRegex string
	Plugins       map[string]map[string]any
}

func Load() (Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Config{}, err
	}

	loader := ordo.Loader[Config]{Formats: []format.Format[Config]{
		format.NewFormatter[Config]("TOML", []string{".toml"}, 0, func(data []byte, dst any) error {
			return toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(dst)
		}, toml.Marshal),
		format.JSON[Config](jsonOptions...),
	}}

	cfg, path, err := loader.Load(filepath.Join(home, ".ssh", "sshw", "config.toml"))
	if errors.Is(err, os.ErrNotExist) {
		return Config{}, nil
	}

	if err == nil && len(cfg.CredentialCommand) > 0 && !filepath.IsAbs(cfg.CredentialCommand[0]) {
		err = errors.New("CredentialCommand requires an absolute executable path")
	}

	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}

	cfg.format = filepath.Ext(path)

	return *cfg, nil
}

func Enabled(id string, settings map[string]any) (enabled, explicit bool, err error) {
	for _, name := range [...]string{"Enabled", "enabled"} {
		if value, ok := settings[name]; ok {
			var valid bool

			enabled, valid = value.(bool)
			if !valid || explicit {
				return false, false, fmt.Errorf("plugin %q needs a single boolean Enabled field", id)
			}

			explicit = true
		}
	}

	return enabled, explicit, nil
}

func Decode(ctx *nodus.Context, id string, global, local any) (bool, error) {
	cfg, err := ctx.Require[Config]()
	if err != nil {
		return false, err
	}

	host, _ := ctx.Lookup(CurrentHost)

	base, overrides := cfg.Plugins[id], host.Plugins[id]
	if enabled, explicit, err := Enabled(id, overrides); err != nil || explicit && !enabled || global == nil {
		return false, err
	}

	decode := func(settings map[string]any, dst any) error {
		if local != nil {
			settings = maps.Clone(settings)
		}

		delete(settings, "Enabled")
		delete(settings, "enabled")

		if len(settings) == 0 {
			return nil
		}

		var (
			data []byte
			err  error
		)
		if cfg.format == ".json" {
			if data, err = json.Marshal(settings); err == nil {
				err = jsonv2.Unmarshal(data, dst, jsonOptions...)
			}
		} else if data, err = toml.Marshal(settings); err == nil {
			err = toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(dst)
		}

		if err != nil {
			return fmt.Errorf("plugin %q: %w", id, err)
		}

		return nil
	}

	if local == nil {
		merged := make(map[string]any, len(base)+len(overrides))
		maps.Copy(merged, base)
		maps.Copy(merged, overrides)

		return true, decode(merged, global)
	}

	if err := decode(base, global); err != nil {
		return false, err
	}

	return true, decode(overrides, local)
}
