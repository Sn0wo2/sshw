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

	"github.com/Sn0wo2/ordo"
	"github.com/Sn0wo2/ordo/format"
	"github.com/pelletier/go-toml/v2"
)

var jsonOptions = []jsonv2.Options{json.DefaultOptionsV1(), jsonv2.RejectUnknownMembers(true)}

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

func (c Config) Plugin(id string) PluginConfig {
	return PluginConfig{id: id, format: c.format, settings: c.Plugins[id]}
}

func (c Config) HostPlugin(host Host, id string) PluginConfig {
	return PluginConfig{id: id, format: c.format, settings: host.Plugins[id]}
}

type PluginConfig struct {
	id       string
	format   string
	settings map[string]any
}

func (c PluginConfig) Enabled() (enabled, explicit bool, err error) {
	value, upper := c.settings["Enabled"]

	lower, lowerSet := c.settings["enabled"]
	if !upper && !lowerSet {
		return false, false, nil
	}

	if !upper {
		value = lower
	}

	enabled, ok := value.(bool)
	if !ok || upper && lowerSet {
		return false, false, fmt.Errorf("plugin %q needs a single boolean Enabled field", c.id)
	}

	return enabled, true, nil
}

func (c PluginConfig) Overlay(local PluginConfig) (PluginConfig, bool) {
	if len(local.settings) == 0 {
		return c, false
	}

	settings := make(map[string]any, len(c.settings)+len(local.settings))
	maps.Copy(settings, c.settings)
	maps.Copy(settings, local.settings)
	local.settings = settings

	return local, true
}

func DecodePlugin[T any](c PluginConfig, dst *T) error {
	settings := c.settings
	_, upper := settings["Enabled"]

	_, lower := settings["enabled"]
	if upper || lower {
		settings = maps.Clone(settings)
		delete(settings, "Enabled")
		delete(settings, "enabled")
	}

	if len(settings) == 0 {
		return nil
	}

	var (
		data []byte
		err  error
	)

	if c.format == ".json" {
		if data, err = json.Marshal(settings); err == nil {
			err = jsonv2.Unmarshal(data, dst, jsonOptions...)
		}
	} else if data, err = toml.Marshal(settings); err == nil {
		err = toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(dst)
	}

	if err != nil {
		return fmt.Errorf("plugin %q: %w", c.id, err)
	}

	return nil
}

func DecodeScopedPlugin[G, H any](global, host PluginConfig, settings *G, local *H) (bool, error) {
	if enabled, explicit, err := host.Enabled(); err != nil || explicit && !enabled {
		return false, err
	}

	if err := DecodePlugin(global, settings); err != nil {
		return false, err
	}

	return true, DecodePlugin(host, local)
}
