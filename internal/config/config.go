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

	"github.com/Sn0wo2/sshw/internal/plugin"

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
		format.NewFormatter[Config]("TOML", []string{".toml"}, 0, decodeTOML, toml.Marshal),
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

func (c Config) Plugin(id string) plugin.Config {
	return pluginConfig{id: id, format: c.format, settings: c.Plugins[id]}
}

func (c Config) HostPlugin(host Host, id string) plugin.Config {
	return pluginConfig{id: id, format: c.format, settings: host.Plugins[id]}
}

func (c Config) ScopePlugin(host Host, item plugin.Loaded) (plugin.Loaded, error) {
	if !item.Enabled {
		return item, nil
	}

	id := item.Metadata.ID
	local := pluginConfig{id: id, format: c.format, settings: host.Plugins[id]}

	enabled, explicit, err := local.Enabled()

	switch {
	case err != nil:
		return item, err
	case explicit && !enabled:
		item.Enabled, item.Instance = false, nil
	case len(local.settings) != 0:
		settings := make(map[string]any, len(c.Plugins[id])+len(local.settings))
		maps.Copy(settings, c.Plugins[id])
		maps.Copy(settings, local.settings)
		local.settings = settings
		item.Config = local
	}

	return item, nil
}

func decodeTOML(data []byte, dst any) error {
	return toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(dst)
}

type pluginConfig struct {
	id       string
	format   string
	settings map[string]any
}

func (c pluginConfig) Enabled() (bool, bool, error) {
	value, upper := c.settings["Enabled"]

	lower, hasLower := c.settings["enabled"]
	if !upper && !hasLower {
		return false, false, nil
	}

	if !upper {
		value = lower
	}

	enabled, ok := value.(bool)
	if !ok || upper && hasLower {
		return false, false, fmt.Errorf("plugin %q needs a single boolean Enabled field", c.id)
	}

	return enabled, true, nil
}

func (c pluginConfig) Decode(dst any) error {
	settings := maps.Clone(c.settings)
	delete(settings, "Enabled")
	delete(settings, "enabled")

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
		err = decodeTOML(data, dst)
	}

	if err != nil {
		return fmt.Errorf("plugin %q: %w", c.id, err)
	}

	return nil
}
