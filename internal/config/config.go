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

	"github.com/Sn0wo2/sshw/pkg/plugin"

	"github.com/Sn0wo2/ordo"
	"github.com/Sn0wo2/ordo/format"
	"github.com/pelletier/go-toml/v2"
)

type Config struct {
	Hosts             []Host
	CredentialCommand []string
	PromptPatterns    map[string]string
	PromptLimit       int
	Plugins           map[string]map[string]any
	pluginFormat      string
}

type pluginConfig struct {
	settings map[string]any
	format   string
	id       string
	present  bool
}

func (c Config) Plugin(id string) plugin.Config {
	settings, present := c.Plugins[id]
	return pluginConfig{settings: settings, format: c.pluginFormat, id: id, present: present}
}

func (c pluginConfig) Decode(dst any) (bool, error) {
	if !c.present {
		return false, nil
	}
	var err error
	if c.format == ".json" {
		var data []byte
		if data, err = json.Marshal(c.settings); err == nil {
			err = jsonv2.Unmarshal(data, dst, json.DefaultOptionsV1(), jsonv2.RejectUnknownMembers(true))
		}
	} else {
		var data []byte
		if data, err = toml.Marshal(c.settings); err == nil {
			err = toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(dst)
		}
	}
	if err != nil {
		return true, fmt.Errorf("plugin %q: %w", c.id, err)
	}
	return true, nil
}

type Host struct {
	Host          string
	HostRegex     string
	HostnameRegex string
	Rules         []Rule
}

type Rule struct {
	Kind       string
	Pattern    string
	Credential string
	Limit      int
	Timeout    string
}

func Directory() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh", "sshw"), nil
}

func Load(pluginDefaults map[string]map[string]any) (Config, error) {
	dir, err := Directory()
	if err != nil {
		return Config{}, err
	}
	loader := ordo.Loader[Config]{
		Default: &Config{
			Plugins:     pluginDefaults,
			PromptLimit: 1,
			PromptPatterns: map[string]string{
				"password":   `(?i)[^\r\n ]+@[^\r\n ]+'s password:[ \t]*$`,
				"passphrase": `(?i)enter passphrase for key [^\r\n]+:[ \t]*$`,
				"sudo":       `(?i)\[sudo\] password for [^\r\n]+:[ \t]*$`,
				"su":         `(?m)^Password:[ \t]*$`,
			},
		},
		Formats: []format.Format[Config]{
			format.NewFormatter[Config]("TOML", []string{".toml"}, 0, func(data []byte, dst any) error {
				return toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(dst)
			}, toml.Marshal),
			format.JSON[Config](json.DefaultOptionsV1(), jsonv2.RejectUnknownMembers(true)),
		},
		Merge: func(base *Config, f format.Format[Config], data []byte) (*Config, error) {
			defaults := base.Plugins
			base.Plugins = nil
			if err := f.Unmarshal(data, base); err != nil {
				return nil, err
			}
			if defaults == nil {
				return base, nil
			}
			for id, settings := range base.Plugins {
				if existing := defaults[id]; existing != nil {
					maps.Copy(existing, settings)
				} else {
					defaults[id] = settings
				}
			}
			base.Plugins = defaults
			return base, nil
		},
	}
	cfg, path, err := loader.Load(filepath.Join(dir, "config.toml"))
	if errors.Is(err, os.ErrNotExist) {
		return *loader.Default, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if len(cfg.CredentialCommand) > 0 && !filepath.IsAbs(cfg.CredentialCommand[0]) {
		return Config{}, fmt.Errorf("%s: CredentialCommand requires an absolute executable path", filepath.Base(path))
	}
	if cfg.PromptLimit < 1 {
		return Config{}, fmt.Errorf("%s: PromptLimit must be positive", filepath.Base(path))
	}
	cfg.pluginFormat = filepath.Ext(path)
	return *cfg, nil
}
