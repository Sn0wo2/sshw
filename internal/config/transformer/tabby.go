package transformer

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
)

// tabbyID reproduces the identifier Tabby derives for file-provided profiles.
func tabbyID(name string) string {
	return fmt.Sprintf("file-config:%x", sha256.Sum256([]byte(name)))
}

// ParseTabby reads Tabby terminal profiles: a document with a profiles list or
// a bare sequence. Profiles of other types and SSH profiles without a host are
// skipped; jump hosts resolve by profile id or target name; privateKeys and
// proxyCommand are carried over. No credential secrets are read.
func ParseTabby(input io.Reader) (Targets, error) {
	type profile struct {
		ID, Name, Type string
		Options        struct {
			Host, User, Port string
			PrivateKeys      []string `yaml:"privateKeys"`
			JumpHost         string   `yaml:"jumpHost"`
			ProxyCommand     string   `yaml:"proxyCommand"`
		}
	}
	var document struct {
		Profiles []profile
	}
	var root yaml.Node
	if err := yaml.NewDecoder(input).Decode(&root); err != nil {
		return nil, err
	}
	if len(root.Content) == 1 && root.Content[0].Kind == yaml.SequenceNode {
		if err := root.Decode(&document.Profiles); err != nil {
			return nil, err
		}
		for i := range document.Profiles {
			document.Profiles[i].Type = "ssh"
			document.Profiles[i].ID = tabbyID(document.Profiles[i].Name)
		}
	} else if err := root.Decode(&document); err != nil {
		return nil, err
	}
	var targets Targets
	taken := map[string]struct{}{}
	position := map[string]int{}
	profiles := map[string]string{}
	names := map[string]struct{}{}
	jumps := map[string]string{}
	for _, profile := range document.Profiles {
		options := profile.Options
		host := strings.TrimSpace(options.Host)
		if profile.Type != "ssh" || host == "" {
			continue
		}
		name := uniqueName(taken, profile.Name, host)
		target := map[string][]string{"hostname": {host}}
		if options.User != "" {
			target["user"] = []string{options.User}
		}
		if port := strings.TrimSpace(options.Port); port != "" && port != "0" {
			if _, err := strconv.ParseUint(port, 10, 16); err != nil {
				return nil, fmt.Errorf("Tabby profile %q has invalid port", name)
			}
			target["port"] = []string{port}
		}
		for _, path := range options.PrivateKeys {
			if strings.TrimSpace(path) == "" {
				continue
			}
			path = strings.TrimPrefix(path, "file://")
			if path == "" || strings.Contains(path, "://") || strings.ContainsFunc(path, unicode.IsControl) || strings.Contains(path, "-----BEGIN ") {
				return nil, fmt.Errorf("Tabby profile %q has an invalid private key path", name)
			}
			target["identityfile"] = append(target["identityfile"], path)
		}
		if command := strings.TrimSpace(options.ProxyCommand); command != "" {
			target["proxycommand"] = []string{command}
		}
		if profile.ID != "" {
			if _, exists := profiles[profile.ID]; exists {
				return nil, fmt.Errorf("Tabby has duplicate profile ID %q", profile.ID)
			}
			profiles[profile.ID] = name
		}
		if jump := strings.TrimSpace(options.JumpHost); jump != "" {
			jumps[name] = jump
		}
		taken[name] = struct{}{}
		names[name] = struct{}{}
		position[name] = len(targets)
		targets = append(targets, Target{Name: name, Options: target})
	}
	for name, jump := range jumps {
		resolved, exists := profiles[jump]
		if !exists {
			if _, isName := names[jump]; !isName {
				return nil, fmt.Errorf("Tabby profile %q references a missing SSH jump profile %q", name, jump)
			}
			resolved = jump
		}
		targets[position[name]].Options["proxyjump"] = []string{resolved}
	}
	return targets, nil
}

// MarshalTabby writes targets as a Tabby profiles document. Jump targets are
// referenced by the identifier derived from their name; wildcard and negation
// Host patterns are skipped.
func MarshalTabby(targets Targets) ([]byte, error) {
	type options struct {
		Host         string   `yaml:"host"`
		User         string   `yaml:"user,omitempty"`
		Port         string   `yaml:"port,omitempty"`
		PrivateKeys  []string `yaml:"privateKeys,omitempty"`
		JumpHost     string   `yaml:"jumpHost,omitempty"`
		ProxyCommand string   `yaml:"proxyCommand,omitempty"`
	}
	type profile struct {
		ID      string  `yaml:"id"`
		Name    string  `yaml:"name"`
		Type    string  `yaml:"type"`
		Options options `yaml:"options"`
	}
	names := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		names[target.Name] = struct{}{}
	}
	document := struct {
		Profiles []profile `yaml:"profiles"`
	}{Profiles: make([]profile, 0, len(targets))}
	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}
		item := profile{ID: tabbyID(target.Name), Name: target.Name, Type: "ssh"}
		item.Options.Host = first(target.Options, "hostname")
		if item.Options.Host == "" {
			item.Options.Host = target.Name
		}
		item.Options.User = first(target.Options, "user")
		item.Options.Port = first(target.Options, "port")
		item.Options.PrivateKeys = target.Options["identityfile"]
		item.Options.ProxyCommand = first(target.Options, "proxycommand")
		if jump := first(target.Options, "proxyjump"); jump != "" {
			item.Options.JumpHost = jump
			if _, isTarget := names[jump]; isTarget {
				item.Options.JumpHost = tabbyID(jump)
			}
		}
		document.Profiles = append(document.Profiles, item)
	}
	var buffer bytes.Buffer
	encoder := yaml.NewEncoder(&buffer)
	encoder.SetIndent(2)
	if err := encoder.Encode(document); err != nil {
		return nil, err
	}
	if err := encoder.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}
