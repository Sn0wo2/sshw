package transformer

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"fmt"
	"io"
	"maps"
	"strconv"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
)

type tabbyFormat struct{}

type tabbyOptions struct {
	Host, Port     string
	User           *string
	PrivateKeys    []string `yaml:"privateKeys"`
	JumpHost       string   `yaml:"jumpHost"`
	ProxyCommand   string   `yaml:"proxyCommand"`
	SOCKSProxyHost string   `yaml:"socksProxyHost"`
	HTTPProxyHost  string   `yaml:"httpProxyHost"`
}

func (tabbyFormat) Parse(input io.Reader) ([]Target, error) {
	type profileOptions struct {
		Options map[string]yaml.Node
	}

	type profile struct {
		ID, Name, Type, Group string
		Options               map[string]yaml.Node
	}

	var document struct {
		Profiles        []profile
		ProfileDefaults map[string]profileOptions `yaml:"profileDefaults"`
		Groups          []struct {
			ID       string
			Defaults map[string]profileOptions
		}
	}

	var root yaml.Node
	if err := yaml.NewDecoder(input).Decode(&root); err != nil {
		return nil, err
	}

	static := len(root.Content) == 1 && root.Content[0].Kind == yaml.SequenceNode

	destination := any(&document)
	if static {
		destination = &document.Profiles
	}

	if err := root.Decode(destination); err != nil {
		return nil, err
	}

	groups := make(map[string]map[string]yaml.Node, len(document.Groups))
	for _, group := range document.Groups {
		groups[group.ID] = group.Defaults["ssh"].Options
	}

	var (
		targets []Target
		jumps   []string
	)

	taken := map[string]int{}
	profiles := map[string]string{}
	profileNames := map[string]string{}
	explicitIDs := map[string]string{}

	for _, profile := range document.Profiles {
		if !static && profile.Type != "ssh" {
			continue
		}

		options, err := decodeTabbyOptions(document.ProfileDefaults["ssh"].Options, groups[profile.Group], profile.Options)
		if err != nil {
			return nil, fmt.Errorf("tabby profile %q: %w", profile.Name, err)
		}

		host := strings.TrimSpace(options.Host)

		command := options.ProxyCommand
		if trimmed := strings.TrimSpace(command); trimmed == "" || strings.EqualFold(trimmed, "none") {
			command = ""
		}

		jump := strings.TrimSpace(options.JumpHost)

		switch {
		case command != "":
			jump = ""
		case jump != "":
		case options.SOCKSProxyHost != "":
			return nil, fmt.Errorf("tabby profile %q uses an unsupported SOCKS proxy", profile.Name)
		case options.HTTPProxyHost != "":
			return nil, fmt.Errorf("tabby profile %q uses an unsupported HTTP proxy", profile.Name)
		}

		if host == "" && command == "" {
			continue
		}

		label := strings.TrimSpace(profile.Name)

		alias := strings.Map(func(c rune) rune {
			if invalidJumpCharacter(c) {
				return '-'
			}

			return c
		}, firstNonempty(label, host, "ssh"))
		if strings.HasPrefix(alias, "-") || strings.EqualFold(alias, "none") {
			alias = "ssh-" + alias
		}

		name := uniqueName(taken, alias, "ssh")

		if label != "" {
			if _, exists := profileNames[label]; exists {
				profileNames[label] = ""
			} else {
				profileNames[label] = name
			}
		}

		target, err := options.target(name, cmp.Or(host, name), command)
		if err != nil {
			return nil, err
		}

		id := profile.ID

		if static {
			id = tabbyID(profile.Name)

			if profile.ID != "" {
				if _, exists := explicitIDs[profile.ID]; exists {
					explicitIDs[profile.ID] = ""
				} else {
					explicitIDs[profile.ID] = name
				}
			}
		}

		if id != "" {
			if _, exists := profiles[id]; exists {
				return nil, fmt.Errorf("tabby has duplicate profile ID %q", id)
			}

			profiles[id] = name
		}

		targets = append(targets, Target{Name: name, Options: target})
		jumps = append(jumps, jump)
	}

	for i, jump := range jumps {
		if jump == "" {
			continue
		}

		name := targets[i].Name

		resolved, exists := profiles[jump]
		if !exists {
			resolved, exists = explicitIDs[jump]
			if exists && resolved == "" {
				return nil, fmt.Errorf("tabby profile %q references an ambiguous SSH jump profile ID %q", name, jump)
			}
		}

		if !exists {
			resolved, exists = profileNames[jump]
			if exists && resolved == "" {
				return nil, fmt.Errorf("tabby profile %q references an ambiguous SSH jump profile name %q", name, jump)
			}
		}

		if !exists {
			if _, isName := taken[jump]; !isName {
				return nil, fmt.Errorf("tabby profile %q references a missing SSH jump profile %q", name, jump)
			}

			resolved = jump
		}

		targets[i].Options["proxyjump"] = []string{resolved}
	}

	return targets, nil
}

func (tabbyFormat) Marshal(targets []Target) ([]byte, error) {
	type options struct {
		Host         string   `yaml:"host"`
		User         string   `yaml:"user"`
		Port         uint64   `yaml:"port,omitempty"`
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
		if representable(target.Name) {
			names[target.Name] = struct{}{}
		}
	}

	document := struct {
		Version  int       `yaml:"version"`
		Profiles []profile `yaml:"profiles"`
	}{Version: 8, Profiles: make([]profile, 0, len(targets))}

	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}

		item := profile{ID: tabbyID(target.Name), Name: target.Name, Type: "ssh", Options: options{
			Host:        cmp.Or(first(target.Options, "hostname"), target.Name),
			User:        first(target.Options, "user"),
			PrivateKeys: target.Options["identityfile"],
		}}

		if port := first(target.Options, "port"); port != "" {
			number, err := strconv.ParseUint(port, 10, 16)
			if err != nil || number == 0 {
				return nil, fmt.Errorf("tabby profile %q has invalid port", target.Name)
			}

			item.Options.Port = number
		}

		if command := first(target.Options, "proxycommand"); strings.TrimSpace(command) != "" && !strings.EqualFold(strings.TrimSpace(command), "none") {
			if strings.ContainsRune(command, '%') {
				return nil, fmt.Errorf("tabby profile %q cannot preserve OpenSSH ProxyCommand percent tokens", target.Name)
			}

			item.Options.ProxyCommand = command
		}

		if jump := first(target.Options, "proxyjump"); jump != "" && !strings.EqualFold(jump, "none") {
			if item.Options.ProxyCommand != "" {
				return nil, fmt.Errorf("tabby profile %q cannot export both ProxyJump and ProxyCommand", target.Name)
			}

			if strings.ContainsFunc(jump, invalidJumpCharacter) || strings.HasPrefix(jump, "-") {
				return nil, fmt.Errorf("tabby profile %q requires a single unqualified SSH jump profile", target.Name)
			}

			if _, isTarget := names[jump]; !isTarget {
				return nil, fmt.Errorf("tabby profile %q references a jump profile %q that is not exported", target.Name, jump)
			}

			item.Options.JumpHost = tabbyID(jump)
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

func (options tabbyOptions) target(name, host, command string) (map[string][]string, error) {
	target := map[string][]string{"hostname": {host}}
	if options.User != nil {
		target["user"] = []string{*options.User}
	}

	if port := strings.TrimSpace(options.Port); port != "" && port != "0" {
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return nil, fmt.Errorf("tabby profile %q has invalid port", name)
		}

		target["port"] = []string{port}
	}

	for _, path := range options.PrivateKeys {
		if strings.TrimSpace(path) == "" {
			continue
		}

		path = strings.TrimPrefix(path, "file://")
		if path == "" || strings.Contains(path, "://") || strings.ContainsFunc(path, unicode.IsControl) || strings.Contains(path, "-----BEGIN ") {
			return nil, fmt.Errorf("tabby profile %q has an invalid private key path", name)
		}

		target["identityfile"] = append(target["identityfile"], path)
	}

	if command != "" {
		target["proxycommand"] = []string{command}
	}

	return target, nil
}

func decodeTabbyOptions(layers ...map[string]yaml.Node) (tabbyOptions, error) {
	fields := map[string]yaml.Node{
		"user": {Kind: yaml.ScalarNode, Tag: "!!str", Value: "root"},
		"port": {Kind: yaml.ScalarNode, Tag: "!!int", Value: "22"},
	}
	for _, layer := range layers {
		maps.Copy(fields, layer)
	}

	node := yaml.Node{Kind: yaml.MappingNode}
	for key, value := range fields {
		node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: key}, &value)
	}

	var options tabbyOptions
	if err := node.Decode(&options); err != nil {
		return tabbyOptions{}, err
	}

	return options, nil
}

func tabbyID(name string) string {
	return fmt.Sprintf("file-config:%x", sha256.Sum256([]byte(name)))
}
