package transformer

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
)

var opensshKeywords = map[string]string{
	"hostname": "HostName", "identityfile": "IdentityFile", "port": "Port",
	"proxycommand": "ProxyCommand", "proxyjump": "ProxyJump", "user": "User",
}

// ParseOpenSSH reads a static ssh_config file: Host blocks with their options.
// Multi-pattern Host lines become one target per pattern, and options are kept
// verbatim under lowercase keys, so openssh output round-trips unknown options
// too. Options outside a Host block, Match blocks and the Include directive
// are not supported.
func ParseOpenSSH(input io.Reader) (Targets, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}
	var targets Targets
	taken := map[string]struct{}{}
	var pending []*Target
	flush := func() {
		for _, target := range pending {
			targets = append(targets, *target)
		}
		pending = pending[:0]
	}
	apply := func(key, value string) error {
		key = strings.ToLower(key)
		if key == "port" {
			if n, err := strconv.ParseUint(value, 10, 16); err != nil || n == 0 {
				return fmt.Errorf("invalid port %q", value)
			}
		}
		for _, target := range pending {
			target.Options[key] = append(target.Options[key], value)
		}
		return nil
	}
	for number, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		keyword, args, ok := cutKeyword(line)
		if !ok {
			return nil, fmt.Errorf("openssh line %d: %s requires an argument", number+1, keyword)
		}
		switch strings.ToLower(keyword) {
		case "host":
			flush()
			patterns := strings.Fields(args)
			if len(patterns) == 0 {
				return nil, fmt.Errorf("openssh line %d: Host requires a pattern", number+1)
			}
			for _, pattern := range patterns {
				name := uniqueName(taken, pattern, pattern)
				taken[name] = struct{}{}
				pending = append(pending, &Target{Name: name, Options: map[string][]string{}})
			}
		case "match":
			return nil, fmt.Errorf("openssh line %d: Match blocks are not supported", number+1)
		case "include":
			return nil, fmt.Errorf("openssh line %d: Include is not supported", number+1)
		default:
			if len(pending) == 0 {
				return nil, fmt.Errorf("openssh line %d: options outside a Host block are not supported", number+1)
			}
			if key := strings.ToLower(keyword); key != "proxycommand" && opensshKeywords[key] != "" {
				args = unquote(args)
			}
			if err := apply(keyword, args); err != nil {
				return nil, fmt.Errorf("openssh line %d: %w", number+1, err)
			}
		}
	}
	flush()
	return targets, nil
}

// cutKeyword splits "Keyword value..." and also accepts the legacy
// "Keyword=value" form.
func cutKeyword(line string) (string, string, bool) {
	index := strings.IndexAny(line, " \t=")
	if index < 0 {
		return line, "", false
	}
	keyword, value := line[:index], strings.TrimSpace(line[index:])
	value = strings.TrimPrefix(value, "=")
	return keyword, strings.TrimSpace(value), value != ""
}

// unquote strips one pair of surrounding double quotes.
func unquote(value string) string {
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' && !strings.Contains(value[1:len(value)-1], "\"") {
		return value[1 : len(value)-1]
	}
	return value
}

// quoteSSH quotes a value that would otherwise split into several arguments;
// values containing quotes cannot be written.
func quoteSSH(value string) (string, error) {
	if !strings.ContainsAny(value, " \t\"") {
		return value, nil
	}
	if strings.Contains(value, "\"") {
		return "", fmt.Errorf("option value %q contains a quote and cannot be written", value)
	}
	return "\"" + value + "\"", nil
}

// MarshalOpenSSH writes targets as static ssh_config Host blocks: known
// options first in canonical order, then unknown options alphabetically in
// lowercase.
func MarshalOpenSSH(targets Targets) ([]byte, error) {
	var builder strings.Builder
	for _, target := range targets {
		builder.WriteString("Host " + target.Name + "\n")
		keys := slices.SortedFunc(maps.Keys(target.Options), func(a, b string) int {
			if c := rank(a) - rank(b); c != 0 {
				return c
			}
			return strings.Compare(a, b)
		})
		for _, key := range keys {
			for _, value := range target.Options[key] {
				if strings.ContainsAny(value, "\r\n\x00") {
					return nil, fmt.Errorf("target %q: invalid %s value", target.Name, key)
				}
				keyword, core := opensshKeywords[key]
				if !core {
					if !validSSHOption(key) {
						return nil, fmt.Errorf("target %q has invalid OpenSSH option %q", target.Name, key)
					}
					keyword = key
				} else if key != "proxycommand" {
					quoted, err := quoteSSH(value)
					if err != nil {
						return nil, fmt.Errorf("target %q: %w", target.Name, err)
					}
					value = quoted
				}
				builder.WriteString("  " + keyword + " " + value + "\n")
			}
		}
	}
	return []byte(builder.String()), nil
}

func validSSHOption(key string) bool {
	switch key {
	case "", "host", "match", "include":
		return false
	}
	for _, c := range key {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func rank(key string) int {
	if _, known := opensshKeywords[key]; known {
		return 0
	}
	return 1
}
