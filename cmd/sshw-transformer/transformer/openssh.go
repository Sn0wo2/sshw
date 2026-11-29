package transformer

import (
	"fmt"
	"io"
	"maps"
	"net"
	"regexp"
	"slices"
	"strings"
)

var opensshKeywords = map[string]string{
	"hostname": "HostName", "identityfile": "IdentityFile", "port": "Port",
	"proxycommand": "ProxyCommand", "proxyjump": "ProxyJump", "user": "User",
}

type openSSHFormat struct{}

func (openSSHFormat) Parse(input io.Reader) (Targets, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}
	var targets Targets
	current := -1
	apply := func(key, value string) error {
		key = strings.ToLower(key)
		switch key {
		case "challengeresponseauthentication":
			key = "kbdinteractiveauthentication"
		case "hostbasedkeytypes":
			key = "hostbasedacceptedalgorithms"
		case "pubkeyacceptedkeytypes":
			key = "pubkeyacceptedalgorithms"
		}
		if key == "port" {
			if n, err := net.LookupPort("tcp", value); err != nil || n == 0 {
				return fmt.Errorf("invalid port %q", value)
			}
		}
		options := targets[current].Options
		switch key {
		case "connecttimeout":
			if previous := first(options, key); previous == "" || strings.EqualFold(previous, "none") {
				options[key] = []string{value}
			}
		case "identityfile", "certificatefile", "localforward", "remoteforward", "dynamicforward", "sendenv", "setenv":
			options[key] = append(options[key], value)
		case "rekeylimit":
			mergeRekeyLimit(options, value)
		case "proxyjump":
			if _, exists := options[key]; !exists && len(options["proxycommand"]) == 0 {
				options[key] = []string{value}
			}
		default:
			if _, exists := options[key]; !exists {
				options[key] = []string{value}
			}
		}
		return nil
	}
	for number, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimLeft(strings.TrimSuffix(raw, "\r"), " \t")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		index := strings.IndexAny(line, " \t=")
		if index < 0 {
			return nil, fmt.Errorf("openssh line %d: %s requires an argument", number+1, line)
		}
		keyword, args := line[:index], strings.TrimLeft(line[index:], " \t")
		args = strings.TrimLeft(strings.TrimPrefix(args, "="), " \t")
		tokens, end, err := sshTokens(args)
		if err != nil {
			return nil, fmt.Errorf("openssh line %d: %w", number+1, err)
		}
		if len(tokens) == 0 {
			return nil, fmt.Errorf("openssh line %d: %s requires an argument", number+1, keyword)
		}
		args = args[:end]
		switch strings.ToLower(keyword) {
		case "host":
			name := args
			if slices.Contains(tokens, "") {
				return nil, fmt.Errorf("openssh line %d: Host requires a pattern", number+1)
			}
			// Patterns of one Host line stay grouped in source order. A block
			// only merges into the directly preceding one with an identical
			// pattern list: then nothing sits between them, so the combined
			// options resolve exactly like the original consecutive blocks.
			if current < 0 || targets[current].Name != name {
				targets = append(targets, Target{Name: name, Options: map[string][]string{}})
				current = len(targets) - 1
			}
		case "match":
			return nil, fmt.Errorf("openssh line %d: Match blocks are not supported", number+1)
		case "include":
			return nil, fmt.Errorf("openssh line %d: Include is not supported", number+1)
		default:
			if current < 0 {
				return nil, fmt.Errorf("openssh line %d: options outside a Host block are not supported", number+1)
			}
			if strings.EqualFold(keyword, "rekeylimit") && (len(tokens) > 2 || slices.Contains(tokens, "")) {
				return nil, fmt.Errorf("openssh line %d: %s expects a limit and optional interval", number+1, keyword)
			}
			if key := strings.ToLower(keyword); key != "proxycommand" && opensshKeywords[key] != "" {
				if len(tokens) == 1 {
					args = tokens[0]
				} else {
					return nil, fmt.Errorf("openssh line %d: %s expects one argument", number+1, keyword)
				}
			}
			if err := apply(keyword, args); err != nil {
				return nil, fmt.Errorf("openssh line %d: %w", number+1, err)
			}
		}
	}
	return targets, nil
}

func mergeRekeyLimit(options map[string][]string, value string) {
	previous := first(options, "rekeylimit")
	if previous == "" {
		options["rekeylimit"] = []string{value}
		return
	}
	limit, _, _ := sshTokens(previous)
	if len(limit) == 0 || len(limit) == 2 && limit[1] != "none" {
		return
	}
	incoming, _, _ := sshTokens(value)
	if len(incoming) == 2 && incoming[1] != "none" {
		options["rekeylimit"] = []string{limit[0] + " " + incoming[1]}
	}
}

func (openSSHFormat) Marshal(targets Targets) ([]byte, error) {
	var builder strings.Builder
	for _, target := range targets {
		builder.WriteString("Host " + target.Name + "\n")
		keys := slices.SortedFunc(maps.Keys(target.Options), func(a, b string) int {
			if (a == "ignoreunknown") != (b == "ignoreunknown") {
				if a == "ignoreunknown" {
					return -1
				}
				return 1
			}
			aCore, bCore := opensshKeywords[a] != "", opensshKeywords[b] != ""
			if aCore != bCore {
				if aCore {
					return -1
				}
				return 1
			}
			switch {
			case a == "proxycommand" && b == "proxyjump":
				return 1
			case a == "proxyjump" && b == "proxycommand":
				return -1
			default:
				return strings.Compare(a, b)
			}
		})
		for _, key := range keys {
			for _, value := range target.Options[key] {
				if strings.ContainsAny(value, "\r\n\x00") {
					return nil, fmt.Errorf("target %q: invalid %s value", target.Name, key)
				}
				keyword, core := opensshKeywords[key]
				if !core {
					if !validSSHOption(key, first(target.Options, "ignoreunknown")) {
						return nil, fmt.Errorf("target %q has invalid OpenSSH option %q", target.Name, key)
					}
					keyword = key
				} else if key != "proxycommand" && (strings.ContainsAny(value, " \t\"'#") || strings.Contains(value, `\\`) || value == "") {
					value = "\"" + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + "\""
				}
				builder.WriteString("  " + keyword + " " + value + "\n")
			}
		}
	}
	return []byte(builder.String()), nil
}

func sshTokens(args string) ([]string, int, error) {
	var tokens []string
	i, end := 0, 0
	for i < len(args) {
		if args[i] == ' ' || args[i] == '\t' {
			i++
			continue
		}
		if args[i] == '#' {
			break
		}
		var token strings.Builder
		var quote byte
		for i < len(args) {
			c := args[i]
			if quote == 0 && (c == ' ' || c == '\t') {
				break
			}
			switch {
			case c == '\\' && i+1 < len(args) &&
				(strings.ContainsRune(`\"'`, rune(args[i+1])) || quote == 0 && args[i+1] == ' '):
				i++
				token.WriteByte(args[i])
			case quote != 0 && c == quote:
				quote = 0
			case quote == 0 && (c == '\'' || c == '"'):
				quote = c
			default:
				token.WriteByte(c)
			}
			i++
		}
		if quote != 0 {
			return nil, 0, fmt.Errorf("unterminated quote")
		}
		tokens = append(tokens, token.String())
		end = i
	}
	return tokens, end, nil
}

func validSSHOption(key, ignored string) bool {
	switch key {
	case "", "host", "match", "include":
		return false
	}
	extension := false
	for _, c := range key {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			if c != '-' && c != '_' && c != '.' {
				return false
			}
			extension = true
		}
	}
	if !extension {
		return true
	}
	matched := false
	wildcards := strings.NewReplacer(`\*`, `.*`, `\?`, `.`)
	for entry := range strings.SplitSeq(strings.ToLower(ignored), ",") {
		pattern, excluded := strings.CutPrefix(entry, "!")
		ok, err := regexp.MatchString("^"+wildcards.Replace(regexp.QuoteMeta(pattern))+"$", key)
		if err == nil && ok {
			if excluded {
				return false
			}
			matched = true
		}
	}
	return matched
}
