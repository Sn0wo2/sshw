package transformer

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
)

var opensshKeywords = map[string]string{
	"hostname": "HostName", "identityfile": "IdentityFile", "port": "Port",
	"proxycommand": "ProxyCommand", "proxyjump": "ProxyJump", "user": "User",
}

type openSSHFormat struct{}

func (openSSHFormat) Parse(input io.Reader) ([]Target, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}

	var targets []Target

	for number, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimLeft(strings.TrimSuffix(raw, "\r"), " \t")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		index := strings.IndexAny(line, " \t=")
		if index < 0 {
			return nil, fmt.Errorf("openssh line %d: %s requires an argument", number+1, line)
		}

		keyword := line[:index]
		args := strings.TrimLeft(strings.TrimPrefix(strings.TrimLeft(line[index:], " \t"), "="), " \t")

		tokens, end, err := sshTokens(args)
		if err != nil {
			return nil, fmt.Errorf("openssh line %d: %w", number+1, err)
		}

		if len(tokens) == 0 {
			return nil, fmt.Errorf("openssh line %d: %s requires an argument", number+1, keyword)
		}

		args = args[:end]

		switch key := strings.ToLower(keyword); key {
		case "host":
			if slices.Contains(tokens, "") {
				return nil, fmt.Errorf("openssh line %d: Host requires a pattern", number+1)
			}

			if len(targets) == 0 || targets[len(targets)-1].Name != args {
				targets = append(targets, Target{Name: args, Options: map[string][]string{}})
			}
		case "match":
			return nil, fmt.Errorf("openssh line %d: Match blocks are not supported", number+1)
		case "include":
			return nil, fmt.Errorf("openssh line %d: Include is not supported", number+1)
		default:
			if len(targets) == 0 {
				return nil, fmt.Errorf("openssh line %d: options outside a Host block are not supported", number+1)
			}

			if strings.EqualFold(keyword, "rekeylimit") && (len(tokens) > 2 || slices.Contains(tokens, "")) {
				return nil, fmt.Errorf("openssh line %d: %s expects a limit and an optional interval", number+1, keyword)
			}

			if key != "proxycommand" && (opensshKeywords[key] != "" || key == "connecttimeout" || key == "proxyusefdpass") {
				if len(tokens) != 1 {
					return nil, fmt.Errorf("openssh line %d: %s expects one argument", number+1, keyword)
				}

				args = tokens[0]
			}

			options := targets[len(targets)-1].Options

			switch key {
			case "challengeresponseauthentication":
				mergeOption(options, "kbdinteractiveauthentication", args)
			case "hostbasedkeytypes":
				mergeOption(options, "hostbasedacceptedalgorithms", args)
			case "pubkeyacceptedkeytypes":
				mergeOption(options, "pubkeyacceptedalgorithms", args)
			case "port":
				if port, err := net.LookupPort("tcp", args); err != nil || port == 0 {
					return nil, fmt.Errorf("openssh line %d: invalid port %q", number+1, args)
				}

				mergeOption(options, key, args)
			case "proxyjump":
				if _, exists := options[key]; !exists && len(options["proxycommand"]) == 0 {
					options[key] = []string{args}
				}
			default:
				mergeOption(options, key, args)
			}
		}
	}

	return targets, nil
}

func (openSSHFormat) Marshal(targets []Target) ([]byte, error) {
	order := []string{"ignoreunknown", "hostname", "identityfile", "port", "proxyjump", "proxycommand", "user"}
	rank := func(key string) int {
		if index := slices.Index(order, key); index >= 0 {
			return index
		}

		return len(order)
	}

	var output bytes.Buffer

	for _, target := range targets {
		output.WriteString("Host " + target.Name + "\n")

		keys := slices.SortedFunc(maps.Keys(target.Options), func(a, b string) int {
			return cmp.Or(cmp.Compare(rank(a), rank(b)), strings.Compare(a, b))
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
					value = sshQuote(value)
				}

				output.WriteString("  " + keyword + " " + value + "\n")
			}
		}
	}

	return output.Bytes(), nil
}

func mergeOption(options map[string][]string, key, value string) {
	switch key {
	case "connecttimeout":
		if previous := first(options, key); previous == "" || previous == "none" {
			options[key] = []string{value}
		}
	case "identityfile", "certificatefile", "localforward", "remoteforward", "dynamicforward", "sendenv", "setenv":
		options[key] = append(options[key], value)
	case "rekeylimit":
		previous := first(options, key)
		if previous == "" {
			options[key] = []string{value}

			return
		}

		limit, _, _ := sshTokens(previous)
		if len(limit) == 0 || len(limit) == 2 && limit[1] != "none" {
			return
		}

		if incoming, _, _ := sshTokens(value); len(incoming) == 2 && incoming[1] != "none" {
			options[key] = []string{limit[0] + " " + incoming[1]}
		}
	default:
		if _, exists := options[key]; !exists {
			options[key] = []string{value}
		}
	}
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

		var (
			token strings.Builder
			quote byte
		)

		for ; i < len(args); i++ {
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
		}

		if quote != 0 {
			return nil, 0, errors.New("unterminated quote")
		}

		tokens = append(tokens, token.String())
		end = i
	}

	return tokens, end, nil
}

func sshQuote(value string) string {
	if value != "" && !strings.ContainsAny(value, " \t\"'#") && !strings.Contains(value, `\\`) {
		return value
	}

	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}

func validSSHOption(key string) bool {
	switch key {
	case "", "host", "match", "include":
		return false
	}

	return !strings.ContainsFunc(key, func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.'
	})
}
