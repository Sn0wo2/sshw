package transformer

import (
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
)

func Convert(source, destination Provider, input io.Reader) ([]byte, error) {
	targets, err := source.Parse(input)
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	if _, ok := source.(openSSHFormat); ok {
		if _, blocks := destination.(openSSHFormat); !blocks {
			targets, err = resolveHosts(targets)
			if err != nil {
				return nil, err
			}
		}
	}
	var dropsRoute bool
	switch format := destination.(type) {
	case electermFormat, finalShellFormat, mobaXtermFormat, secureCRTFormat, xshellFormat:
		dropsRoute = true
	case sitesFormat:
		dropsRoute = format.source != "winscp"
	}
	if dropsRoute {
		for _, target := range targets {
			if key := target.activeRoute(); key != "" {
				return nil, fmt.Errorf("target %q: destination cannot preserve %s", target.Name, key)
			}
		}
	}
	output, err := destination.Marshal(targets)
	if err != nil {
		return nil, fmt.Errorf("write output: %w", err)
	}
	return output, nil
}

func resolveHosts(blocks Targets) (Targets, error) {
	type pattern struct {
		literal string
		match   *regexp.Regexp
		exclude bool
	}
	patterns := make([][]pattern, len(blocks))
	literals := make(map[string][]int)
	var wildcard []int
	var names []string
	glob := strings.NewReplacer(`\*`, `.*`, `\?`, `.`)
	for i, block := range blocks {
		tokens, _, err := sshTokens(block.Name)
		if err != nil {
			return nil, fmt.Errorf("invalid Host pattern list %q: %w", block.Name, err)
		}
		wild := false
		for _, name := range tokens {
			value, exclude := strings.CutPrefix(name, "!")
			if value == "" {
				continue
			}
			p := pattern{literal: value, exclude: exclude}
			if strings.ContainsAny(value, "*?") {
				p.match, err = regexp.Compile("^" + glob.Replace(regexp.QuoteMeta(value)) + "$")
				if err != nil {
					return nil, fmt.Errorf("invalid Host pattern %q: %w", value, err)
				}
				wild = wild || !exclude
			}
			patterns[i] = append(patterns[i], p)
			if !exclude && representable(value) {
				indices := literals[value]
				if len(indices) == 0 {
					names = append(names, value)
				}
				if len(indices) == 0 || indices[len(indices)-1] != i {
					literals[value] = append(indices, i)
				}
			}
		}
		if wild {
			wildcard = append(wildcard, i)
		}
	}
	targets := make(Targets, 0, len(names))
	for _, name := range names {
		options := make(map[string][]string)
		matched := false
		exact, wild := literals[name], wildcard
		for len(exact) != 0 || len(wild) != 0 {
			var i int
			if len(wild) == 0 || len(exact) != 0 && exact[0] < wild[0] {
				i, exact = exact[0], exact[1:]
			} else {
				i, wild = wild[0], wild[1:]
				if len(exact) != 0 && exact[0] == i {
					exact = exact[1:]
				}
			}
			positive := false
			for _, p := range patterns[i] {
				if p.literal == name || p.match != nil && p.match.MatchString(name) {
					if p.exclude {
						positive = false
						break
					}
					positive = true
				}
			}
			if !positive {
				continue
			}
			matched = true
			if jump := blocks[i].Options["proxyjump"]; len(jump) != 0 && len(options["proxyjump"]) == 0 && len(options["proxycommand"]) == 0 {
				options["proxyjump"] = jump
			}
			if command := blocks[i].Options["proxycommand"]; len(command) != 0 && len(options["proxycommand"]) == 0 {
				if strings.EqualFold(first(options, "proxyjump"), "none") && !strings.EqualFold(command[0], "none") {
					return nil, fmt.Errorf("host %q: cannot flatten ProxyJump none combined with ProxyCommand", name)
				}
				if jump := first(options, "proxyjump"); len(options["proxyjump"]) == 0 || strings.EqualFold(jump, "none") {
					options["proxycommand"] = command
				}
			}
			for key, values := range blocks[i].Options {
				switch key {
				case "connecttimeout":
					if previous := first(options, key); previous == "" || strings.EqualFold(previous, "none") {
						options[key] = values
					}
				case "identityfile", "certificatefile", "localforward", "remoteforward", "dynamicforward", "sendenv", "setenv":
					options[key] = append(options[key], values...)
				case "rekeylimit":
					if len(values) != 0 {
						mergeRekeyLimit(options, values[0])
					}
				case "proxycommand", "proxyjump":
				default:
					if _, exists := options[key]; !exists {
						options[key] = values
					}
				}
			}
		}
		if matched {
			if mode := first(options, "canonicalizehostname"); mode != "" && !strings.EqualFold(mode, "no") {
				return nil, fmt.Errorf("host %q: cannot flatten CanonicalizeHostname settings", name)
			}
			if len(options["proxycommand"]) != 0 {
				delete(options, "proxyjump")
			}
			if host := first(options, "hostname"); strings.ContainsRune(host, '%') {
				options["hostname"] = []string{strings.NewReplacer("%h", name, "%%", "%").Replace(host)}
			}
			if port := first(options, "port"); port != "" {
				number, err := net.LookupPort("tcp", port)
				if err != nil || number == 0 {
					return nil, fmt.Errorf("host %q has invalid port %q", name, port)
				}
				options["port"] = []string{strconv.Itoa(number)}
			}
			targets = append(targets, Target{Name: name, Options: options})
		}
	}
	return targets, nil
}
