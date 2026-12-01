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
		return nil, fmt.Errorf("parse input: %w", err)
	}

	_, sourceHasBlocks := source.(openSSHFormat)
	_, destinationHasBlocks := destination.(openSSHFormat)

	switch {
	case sourceHasBlocks && !destinationHasBlocks:
		if targets, err = resolveHosts(targets); err != nil {
			return nil, err
		}
	case destinationHasBlocks && !sourceHasBlocks:
		for i := range targets {
			targets[i].Name = sshQuote(targets[i].Name)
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
		return nil, fmt.Errorf("encode output: %w", err)
	}

	return output, nil
}

func resolveHosts(blocks []Target) ([]Target, error) {
	type pattern struct {
		literal string
		match   *regexp.Regexp
		exclude bool
	}

	patterns := make([][]pattern, len(blocks))
	literals := make(map[string][]int)
	glob := strings.NewReplacer(`\*`, `.*`, `\?`, `.`)

	var (
		wildcard []int
		names    []string
	)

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
				if p.match, err = regexp.Compile("^" + glob.Replace(regexp.QuoteMeta(value)) + "$"); err != nil {
					return nil, fmt.Errorf("invalid Host pattern %q: %w", value, err)
				}

				wild = wild || !exclude
			}

			patterns[i] = append(patterns[i], p)

			if exclude || !representable(value) {
				continue
			}

			indices := literals[value]
			if len(indices) == 0 {
				names = append(names, value)
			}

			if len(indices) == 0 || indices[len(indices)-1] != i {
				literals[value] = append(indices, i)
			}
		}

		if wild {
			wildcard = append(wildcard, i)
		}
	}

	targets := make([]Target, 0, len(names))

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

				if len(options["proxyjump"]) == 0 || strings.EqualFold(first(options, "proxyjump"), "none") {
					options["proxycommand"] = command
				}
			}

			for key, values := range blocks[i].Options {
				if key == "proxycommand" || key == "proxyjump" {
					continue
				}

				for _, value := range values {
					mergeOption(options, key, value)
				}
			}
		}

		if !matched {
			continue
		}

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
				return nil, fmt.Errorf("host %q has an invalid port: %q", name, port)
			}

			options["port"] = []string{strconv.Itoa(number)}
		}

		targets = append(targets, Target{Name: name, Options: options})
	}

	return targets, nil
}
