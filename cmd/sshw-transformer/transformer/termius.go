package transformer

import (
	"fmt"
	"io"
	"strings"
	"unicode"
)

type termiusFormat struct{}

func (termiusFormat) Parse(input io.Reader) (Targets, error) {
	text, err := readSiteText(input)
	if err != nil {
		return nil, err
	}
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		return parseJSONTargets(strings.NewReader(text), []string{"hosts", "items"}, "termius")
	}
	blocks, err := (openSSHFormat{}).Parse(strings.NewReader(text))
	if err != nil {
		return nil, err
	}
	return resolveHosts(blocks)
}

func (termiusFormat) Marshal(targets Targets) ([]byte, error) {
	aliases := make(map[string]string, len(targets))
	taken := make(map[string]int, len(targets))
	for _, target := range targets {
		if representable(target.Name) && target.Name != "" && !strings.ContainsAny(target.Name, "#\"'\\,") && !strings.ContainsFunc(target.Name, unicode.IsControl) {
			aliases[target.Name] = target.Name
			taken[target.Name] = 2
		}
	}
	for _, target := range targets {
		if aliases[target.Name] != "" || strings.ContainsAny(target.Name, "*?") || strings.HasPrefix(target.Name, "!") {
			continue
		}
		name := strings.Map(func(r rune) rune {
			if strings.ContainsRune("#\"'\\,", r) || unicode.IsSpace(r) || unicode.IsControl(r) {
				return '-'
			}
			return r
		}, target.Name)
		alias := uniqueName(taken, name, "host")
		aliases[target.Name] = alias
	}
	hosts := make(Targets, 0, len(targets))
	for _, target := range targets {
		alias := aliases[target.Name]
		if alias == "" {
			continue
		}
		if command := strings.TrimSpace(first(target.Options, "proxycommand")); command != "" && !strings.EqualFold(command, "none") {
			return nil, fmt.Errorf("Termius host %q: ProxyCommand import is not supported by this exporter", alias)
		}
		host, user, _, err := target.siteFields()
		if err != nil {
			return nil, err
		}
		options, err := targetOptions(host, user, first(target.Options, "port"))
		if err != nil {
			return nil, err
		}
		for _, path := range target.Options["identityfile"] {
			if strings.TrimSpace(path) == "" || strings.ContainsFunc(path, unicode.IsControl) || strings.Contains(path, "-----BEGIN ") {
				return nil, fmt.Errorf("Termius host %q has an invalid private key path", target.Name)
			}
			options["identityfile"] = append(options["identityfile"], path)
		}
		if jump := first(target.Options, "proxyjump"); strings.EqualFold(jump, "none") {
			options["proxyjump"] = []string{jump}
		} else if jump != "" {
			chain := strings.Split(jump, ",")
			for i, part := range chain {
				if mapped := aliases[part]; mapped != "" {
					chain[i] = mapped
				}
			}
			options["proxyjump"] = []string{strings.Join(chain, ",")}
		}
		hosts = append(hosts, Target{Name: alias, Options: options})
	}
	return (openSSHFormat{}).Marshal(hosts)
}
