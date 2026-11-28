package transformer

import (
	"fmt"
	"io"
	"strings"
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
	return ParseOpenSSH(strings.NewReader(text))
}

func (termiusFormat) Marshal(targets Targets) ([]byte, error) {
	hosts := make(Targets, 0, len(targets))
	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}
		host, user, _, err := target.siteFields()
		if err != nil {
			return nil, err
		}
		if fields := strings.Fields(target.Name); len(fields) != 1 || fields[0] != target.Name || strings.ContainsAny(target.Name, "#\"'") {
			return nil, fmt.Errorf("invalid Termius host alias %q", target.Name)
		}
		options, err := targetOptions(host, user, first(target.Options, "port"))
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, Target{Name: target.Name, Options: options})
	}
	return MarshalOpenSSH(hosts)
}
