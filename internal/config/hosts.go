package config

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

func (c Config) MatchHost(host string) (Host, error) {
	for _, entry := range c.Hosts {
		matched := false

		for _, check := range [...]struct {
			field, pattern string
			match          func(pattern, host string) (bool, error)
		}{
			{"Host", entry.Host, func(pattern, host string) (bool, error) {
				return path.Match(strings.ToLower(pattern), strings.ToLower(host))
			}},
			{"HostRegex", entry.HostRegex, regexp.MatchString},
			{"HostnameRegex", entry.HostnameRegex, regexp.MatchString},
		} {
			if check.pattern == "" {
				continue
			}

			ok, err := check.match(check.pattern, host)
			if err != nil {
				return Host{}, fmt.Errorf("invalid %s %q: %w", check.field, check.pattern, err)
			}

			if matched = ok; !ok {
				break
			}
		}

		if matched {
			return entry, nil
		}
	}

	return Host{}, nil
}
