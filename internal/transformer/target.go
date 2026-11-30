package transformer

import (
	"cmp"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

type Target struct {
	Name    string
	Options map[string][]string
}

func (target Target) siteFields() (string, string, uint64, error) {
	host, user := cmp.Or(first(target.Options, "hostname"), target.Name), first(target.Options, "user")

	number, err := strconv.ParseUint(cmp.Or(first(target.Options, "port"), "22"), 10, 16)
	if err != nil || number == 0 {
		return "", "", 0, fmt.Errorf("target %q has an invalid port", target.Name)
	}

	if strings.ContainsFunc(host, unicode.IsControl) || strings.ContainsFunc(user, unicode.IsControl) {
		return "", "", 0, fmt.Errorf("target %q has an invalid hostname or username", target.Name)
	}

	return host, user, number, nil
}

func (target Target) activeRoute() string {
	for _, key := range [...]string{"proxyjump", "proxycommand"} {
		if value := first(target.Options, key); value != "" && !strings.EqualFold(value, "none") {
			return key
		}
	}

	return ""
}

func targetOptions(host, user, port string) (map[string][]string, error) {
	if strings.ContainsFunc(host, unicode.IsControl) {
		return nil, errors.New("invalid hostname")
	}

	options := map[string][]string{"hostname": {host}}

	if port != "" && port != "0" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, errors.New("invalid port")
		}

		options["port"] = []string{port}
	}

	if user != "" {
		if strings.ContainsFunc(user, unicode.IsControl) || strings.Contains(user, "-----BEGIN ") {
			return nil, errors.New("invalid username")
		}

		options["user"] = []string{user}
	}

	return options, nil
}

func uniqueName(taken map[string]int, name, fallback string) string {
	alias := strings.Map(func(c rune) rune {
		if c == '*' || c == '?' || c == '!' {
			return '-'
		}

		return c
	}, cmp.Or(strings.Join(strings.Fields(name), "-"), fallback))

	if taken == nil {
		return alias
	}

	next, exists := taken[alias]
	if !exists {
		taken[alias] = 2

		return alias
	}

	for suffix := max(2, next); ; suffix++ {
		result := alias + "-" + strconv.Itoa(suffix)
		if _, exists := taken[result]; !exists {
			taken[alias], taken[result] = suffix+1, 2

			return result
		}
	}
}

func hasControl(key, value string) bool {
	return strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) && (key != "proxycommand" || r != '\t')
	})
}

func representable(name string) bool {
	return !strings.ContainsAny(name, "*?") && !strings.HasPrefix(name, "!") && !strings.ContainsFunc(name, unicode.IsSpace)
}

func first(options map[string][]string, key string) string {
	if values := options[key]; len(values) != 0 {
		return values[0]
	}

	return ""
}

func firstNonempty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}

	return ""
}
