package transformer

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// Target is one named connection. Option keys are lowercase OpenSSH keywords.
type Target struct {
	Name    string
	Options map[string][]string
}

// Targets keeps targets in document order.
type Targets []Target

func (target Target) siteFields() (string, string, uint64, error) {
	host, user, port := first(target.Options, "hostname"), first(target.Options, "user"), first(target.Options, "port")
	if host == "" {
		host = target.Name
	}
	if port == "" {
		port = "22"
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return "", "", 0, fmt.Errorf("invalid port for %q", target.Name)
	}
	if strings.ContainsFunc(host, unicode.IsControl) || strings.ContainsFunc(user, unicode.IsControl) {
		return "", "", 0, fmt.Errorf("invalid hostname or username for %q", target.Name)
	}
	return host, user, number, nil
}

func uniqueName(taken map[string]struct{}, name, fallback string) string {
	alias := strings.Join(strings.Fields(name), "-")
	if alias == "" {
		alias = fallback
	}
	result := alias
	for suffix := 2; ; suffix++ {
		if _, exists := taken[result]; !exists {
			return result
		}
		result = alias + "-" + strconv.Itoa(suffix)
	}
}

func representable(name string) bool {
	return !strings.ContainsAny(name, "*?") && !strings.HasPrefix(name, "!")
}

func first(options map[string][]string, key string) string {
	if values := options[key]; len(values) != 0 {
		return values[0]
	}
	return ""
}

func targetOptions(host, user, port string) (map[string][]string, error) {
	options := map[string][]string{"hostname": {host}}
	if port != "" && port != "0" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, errors.New("invalid port")
		}
		options["port"] = []string{port}
	}
	if user != "" {
		if strings.ContainsFunc(user, unicode.IsControl) || strings.Contains(user, "-----BEGIN ") {
			return nil, errors.New("invalid user")
		}
		options["user"] = []string{user}
	}
	return options, nil
}
