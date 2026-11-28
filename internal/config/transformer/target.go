package transformer

import (
	"errors"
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

// uniqueName collapses whitespace into dashes and appends -2, -3, ... to stay
// distinct from names already taken; an empty name falls back to fallback.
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

// representable reports whether a name can stand for a single host in JSON and
// Tabby output; wildcard and negation patterns cannot.
func representable(name string) bool {
	return !strings.ContainsAny(name, "*?") && !strings.HasPrefix(name, "!")
}

// first returns the first value of an option or an empty string.
func first(options map[string][]string, key string) string {
	if values := options[key]; len(values) != 0 {
		return values[0]
	}
	return ""
}

// targetOptions validates and maps the common host, user and port fields.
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
