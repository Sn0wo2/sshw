package transformer

import (
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"unicode"
)

type secureCRTFormat struct{}

func (secureCRTFormat) Parse(input io.Reader) (Targets, error) {
	text, err := readSiteText(input)
	if err != nil {
		return nil, err
	}
	var protocol, host, user, port, identity string

	var useGlobalKey bool
	skip := 0
	for line := range strings.SplitSeq(text, "\n") {
		if skip > 0 {
			// Continuation lines of a Z blob are indented; a key line ends it.
			if trimmed := strings.TrimLeft(line, " \t"); len(trimmed) != len(line) {
				skip--
				continue
			}
			skip = 0
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case `s:"protocol name"`:
			protocol = value
		case `s:"hostname"`:
			host = value
		case `s:"username"`:
			user = value
		case `s:"identity filename v2"`:
			identity = value
		case `d:"use global public key"`:
			useGlobalKey = value == "00000001"
		case `d:"[ssh2] port"`:
			port = value
		case `z:"description"`:
			// The dword counts the blob's continuation lines.
			if count, err := strconv.ParseUint(value, 16, 31); err == nil {
				skip = int(count)
			}
		}
	}
	if !strings.EqualFold(protocol, "SSH2") && (protocol != "" || port == "" && identity == "") {
		return nil, nil
	}
	if host == "" {
		return nil, fmt.Errorf("SecureCRT SSH2 session has no hostname")
	}
	if port != "" {
		number, err := strconv.ParseUint(port, 16, 16)
		if err != nil || number == 0 {
			return nil, fmt.Errorf("invalid SecureCRT SSH2 port %q", port)
		}
		port = strconv.FormatUint(number, 10)
	}
	options, err := targetOptions(host, user, port)
	if err != nil {
		return nil, err
	}

	if !useGlobalKey && identity != "" {
		if !secureCRTIdentityPath(identity) {
			return nil, fmt.Errorf("SecureCRT SSH2 session %q has an unsupported identity path", host)
		}
		options["identityfile"] = []string{identity}
	}
	return Targets{{Name: uniqueName(nil, "", host), Options: options}}, nil
}

func (secureCRTFormat) Marshal(targets Targets) ([]byte, error) {
	if len(targets) != 1 || !representable(targets[0].Name) {
		return nil, fmt.Errorf("a SecureCRT session INI requires exactly one concrete SSH target")
	}
	target := targets[0]
	if route := target.activeRoute(); route != "" {
		return nil, fmt.Errorf("SecureCRT session %q: cannot export %s", target.Name, route)
	}
	host, user, port, err := target.siteFields()
	if err != nil {
		return nil, err
	}
	output := fmt.Appendf(nil, "D:\"Is Session\"=00000001\r\nS:\"Protocol Name\"=SSH2\r\nS:\"Hostname\"=%s\r\nS:\"Username\"=%s\r\nD:\"[SSH2] Port\"=%08x\r\n", host, user, port)
	if identities := target.Options["identityfile"]; len(identities) != 0 {
		if len(identities) != 1 || !secureCRTIdentityPath(identities[0]) {
			return nil, fmt.Errorf("SecureCRT session %q requires a single literal absolute identity path", target.Name)
		}
		output = fmt.Appendf(output, "D:\"Use Global Public Key\"=00000000\r\nS:\"Identity Filename V2\"=%s\r\n", identities[0])
	}
	return output, nil
}

func secureCRTIdentityPath(identity string) bool {
	if strings.TrimSpace(identity) != identity || strings.ContainsFunc(identity, unicode.IsControl) ||
		strings.ContainsAny(identity, `%"`) || strings.Contains(identity, "${") || strings.Contains(identity, "-----BEGIN ") {
		return false
	}
	return path.IsAbs(identity) || strings.HasPrefix(identity, `\\`) ||
		len(identity) > 3 && (identity[0]|32) >= 'a' && (identity[0]|32) <= 'z' &&
			identity[1] == ':' && (identity[2] == '\\' || identity[2] == '/')
}
