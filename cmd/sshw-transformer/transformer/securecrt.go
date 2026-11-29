package transformer

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

type secureCRTFormat struct{}

func (secureCRTFormat) Parse(input io.Reader) (Targets, error) {
	text, err := readSiteText(input)
	if err != nil {
		return nil, err
	}
	var protocol, host, user, port string
	hasSSHKey := false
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
			hasSSHKey = hasSSHKey || value != ""
		case `d:"[ssh2] port"`:
			port = value
		case `z:"description"`:
			// The dword counts the blob's continuation lines.
			if count, err := strconv.ParseUint(value, 16, 31); err == nil {
				skip = int(count)
			}
		}
	}
	if !strings.EqualFold(protocol, "SSH2") && (protocol != "" || port == "" && !hasSSHKey) {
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
	return Targets{{Name: uniqueName(nil, "", host), Options: options}}, nil
}

func (secureCRTFormat) Marshal(targets Targets) ([]byte, error) {
	if len(targets) != 1 || !representable(targets[0].Name) {
		return nil, fmt.Errorf("a SecureCRT session INI requires exactly one concrete SSH target")
	}
	host, user, port, err := targets[0].siteFields()
	if err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, "D:\"Is Session\"=00000001\r\nS:\"Protocol Name\"=SSH2\r\nS:\"Hostname\"=%s\r\nS:\"Username\"=%s\r\nD:\"[SSH2] Port\"=%08x\r\n", host, user, port), nil
}
