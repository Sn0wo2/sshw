package transformer

import (
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"unicode"

	textunicode "golang.org/x/text/encoding/unicode"
)

type mobaXtermFormat struct{}

func (mobaXtermFormat) Parse(input io.Reader) ([]Target, error) {
	text, err := readText(input)
	if err != nil {
		return nil, err
	}

	unescape := strings.NewReplacer("__PERCENT__", "%", "__PIPE__", "|", "__DIEZE__", "#", "__PTVIRG__", ";", "__DBLQUO__", `"`)
	taken := make(map[string]int)
	inBookmarks := false

	var targets []Target

	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		if section, ok := iniSection(line); ok {
			section = strings.ToLower(section)
			inBookmarks = section == "bookmarks" || strings.HasPrefix(section, "bookmarks_")

			continue
		}

		if !inBookmarks {
			continue
		}

		name, value, ok := strings.Cut(line, "=")
		segments := strings.SplitN(value, "#", 4)

		if !ok || len(segments) < 3 {
			continue
		}

		parts := strings.SplitN(segments[2], "%", 5)
		if parts[0] != "0" && parts[0] != "7" {
			continue
		}

		name = strings.TrimSpace(name)
		if len(parts) < 2 || strings.TrimSpace(parts[1]) == "" {
			return nil, fmt.Errorf("MobaXterm bookmark %q has no hostname", name)
		}

		var port, user string

		host := unescape.Replace(strings.TrimSpace(parts[1]))
		if len(parts) > 2 {
			port = strings.TrimSpace(parts[2])
		}

		if len(parts) > 3 {
			user = unescape.Replace(strings.TrimSpace(parts[3]))
		}

		options, err := targetOptions(host, user, port)
		if err != nil {
			return nil, fmt.Errorf("MobaXterm bookmark %q: %w", name, err)
		}

		targets = append(targets, Target{Name: uniqueName(taken, unescape.Replace(name), host), Options: options})
	}

	return targets, nil
}

func (mobaXtermFormat) Marshal(targets []Target) ([]byte, error) {
	output := []byte("[Bookmarks]\r\nSubRep=\r\nImgNum=42\r\n")
	escape := strings.NewReplacer("%", "__PERCENT__", "|", "__PIPE__", "#", "__DIEZE__", ";", "__PTVIRG__", `"`, "__DBLQUO__")
	unescape := strings.NewReplacer("__PERCENT__", "%", "__PIPE__", "|", "__DIEZE__", "#", "__PTVIRG__", ";", "__DBLQUO__", `"`)

	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}

		host, user, port, err := target.siteFields()
		if err != nil {
			return nil, err
		}

		if strings.Contains(target.Name, "=") {
			return nil, fmt.Errorf("MobaXterm bookmark %q contains an unsupported delimiter", target.Name)
		}

		nameEncoded, hostEncoded, userEncoded := escape.Replace(target.Name), escape.Replace(host), escape.Replace(user)
		if unescape.Replace(nameEncoded) != target.Name || unescape.Replace(hostEncoded) != host || unescape.Replace(userEncoded) != user {
			return nil, fmt.Errorf("MobaXterm bookmark %q contains an ambiguous reserved marker", target.Name)
		}

		output = fmt.Appendf(output, "%s=#109#0%%%s%%%d%%%s", nameEncoded, hostEncoded, port, userEncoded)
		output = append(output, "%%-1%-1%%%%%0%0%0%%%-1%0%0%0%%1080%%0%0%1%%0%%%%0%-1%-1%0#MobaFont%10%0%0%%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%0%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%0%-1%-1#0##-1\r\n"...)
	}

	return output, nil
}

type secureCRTFormat struct{}

func (secureCRTFormat) Parse(input io.Reader) ([]Target, error) {
	text, err := readText(input)
	if err != nil {
		return nil, err
	}

	var (
		protocol, host, user, port, identity string
		useGlobalKey                         bool
	)

	skip := 0

	for line := range strings.SplitSeq(text, "\n") {
		if skip > 0 {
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
			if count, err := strconv.ParseUint(value, 16, 31); err == nil {
				skip = int(count)
			}
		}
	}

	if !strings.EqualFold(protocol, "SSH2") && (protocol != "" || port == "" && identity == "") {
		return nil, nil
	}

	if host == "" {
		return nil, errors.New("SecureCRT SSH2 session has no hostname")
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

	return []Target{{Name: uniqueName(nil, "", host), Options: options}}, nil
}

func (secureCRTFormat) Marshal(targets []Target) ([]byte, error) {
	if len(targets) != 1 || !representable(targets[0].Name) {
		return nil, errors.New("a SecureCRT session INI requires exactly one concrete SSH target")
	}

	target := targets[0]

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

type xshellFormat struct{}

func (xshellFormat) Parse(input io.Reader) ([]Target, error) {
	text, err := readText(input)
	if err != nil {
		return nil, err
	}

	var section, protocol, host, user, connectionUser, port string

	hasSSHKey := false

	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		if name, ok := iniSection(line); ok {
			section = strings.ToLower(name)

			continue
		}

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}

		value = strings.TrimSpace(value)

		switch section + "/" + strings.ToLower(strings.TrimSpace(key)) {
		case "connection/protocol":
			protocol = value
		case "connection/host":
			host = value
		case "connection/port":
			port = value
		case "connection/username":
			connectionUser = value
		case "connection:authentication/username", "authentication/username":
			user = value
		case "connection:authentication/privatekey", "authentication/privatekey":
			hasSSHKey = hasSSHKey || value != ""
		}
	}

	if !strings.EqualFold(protocol, "ssh") && (protocol != "" || !hasSSHKey) {
		return nil, nil
	}

	if host == "" {
		return nil, errors.New("xshell SSH session has no hostname")
	}

	options, err := targetOptions(host, firstNonempty(user, connectionUser), port)
	if err != nil {
		return nil, err
	}

	return []Target{{Name: uniqueName(nil, "", host), Options: options}}, nil
}

func (xshellFormat) Marshal(targets []Target) ([]byte, error) {
	if len(targets) != 1 || !representable(targets[0].Name) {
		return nil, errors.New("an Xshell .xsh file requires exactly one concrete SSH target")
	}

	host, user, port, err := targets[0].siteFields()
	if err != nil {
		return nil, err
	}

	text := fmt.Sprintf("[CONNECTION]\r\nProtocol=SSH\r\nHost=%s\r\nPort=%d\r\n\r\n[CONNECTION:AUTHENTICATION]\r\nUserName=%s\r\n", host, port, user)

	return textunicode.UTF16(textunicode.LittleEndian, textunicode.UseBOM).NewEncoder().Bytes([]byte(text))
}
