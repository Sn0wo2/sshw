package transformer

import (
	"fmt"
	"io"
	"strings"

	textunicode "golang.org/x/text/encoding/unicode"
)

type xshellFormat struct{}

func (xshellFormat) Parse(input io.Reader) (Targets, error) {
	data, err := readSiteText(input)
	if err != nil {
		return nil, err
	}
	var section, protocol, host, user, connectionUser, port string
	hasSSHKey := false
	for raw := range strings.SplitSeq(data, "\n") {
		line := strings.TrimSpace(raw)
		if len(line) >= 2 && line[0] == '[' && line[len(line)-1] == ']' {
			section = strings.ToLower(line[1 : len(line)-1])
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
		return nil, fmt.Errorf("Xshell SSH session has no hostname")
	}
	options, err := targetOptions(host, firstNonempty(user, connectionUser), port)
	if err != nil {
		return nil, err
	}
	return Targets{{Name: uniqueName(nil, "", host), Options: options}}, nil
}

func (xshellFormat) Marshal(targets Targets) ([]byte, error) {
	if len(targets) != 1 || !representable(targets[0].Name) {
		return nil, fmt.Errorf("an Xshell .xsh file requires exactly one concrete SSH target")
	}
	if route := targets[0].activeRoute(); route != "" {
		return nil, fmt.Errorf("Xshell session %q: cannot export %s", targets[0].Name, route)
	}
	host, user, port, err := targets[0].siteFields()
	if err != nil {
		return nil, err
	}
	text := fmt.Sprintf("[CONNECTION]\r\nProtocol=SSH\r\nHost=%s\r\nPort=%d\r\n\r\n[CONNECTION:AUTHENTICATION]\r\nUserName=%s\r\n", host, port, user)
	return textunicode.UTF16(textunicode.LittleEndian, textunicode.UseBOM).NewEncoder().Bytes([]byte(text))
}
