package transformer

import (
	"errors"
	"fmt"
	"io"
	"strings"

	textunicode "golang.org/x/text/encoding/unicode"
)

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
