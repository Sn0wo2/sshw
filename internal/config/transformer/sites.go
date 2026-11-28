package transformer

import (
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/encoding/charmap"
	textunicode "golang.org/x/text/encoding/unicode"
)

type sitesFormat struct {
	source, registryRoot string
	registryOutput       bool
}

func (f sitesFormat) Parse(input io.Reader) (Targets, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}
	switch {
	case strings.HasPrefix(string(data), "\xff\xfe"), strings.HasPrefix(string(data), "\xfe\xff"):
		if len(data)%2 != 0 {
			return nil, fmt.Errorf("truncated UTF-16 %s export", f.source)
		}
		data, err = textunicode.UTF16(textunicode.LittleEndian, textunicode.ExpectBOM).NewDecoder().Bytes(data)
	case !utf8.Valid(data):
		data, err = charmap.Windows1252.NewDecoder().Bytes(data)
	}
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(strings.TrimPrefix(string(data), "\ufeff"))
	reg := strings.HasPrefix(text, "Windows Registry Editor Version ") || strings.HasPrefix(text, "REGEDIT4")
	root := `Sessions\`
	if reg {
		root = f.registryRoot
	} else if f.source != "winscp" {
		return nil, fmt.Errorf("%s requires a .reg export", f.source)
	}
	type site struct {
		name   string
		fields map[string]string
	}
	var sites []site
	var fields map[string]string
	unquote := strings.NewReplacer(`\\`, `\`, `\"`, `"`)
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		if len(line) >= 2 && line[0] == '[' && line[len(line)-1] == ']' {
			fields = nil
			section := line[1 : len(line)-1]
			if len(section) > len(root) && strings.EqualFold(section[:len(root)], root) {
				name := section[len(root):]
				if decoded, err := url.PathUnescape(name); err == nil {
					name = decoded
				}
				fields = make(map[string]string)
				sites = append(sites, site{name, fields})
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if fields == nil || !ok {
			continue
		}
		key, value = strings.ToLower(strings.Trim(strings.TrimSpace(key), `"`)), strings.TrimSpace(value)
		switch key {
		case "hostname", "username", "protocol", "portnumber", "fsprotocol":
		default:
			continue
		}
		if reg {
			if hex, ok := strings.CutPrefix(value, "dword:"); ok {
				number, err := strconv.ParseUint(hex, 16, 32)
				if err != nil {
					return nil, fmt.Errorf("%s: invalid %s DWORD: %w", f.source, key, err)
				}
				value = strconv.FormatUint(number, 10)
			} else if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
				value = unquote.Replace(value[1 : len(value)-1])
			} else {
				continue
			}
		}
		fields[key] = value
	}
	var targets Targets
	taken := make(map[string]struct{})
	for _, entry := range sites {
		host := entry.fields["hostname"]
		if host == "" || strings.EqualFold(entry.name, "Default Settings") {
			continue
		}
		if f.source == "winscp" {
			switch entry.fields["fsprotocol"] {
			case "", "0", "1", "2":
			default:
				continue
			}
		} else if !strings.EqualFold(entry.fields["protocol"], "ssh") {
			continue
		}
		options, err := targetOptions(host, entry.fields["username"], entry.fields["portnumber"])
		if err != nil {
			return nil, fmt.Errorf("%s site %q: %w", f.source, entry.name, err)
		}
		name := uniqueName(taken, entry.name, host)
		taken[name] = struct{}{}
		targets = append(targets, Target{Name: name, Options: options})
	}
	return targets, nil
}

func (f sitesFormat) Marshal(targets Targets) ([]byte, error) {
	var output strings.Builder
	root := `Sessions\`
	if f.registryOutput {
		output.WriteString("Windows Registry Editor Version 5.00\r\n\r\n")
		root = f.registryRoot
	}
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}
		host, user, port := first(target.Options, "hostname"), first(target.Options, "user"), first(target.Options, "port")
		if host == "" {
			host = target.Name
		}
		if strings.ContainsFunc(host, unicode.IsControl) || strings.ContainsFunc(user, unicode.IsControl) {
			return nil, fmt.Errorf("%s site %q contains invalid hostname or username", f.source, target.Name)
		}
		number := uint64(22)
		if port != "" {
			var err error
			number, err = strconv.ParseUint(port, 10, 16)
			if err != nil || number == 0 {
				return nil, fmt.Errorf("%s site %q has invalid port", f.source, target.Name)
			}
		}
		name := strings.ReplaceAll(strings.ReplaceAll(url.PathEscape(target.Name), "[", "%5B"), "]", "%5D")
		fmt.Fprintf(&output, "[%s%s]\r\n", root, name)
		switch {
		case f.registryOutput:
			fmt.Fprintf(&output, "\"HostName\"=\"%s\"\r\n\"UserName\"=\"%s\"\r\n\"PortNumber\"=dword:%08x\r\n", quote.Replace(host), quote.Replace(user), number)
			if f.source == "winscp" {
				output.WriteString("\"FSProtocol\"=dword:00000002\r\n\r\n")
			} else {
				output.WriteString("\"Protocol\"=\"ssh\"\r\n\r\n")
			}
		default:
			fmt.Fprintf(&output, "HostName=%s\r\nUserName=%s\r\nPortNumber=%d\r\nFSProtocol=2\r\n\r\n", host, user, number)
		}
	}
	if f.registryOutput {
		return textunicode.UTF16(textunicode.LittleEndian, textunicode.UseBOM).NewEncoder().Bytes([]byte(output.String()))
	}
	return []byte(output.String()), nil
}
