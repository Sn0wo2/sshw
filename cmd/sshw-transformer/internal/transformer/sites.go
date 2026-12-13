package transformer

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/charmap"
	textunicode "golang.org/x/text/encoding/unicode"
)

type sitesFormat struct {
	source, registryRoot string
	registryOutput       bool
}

//nolint:maintidx // single-use helpers are inlined into this entry point.
func (f sitesFormat) Parse(input io.Reader) ([]Target, error) {
	text, err := readText(input)
	if err != nil {
		return nil, err
	}

	text = strings.TrimSpace(text)
	winscp := f.source == "winscp"
	reg := strings.HasPrefix(text, "Windows Registry Editor Version ") || strings.HasPrefix(text, "REGEDIT4")
	root := `Sessions\`

	switch {
	case reg:
		root = f.registryRoot
	case !winscp:
		return nil, fmt.Errorf("%s requires a .reg export", f.source)
	}

	type site struct {
		name   string
		fields map[string]string
	}

	var (
		sites  []site
		fields map[string]string
	)

	unquote := strings.NewReplacer(`\\`, `\`, `\"`, `"`)

	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		if section, ok := iniSection(line); ok {
			fields = nil

			if len(section) > len(root) && strings.EqualFold(section[:len(root)], root) {
				fields = make(map[string]string)
				sites = append(sites, site{unmungeSite(section[len(root):], winscp), fields})
			}

			continue
		}

		key, value, ok := strings.Cut(line, "=")
		if fields == nil || !ok {
			continue
		}

		key, value = strings.ToLower(strings.Trim(strings.TrimSpace(key), `"`)), strings.TrimSpace(value)

		switch key {
		case "hostname", "username", "protocol", "portnumber", "fsprotocol", "proxymethod":
		case "proxytype":
			if winscp {
				continue
			}
		default:
			if !winscp || !strings.HasPrefix(key, "tunnel") {
				continue
			}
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
				if strings.HasPrefix(key, "tunnel") || key == "proxymethod" || key == "proxytype" {
					return nil, fmt.Errorf("%s: unsupported registry value for %s", f.source, key)
				}

				continue
			}
		}

		if winscp && (key == "hostname" || key == "username" || key == "tunnelhostname" || key == "tunnelusername") {
			value = unmungeSite(value, true)
		}

		fields[key] = value
	}

	taken := make(map[string]int)

	var targets []Target

	for _, entry := range sites {
		host, user := entry.fields["hostname"], entry.fields["username"]
		if at := strings.LastIndexByte(host, '@'); winscp && at >= 0 {
			user, host = host[:at], host[at+1:]
		}

		if host == "" || strings.EqualFold(entry.name, "Default Settings") {
			continue
		}

		port := entry.fields["portnumber"]

		if winscp {
			switch entry.fields["fsprotocol"] {
			case "", "0", "1", "2":
			default:
				continue
			}
		} else {
			switch protocol := entry.fields["protocol"]; {
			case f.source == "kitty" && (protocol == "" || protocol == "default"):
				port = "22"
			case strings.EqualFold(protocol, "ssh"):
			default:
				continue
			}
		}

		options, err := targetOptions(host, user, port)
		if err != nil {
			return nil, fmt.Errorf("%s site %q: %w", f.source, entry.name, err)
		}

		if winscp {
			if method := entry.fields["proxymethod"]; method != "" && method != "0" && !strings.EqualFold(method, "none") {
				return nil, fmt.Errorf("%s site %q: unsupported ProxyMethod %q", f.source, entry.name, method)
			}

			var tunnel bool

			switch enabled := strings.ToLower(entry.fields["tunnel"]); enabled {
			case "", "0", "false", "off":
			case "true", "on":
				tunnel = true
			default:
				number, err := strconv.ParseInt(enabled, 10, 32)
				if err != nil {
					return nil, fmt.Errorf("%s site %q: invalid Tunnel setting", f.source, entry.name)
				}

				tunnel = number != 0
			}

			if tunnel {
				for _, key := range slices.Sorted(maps.Keys(entry.fields)) {
					switch value := entry.fields[key]; key {
					case "tunnel", "tunnelhostname", "tunnelusername", "tunnelportnumber", "proxymethod":
					case "tunnellocalportnumber":
						if value != "" && value != "0" {
							return nil, fmt.Errorf("%s site %q: unsupported tunnel setting %s", f.source, entry.name, key)
						}
					default:
						if strings.HasPrefix(key, "tunnel") && value != "" {
							return nil, fmt.Errorf("%s site %q: unsupported tunnel setting %s", f.source, entry.name, key)
						}
					}
				}

				host, user := entry.fields["tunnelhostname"], entry.fields["tunnelusername"]
				if at := strings.LastIndexByte(host, '@'); at >= 0 {
					user, host = host[:at], host[at+1:]

					if user == "" {
						return nil, fmt.Errorf("%s site %q: invalid tunnel username", f.source, entry.name)
					}
				}

				host, number, err := winSCPJumpAddress(host, user, entry.fields["tunnelportnumber"])
				if err != nil {
					return nil, fmt.Errorf("%s site %q: %w", f.source, entry.name, err)
				}

				jump := net.JoinHostPort(host, strconv.FormatUint(number, 10))
				if user != "" {
					jump = user + "@" + jump
				}

				options["proxyjump"] = []string{jump}
			}
		} else if method := entry.fields["proxymethod"]; method != "" && method != "0" {
			return nil, fmt.Errorf("%s site %q: unsupported ProxyMethod %q", f.source, entry.name, method)
		} else if legacy := entry.fields["proxytype"]; method == "" && legacy != "" && legacy != "0" {
			return nil, fmt.Errorf("%s site %q: unsupported ProxyType %q", f.source, entry.name, legacy)
		}

		targets = append(targets, Target{
			Name: uniqueName(taken, entry.name, host), Options: options,
			literalJump: winscp && len(options["proxyjump"]) != 0,
		})
	}

	return targets, nil
}

func (f sitesFormat) Marshal(targets []Target) ([]byte, error) {
	winscp := f.source == "winscp"
	root := `Sessions\`

	var output []byte

	if f.registryOutput {
		output = append(output, "Windows Registry Editor Version 5.00\r\n\r\n"...)
		root = f.registryRoot
	}

	var endpoints map[string]Target

	if winscp {
		endpoints = make(map[string]Target, len(targets))

		for _, target := range targets {
			if representable(target.Name) {
				endpoints[target.Name] = target
			}
		}
	}

	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	sections := make(map[string]string, len(targets))

	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}

		host, user, number, err := target.siteFields()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.source, err)
		}

		var (
			jumpHost, jumpUser string
			jumpPort           uint64
		)

		if winscp {
			options := target.Options

			if command := strings.TrimSpace(first(options, "proxycommand")); command != "" && !strings.EqualFold(command, "none") {
				return nil, fmt.Errorf("winscp site %q: exporting ProxyCommand is not supported", target.Name)
			}

			jump := strings.TrimSpace(first(options, "proxyjump"))
			if jump != "" && !strings.EqualFold(jump, "none") {
				if strings.ContainsRune(jump, ',') {
					return nil, fmt.Errorf("winscp site %q: cannot export a ProxyJump chain", target.Name)
				}

				var user, port string

				if name, address, ok := strings.Cut(jump, "@"); ok {
					if name == "" {
						return nil, fmt.Errorf("winscp site %q: invalid ProxyJump username", target.Name)
					}

					user, jump = name, address
				}

				host := jump

				if hostname, number, err := net.SplitHostPort(jump); err == nil {
					if number == "" {
						return nil, fmt.Errorf("winscp site %q: empty ProxyJump port", target.Name)
					}

					host, port = hostname, number
				}

				if endpoint, exists := endpoints[host]; exists && !target.literalJump {
					if endpoint.activeRoute() != "" {
						return nil, fmt.Errorf("winscp site %q: cannot export a jump profile %q that uses another route", target.Name, host)
					}

					for _, path := range endpoint.Options["identityfile"] {
						if path != "" && !strings.EqualFold(path, "none") {
							return nil, fmt.Errorf("winscp site %q: cannot export a jump profile %q that uses an explicit IdentityFile", target.Name, host)
						}
					}

					host = cmp.Or(first(endpoint.Options, "hostname"), host)
					user = cmp.Or(user, first(endpoint.Options, "user"))
					port = cmp.Or(port, first(endpoint.Options, "port"))
				}

				jumpHost, jumpPort, err = winSCPJumpAddress(host, user, port)
				if err != nil {
					return nil, fmt.Errorf("winscp site %q: %w", target.Name, err)
				}

				jumpUser = user
			}
		}

		name := mungeSite(target.Name, winscp, false)
		if previous, exists := sections[strings.ToLower(name)]; exists {
			return nil, fmt.Errorf("%s: session name %q collides with %q", f.source, target.Name, previous)
		}

		sections[strings.ToLower(name)] = target.Name

		if winscp {
			host, user = mungeSite(host, true, true), mungeSite(user, true, true)
		}

		output = fmt.Appendf(output, "[%s%s]\r\n", root, name)

		switch {
		case !f.registryOutput:
			output = fmt.Appendf(output, "HostName=%s\r\nUserName=%s\r\nPortNumber=%d\r\nFSProtocol=2\r\n", host, user, number)
			if jumpHost != "" {
				output = fmt.Appendf(output, "Tunnel=1\r\nTunnelHostName=%s\r\nTunnelUserName=%s\r\nTunnelPortNumber=%d\r\n", jumpHost, jumpUser, jumpPort)
			}
		case winscp:
			output = fmt.Appendf(output, "\"HostName\"=\"%s\"\r\n\"UserName\"=\"%s\"\r\n\"PortNumber\"=dword:%08x\r\n\"FSProtocol\"=dword:00000002\r\n", quote.Replace(host), quote.Replace(user), number)
			if jumpHost != "" {
				output = fmt.Appendf(output, "\"Tunnel\"=dword:00000001\r\n\"TunnelHostName\"=\"%s\"\r\n\"TunnelUserName\"=\"%s\"\r\n\"TunnelPortNumber\"=dword:%08x\r\n", jumpHost, jumpUser, jumpPort)
			} else {
				output = append(output, "\"Tunnel\"=dword:00000000\r\n"...)
			}
		default:
			output = fmt.Appendf(output, "\"HostName\"=\"%s\"\r\n\"UserName\"=\"%s\"\r\n\"PortNumber\"=dword:%08x\r\n\"Protocol\"=\"ssh\"\r\n", quote.Replace(host), quote.Replace(user), number)
		}

		output = append(output, "\r\n"...)
	}

	if f.registryOutput {
		return textunicode.UTF16(textunicode.LittleEndian, textunicode.UseBOM).NewEncoder().Bytes(output)
	}

	return output, nil
}

func winSCPJumpAddress(host, user, port string) (string, uint64, error) {
	if inner, ok := strings.CutPrefix(host, "["); ok && strings.HasSuffix(inner, "]") {
		host = inner[:len(inner)-1]
		if !strings.Contains(host, ":") {
			return "", 0, errors.New("invalid tunnel hostname")
		}
	}

	if host == "" || strings.HasPrefix(host, "-") || strings.HasPrefix(user, "-") {
		return "", 0, errors.New("invalid tunnel hostname or username")
	}

	if strings.Contains(host, ":") {
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() || ip.Zone() != "" {
			return "", 0, errors.New("invalid or unsupported tunnel IPv6 hostname")
		}
	} else if strings.ContainsFunc(host, invalidJumpCharacter) {
		return "", 0, errors.New("invalid tunnel hostname")
	}

	if strings.ContainsFunc(user, invalidJumpCharacter) {
		return "", 0, errors.New("invalid tunnel username")
	}

	n, err := strconv.ParseUint(cmp.Or(port, "22"), 10, 16)
	if err != nil || n == 0 {
		return "", 0, errors.New("invalid tunnel port")
	}

	return host, n, nil
}

func invalidJumpCharacter(c rune) bool {
	return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.'
}

func mungeSite(value string, winscp, stringValue bool) string {
	if winscp && strings.ContainsFunc(value, func(r rune) bool { return r > 0x7f }) {
		value = "\ufeff" + value
	}

	const hex = "0123456789ABCDEF"

	encoded := make([]byte, 0, len(value))

	for i := range len(value) {
		c := value[i]
		if c < ' ' || c > '~' || c == ' ' || c == '\\' || c == '?' || c == '%' || c == '*' && !stringValue || c == '.' && i == 0 {
			encoded = append(encoded, '%', hex[c>>4], hex[c&15])
		} else {
			encoded = append(encoded, c)
		}
	}

	return string(encoded)
}

func unmungeSite(value string, winscp bool) string {
	decoded, err := url.PathUnescape(value)
	if err != nil {
		return value
	}

	if !winscp && utf8.ValidString(decoded) {
		return decoded
	}

	if text, ok := strings.CutPrefix(decoded, "\ufeff"); ok {
		return text
	}

	text, _ := charmap.Windows1252.NewDecoder().String(decoded)

	return text
}
