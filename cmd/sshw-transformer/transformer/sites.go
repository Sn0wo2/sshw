package transformer

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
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

func (f sitesFormat) Parse(input io.Reader) (Targets, error) {
	text, err := readSiteText(input)
	if err != nil {
		return nil, err
	}
	text = strings.TrimSpace(text)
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
				name = unmungeSite(name, f.source == "winscp")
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
		case "hostname", "username", "protocol", "portnumber", "fsprotocol", "proxymethod":
		case "proxytype":
			if f.source == "winscp" {
				continue
			}
		default:
			if f.source != "winscp" || !strings.HasPrefix(key, "tunnel") {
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
		if f.source == "winscp" && (key == "hostname" || key == "username" || key == "tunnelhostname" || key == "tunnelusername") {
			value = unmungeSite(value, true)
		}
		fields[key] = value
	}
	var targets Targets
	taken := make(map[string]int)
	for _, entry := range sites {
		host, user := entry.fields["hostname"], entry.fields["username"]
		if f.source == "winscp" {
			// WinSCP reads HostName after UserName and lets user@host override it.
			if at := strings.LastIndexByte(host, '@'); at >= 0 {
				user, host = host[:at], host[at+1:]
			}
		}
		if host == "" || strings.EqualFold(entry.name, "Default Settings") {
			continue
		}
		port := entry.fields["portnumber"]
		if f.source == "winscp" {
			switch entry.fields["fsprotocol"] {
			case "", "0", "1", "2":
			default:
				continue
			}
		} else {
			protocol := entry.fields["protocol"]
			switch {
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
		if f.source == "winscp" {
			jump, err := winSCPTunnel(entry.fields)
			if err != nil {
				return nil, fmt.Errorf("%s site %q: %w", f.source, entry.name, err)
			}
			if jump != "" {
				options["proxyjump"] = []string{jump}
			}
		} else if method := entry.fields["proxymethod"]; method != "" && method != "0" {
			return nil, fmt.Errorf("%s site %q: unsupported ProxyMethod %q", f.source, entry.name, method)
		} else if legacy := entry.fields["proxytype"]; method == "" && legacy != "" && legacy != "0" {
			return nil, fmt.Errorf("%s site %q: unsupported ProxyType %q", f.source, entry.name, legacy)
		}
		name := uniqueName(taken, entry.name, host)
		targets = append(targets, Target{Name: name, Options: options})
	}
	return targets, nil
}

func winSCPTunnel(fields map[string]string) (string, error) {
	if method := fields["proxymethod"]; method != "" && method != "0" && !strings.EqualFold(method, "none") {
		return "", fmt.Errorf("unsupported ProxyMethod %q", method)
	}
	switch enabled := strings.ToLower(fields["tunnel"]); enabled {
	case "", "0", "false", "off":
		return "", nil
	case "true", "on":
	default:
		if n, err := strconv.ParseInt(enabled, 10, 32); err != nil {
			return "", fmt.Errorf("invalid Tunnel setting")
		} else if n == 0 {
			return "", nil
		}
	}
	for key, value := range fields {
		switch key {
		case "tunnel", "tunnelhostname", "tunnelusername", "tunnelportnumber", "proxymethod":
		case "tunnellocalportnumber":
			if value != "" && value != "0" {
				return "", fmt.Errorf("unsupported tunnel setting %s", key)
			}
		default:
			if strings.HasPrefix(key, "tunnel") && value != "" {
				return "", fmt.Errorf("unsupported tunnel setting %s", key)
			}
		}
	}
	host, user, port := fields["tunnelhostname"], fields["tunnelusername"], fields["tunnelportnumber"]
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		user, host = host[:at], host[at+1:]
		if user == "" {
			return "", fmt.Errorf("invalid tunnel username")
		}
	}
	host, number, err := winSCPJumpAddress(host, user, port)
	if err != nil {
		return "", err
	}
	jump := net.JoinHostPort(host, strconv.FormatUint(number, 10))
	if user != "" {
		jump = user + "@" + jump
	}
	return jump, nil
}

func winSCPJumpAddress(host, user, port string) (string, uint64, error) {
	if inner, ok := strings.CutPrefix(host, "["); ok && strings.HasSuffix(inner, "]") {
		host = inner[:len(inner)-1]
		if !strings.Contains(host, ":") {
			return "", 0, fmt.Errorf("invalid tunnel hostname")
		}
	}
	if host == "" || strings.HasPrefix(host, "-") || strings.HasPrefix(user, "-") {
		return "", 0, fmt.Errorf("invalid tunnel hostname or username")
	}
	if strings.Contains(host, ":") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return "", 0, fmt.Errorf("invalid or unsupported tunnel IPv6 hostname")
		}
	} else if strings.ContainsFunc(host, invalidJumpCharacter) {
		return "", 0, fmt.Errorf("invalid tunnel hostname")
	}
	if strings.ContainsFunc(user, invalidJumpCharacter) {
		return "", 0, fmt.Errorf("invalid tunnel username")
	}
	if port == "" {
		port = "22"
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", 0, fmt.Errorf("invalid tunnel port")
	}
	return host, n, nil
}

func invalidJumpCharacter(c rune) bool {
	return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.')
}

func (f sitesFormat) Marshal(targets Targets) ([]byte, error) {
	var output strings.Builder
	root := `Sessions\`
	if f.registryOutput {
		output.WriteString("Windows Registry Editor Version 5.00\r\n\r\n")
		root = f.registryRoot
	}
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	winscp := f.source == "winscp"
	var endpoints map[string]Target
	if winscp {
		endpoints = make(map[string]Target, len(targets))
		for _, target := range targets {
			if representable(target.Name) {
				endpoints[target.Name] = target
			}
		}
	}
	sections := make(map[string]string, len(targets))
	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}
		if route := target.activeRoute(); !winscp && route != "" {
			return nil, fmt.Errorf("%s site %q: cannot export %s", f.source, target.Name, route)
		}
		host, user, number, err := target.siteFields()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.source, err)
		}
		var jumpHost, jumpUser string
		var jumpPort uint64
		if winscp {
			jump, command := strings.TrimSpace(first(target.Options, "proxyjump")), strings.TrimSpace(first(target.Options, "proxycommand"))
			if command != "" && !strings.EqualFold(command, "none") {
				return nil, fmt.Errorf("winscp site %q: exporting ProxyCommand is not supported", target.Name)
			}
			if jump != "" && !strings.EqualFold(jump, "none") {
				if strings.ContainsRune(jump, ',') {
					return nil, fmt.Errorf("winscp site %q: cannot export a ProxyJump chain", target.Name)
				}
				if user, addr, ok := strings.Cut(jump, "@"); ok {
					jumpUser, jump = user, addr
					if jumpUser == "" {
						return nil, fmt.Errorf("winscp site %q: invalid ProxyJump username", target.Name)
					}
				}
				jumpHost = jump
				var jumpPortText string
				if host, port, err := net.SplitHostPort(jump); err == nil {
					if port == "" {
						return nil, fmt.Errorf("winscp site %q: empty ProxyJump port", target.Name)
					}
					jumpHost, jumpPortText = host, port
				}
				if endpoint, exists := endpoints[jumpHost]; exists {
					if endpoint.activeRoute() != "" {
						return nil, fmt.Errorf("winscp site %q: cannot export a jump profile %q that uses another route", target.Name, jumpHost)
					}
					if host := first(endpoint.Options, "hostname"); host != "" {
						jumpHost = host
					}
					if jumpUser == "" {
						jumpUser = first(endpoint.Options, "user")
					}
					if jumpPortText == "" {
						jumpPortText = first(endpoint.Options, "port")
					}
				}
				jumpHost, jumpPort, err = winSCPJumpAddress(jumpHost, jumpUser, jumpPortText)
				if err != nil {
					return nil, fmt.Errorf("winscp site %q: %w", target.Name, err)
				}
			}
		}
		name := mungeSite(target.Name, winscp, false)
		// Registry section keys are case-insensitive.
		if previous, exists := sections[strings.ToLower(name)]; exists {
			return nil, fmt.Errorf("%s: session name %q collides with %q", f.source, target.Name, previous)
		}
		sections[strings.ToLower(name)] = target.Name
		if winscp {
			host, user = mungeSite(host, true, true), mungeSite(user, true, true)
		}
		fmt.Fprintf(&output, "[%s%s]\r\n", root, name)
		switch {
		case f.registryOutput:
			fmt.Fprintf(&output, "\"HostName\"=\"%s\"\r\n\"UserName\"=\"%s\"\r\n\"PortNumber\"=dword:%08x\r\n", quote.Replace(host), quote.Replace(user), number)
			if winscp {
				output.WriteString("\"FSProtocol\"=dword:00000002\r\n")
				if jumpHost != "" {
					fmt.Fprintf(&output, "\"Tunnel\"=dword:00000001\r\n\"TunnelHostName\"=\"%s\"\r\n\"TunnelUserName\"=\"%s\"\r\n\"TunnelPortNumber\"=dword:%08x\r\n", jumpHost, jumpUser, jumpPort)
				}
			} else {
				output.WriteString("\"Protocol\"=\"ssh\"\r\n")
			}
		default:
			fmt.Fprintf(&output, "HostName=%s\r\nUserName=%s\r\nPortNumber=%d\r\nFSProtocol=2\r\n", host, user, number)
			if jumpHost != "" {
				fmt.Fprintf(&output, "Tunnel=1\r\nTunnelHostName=%s\r\nTunnelUserName=%s\r\nTunnelPortNumber=%d\r\n", jumpHost, jumpUser, jumpPort)
			}
		}
		output.WriteString("\r\n")
	}
	if f.registryOutput {
		return textunicode.UTF16(textunicode.LittleEndian, textunicode.UseBOM).NewEncoder().Bytes([]byte(output.String()))
	}
	return []byte(output.String()), nil
}

func mungeSite(value string, winscp, stringValue bool) string {
	if winscp && strings.ContainsFunc(value, func(r rune) bool { return r > 0x7f }) {
		value = "\ufeff" + value
	}
	const hex = "0123456789ABCDEF"
	var encoded strings.Builder
	for i := range len(value) {
		c := value[i]
		if c < ' ' || c > '~' || c == ' ' || c == '\\' || c == '?' || c == '%' || c == '*' && !stringValue || c == '.' && i == 0 {
			encoded.WriteByte('%')
			encoded.WriteByte(hex[c>>4])
			encoded.WriteByte(hex[c&15])
		} else {
			encoded.WriteByte(c)
		}
	}
	return encoded.String()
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

func readSiteText(input io.Reader) (string, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return "", err
	}
	switch {
	case strings.HasPrefix(string(data), "\xff\xfe"), strings.HasPrefix(string(data), "\xfe\xff"):
		if len(data)%2 != 0 {
			return "", fmt.Errorf("truncated UTF-16 input")
		}
		data, err = textunicode.UTF16(textunicode.LittleEndian, textunicode.ExpectBOM).NewDecoder().Bytes(data)
	case strings.HasPrefix(string(data), "<\x00"), strings.HasPrefix(string(data), "\x00<"):
		if len(data)%2 != 0 {
			return "", fmt.Errorf("truncated UTF-16 input")
		}
		order := textunicode.LittleEndian
		if data[0] == 0 {
			order = textunicode.BigEndian
		}
		data, err = textunicode.UTF16(order, textunicode.IgnoreBOM).NewDecoder().Bytes(data)
	case !utf8.Valid(data):
		data, err = charmap.Windows1252.NewDecoder().Bytes(data)
	}
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(string(data), "\ufeff"), nil
}
