package transformer

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type rdmValue string

func (value *rdmValue) UnmarshalJSON(data []byte) error {
	if len(data) != 0 && data[0] == '"' {
		return json.Unmarshal(data, (*string)(value))
	}
	if string(data) != "null" {
		*value = rdmValue(data)
	}
	return nil
}

type rdmAddress struct {
	Host     string   `xml:"Host,omitempty" json:"Host,omitempty"`
	HostName string   `xml:"HostName,omitempty" json:"HostName,omitempty"`
	URL      string   `xml:"Url,omitempty" json:"Url,omitempty"`
	UserName string   `xml:"UserName,omitempty" json:"UserName,omitempty"`
	Username string   `xml:"Username,omitempty" json:"Username,omitempty"`
	HostPort rdmValue `xml:"HostPort,omitempty" json:"HostPort,omitempty"`
	Port     rdmValue `xml:"Port,omitempty" json:"Port,omitempty"`
}

type rdmConnection struct {
	Name string   `xml:"Name" json:"Name"`
	Kind rdmValue `xml:"ConnectionType" json:"ConnectionType"`
	rdmAddress
	Terminal *rdmTerminal `xml:"Terminal,omitempty" json:"Terminal,omitempty"`
}

type rdmTerminal struct {
	rdmAddress
	SSHGateways *rdmValue `xml:"SSHGateways,omitempty" json:"SSHGateways,omitempty"`
}

type rdmDocument struct {
	XMLName     xml.Name        `xml:"RDMExport" json:"-"`
	Connections []rdmConnection `xml:"Connections>Connection" json:"Connections"`
}

type rdmFormat struct{ xml bool }

func (f rdmFormat) Parse(input io.Reader) (Targets, error) {
	text, err := readSiteText(input)
	if err != nil {
		return nil, err
	}
	text = strings.TrimSpace(text)
	var entries []rdmConnection
	switch {
	case strings.HasPrefix(text, "<"):
		decoder := xml.NewDecoder(strings.NewReader(text))
		decoder.CharsetReader = func(label string, data io.Reader) (io.Reader, error) {
			switch strings.ToLower(label) {
			case "utf-16", "utf-16le", "utf-16be":
				return data, nil
			default:
				return nil, fmt.Errorf("unsupported RDM XML encoding %q", label)
			}
		}
		for {
			token, err := decoder.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if start, ok := token.(xml.StartElement); ok && start.Name.Local == "Connection" {
				var entry rdmConnection
				if err := decoder.DecodeElement(&entry, &start); err != nil {
					return nil, err
				}
				entries = append(entries, entry)
			}
		}
	case strings.HasPrefix(text, "["):
		if err := json.Unmarshal([]byte(text), &entries); err != nil {
			return nil, err
		}
	default:
		var entry struct {
			rdmConnection
			Connections []rdmConnection
		}
		if err := json.Unmarshal([]byte(text), &entry); err != nil {
			return nil, err
		}
		entries = entry.Connections
		if entry.Kind != "" {
			entries = append(entries, entry.rdmConnection)
		}
	}
	var targets Targets
	taken := make(map[string]int)
	for _, entry := range entries {
		if !strings.EqualFold(string(entry.Kind), "SSHShell") && entry.Kind != "77" {
			continue
		}
		var host, user, port, endpoint string
		if terminal := entry.Terminal; terminal != nil {
			if terminal.SSHGateways != nil {
				return nil, fmt.Errorf("RDM SSH session %q uses unsupported Terminal.SSHGateways", entry.Name)
			}
			host = firstNonempty(terminal.Host, terminal.HostName)
			user = firstNonempty(terminal.UserName, terminal.Username)
			port = firstNonempty(string(terminal.HostPort), string(terminal.Port))
			endpoint = firstNonempty(terminal.URL)
		}
		host = firstNonempty(host, entry.Host, entry.HostName)
		user = firstNonempty(user, entry.UserName, entry.Username)
		port = firstNonempty(port, string(entry.HostPort), string(entry.Port))
		endpoint = firstNonempty(endpoint, entry.URL)
		if host == "" && endpoint != "" {
			literal := endpoint
			if inner, ok := strings.CutPrefix(literal, "["); ok && strings.HasSuffix(inner, "]") {
				literal = inner[:len(inner)-1]
			}
			if _, err := netip.ParseAddr(literal); err == nil {
				host = literal
			} else {
				if !strings.Contains(endpoint, "://") {
					endpoint = "ssh://" + endpoint
				}
				if address, err := url.Parse(endpoint); err == nil && strings.EqualFold(address.Scheme, "ssh") {
					host = address.Hostname()
					port = firstNonempty(port, address.Port())
					if address.User != nil {
						user = firstNonempty(user, address.User.Username())
					}
				}
			}
		}
		if hostname, inlinePort, err := net.SplitHostPort(host); err == nil {
			host, port = hostname, firstNonempty(port, inlinePort)
		}
		if host == "" {
			return nil, fmt.Errorf("RDM SSH session %q has no hostname", entry.Name)
		}
		options, err := targetOptions(host, user, port)
		if err != nil {
			return nil, fmt.Errorf("RDM SSH session %q: %w", entry.Name, err)
		}
		name := uniqueName(taken, entry.Name, host)
		targets = append(targets, Target{Name: name, Options: options})
	}
	return targets, nil
}

func (f rdmFormat) Marshal(targets Targets) ([]byte, error) {
	document := rdmDocument{Connections: make([]rdmConnection, 0, len(targets))}
	for _, target := range targets {
		if key := target.activeRoute(); key != "" {
			return nil, fmt.Errorf("RDM session %q: cannot export %s", target.Name, key)
		}
		if !representable(target.Name) {
			continue
		}
		host, user, port, err := target.siteFields()
		if err != nil {
			return nil, err
		}
		document.Connections = append(document.Connections, rdmConnection{
			Name: target.Name, Kind: "SSHShell",
			Terminal: &rdmTerminal{rdmAddress: rdmAddress{Host: host, UserName: user, HostPort: rdmValue(strconv.FormatUint(port, 10))}},
		})
	}
	if f.xml {
		return xml.MarshalIndent(document, "", "  ")
	}
	return json.MarshalIndent(document, "", "  ")
}

func firstNonempty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}
