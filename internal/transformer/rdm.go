package transformer

import (
	"encoding/json"
	"encoding/xml"
	"errors"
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
	Host     string   `json:"Host,omitempty"     xml:"Host,omitempty"`
	HostName string   `json:"HostName,omitempty" xml:"HostName,omitempty"`
	URL      string   `json:"Url,omitempty"      xml:"Url,omitempty"`
	UserName string   `json:"UserName,omitempty" xml:"UserName,omitempty"`
	Username string   `json:"Username,omitempty" xml:"Username,omitempty"`
	HostPort rdmValue `json:"HostPort,omitempty" xml:"HostPort,omitempty"`
	Port     rdmValue `json:"Port,omitempty"     xml:"Port,omitempty"`
}

type rdmConnection struct {
	Name string   `json:"Name"           xml:"Name"`
	Kind rdmValue `json:"ConnectionType" xml:"ConnectionType"`
	rdmAddress
	Terminal *rdmTerminal `json:"Terminal,omitempty" xml:"Terminal,omitempty"`
}

type rdmTerminal struct {
	rdmAddress
	SSHGateways *rdmValue `json:"SSHGateways,omitempty" xml:"SSHGateways,omitempty"`
}

type rdmDocument struct {
	XMLName     xml.Name        `json:"-"           xml:"RDMExport"`
	Connections []rdmConnection `json:"Connections" xml:"Connections>Connection"`
}

type rdmFormat struct{ xml bool }

func (rdmFormat) Parse(input io.Reader) ([]Target, error) {
	text, err := readText(input)
	if err != nil {
		return nil, err
	}

	entries, err := rdmEntries(strings.TrimSpace(text))
	if err != nil {
		return nil, err
	}

	taken := make(map[string]int)

	var targets []Target

	for _, entry := range entries {
		if !strings.EqualFold(string(entry.Kind), "SSHShell") && entry.Kind != "77" {
			continue
		}

		var address rdmAddress

		if terminal := entry.Terminal; terminal != nil {
			if terminal.SSHGateways != nil {
				return nil, fmt.Errorf("RDM SSH session %q uses unsupported Terminal.SSHGateways", entry.Name)
			}

			address = terminal.rdmAddress
		}

		host := firstNonempty(address.Host, address.HostName, entry.Host, entry.HostName)
		user := firstNonempty(address.UserName, address.Username, entry.UserName, entry.Username)
		port := firstNonempty(string(address.HostPort), string(address.Port), string(entry.HostPort), string(entry.Port))

		if endpoint := firstNonempty(address.URL, entry.URL); host == "" && endpoint != "" {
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

				if location, err := url.Parse(endpoint); err == nil && strings.EqualFold(location.Scheme, "ssh") {
					host = location.Hostname()
					port = firstNonempty(port, location.Port())

					if location.User != nil {
						user = firstNonempty(user, location.User.Username())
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

		targets = append(targets, Target{Name: uniqueName(taken, entry.Name, host), Options: options})
	}

	return targets, nil
}

func (f rdmFormat) Marshal(targets []Target) ([]byte, error) {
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

func rdmEntries(text string) ([]rdmConnection, error) {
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
			if errors.Is(err, io.EOF) {
				return entries, nil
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

		return entries, nil
	default:
		var entry struct {
			rdmConnection

			Connections []rdmConnection `json:"Connections"`
		}
		if err := json.Unmarshal([]byte(text), &entry); err != nil {
			return nil, err
		}

		if entry.Kind != "" {
			return append(entry.Connections, entry.rdmConnection), nil
		}

		return entry.Connections, nil
	}
}
