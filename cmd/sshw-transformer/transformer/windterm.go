package transformer

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
)

type windSession struct {
	Protocol     string          `json:"session.protocol"`
	Target       string          `json:"session.target"`
	Label        string          `json:"session.label"`
	Port         json.RawMessage `json:"session.port"`
	UUID         string          `json:"session.uuid,omitempty"`
	IdentityFile string          `json:"ssh.identityFilePath,omitempty"`
}

type windTermFormat struct{}

func (windTermFormat) Parse(input io.Reader) (Targets, error) {
	text, err := readSiteText(input)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	var targets Targets
	taken := make(map[string]int)
	for {
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			if err == io.EOF {
				return targets, nil
			}
			return nil, err
		}
		records := []json.RawMessage{raw}
		if bytes.HasPrefix(raw, []byte("[")) {
			if err := json.Unmarshal(raw, &records); err != nil {
				return nil, err
			}
		}
		for _, record := range records {
			var session windSession
			if err := json.Unmarshal(record, &session); err != nil {
				return nil, err
			}
			if !strings.EqualFold(session.Protocol, "ssh") {
				continue
			}
			host, user := strings.TrimSpace(session.Target), ""
			if at := strings.LastIndexByte(host, '@'); at >= 0 {
				user, host = host[:at], host[at+1:]
			}
			if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
				host = host[1 : len(host)-1]
			}
			if host == "" {
				return nil, fmt.Errorf("WindTerm session %q has no hostname", session.Label)
			}
			port := string(session.Port)
			if port == "null" {
				port = ""
			} else if strings.HasPrefix(port, `"`) {
				if err := json.Unmarshal(session.Port, &port); err != nil {
					return nil, err
				}
			}
			options, err := targetOptions(host, user, port)
			if err != nil {
				return nil, fmt.Errorf("WindTerm session %q: %w", session.Label, err)
			}
			if session.IdentityFile != "" {
				if !validWindIdentityFile(session.IdentityFile) {
					return nil, fmt.Errorf("WindTerm session %q: unsupported ssh.identityFilePath; expected a literal absolute path", session.Label)
				}
				options["identityfile"] = []string{session.IdentityFile}
			}
			name := uniqueName(taken, session.Label, host)
			targets = append(targets, Target{Name: name, Options: options})
		}
	}
}

func (windTermFormat) Marshal(targets Targets) ([]byte, error) {
	sessions := make([]windSession, 0, len(targets))
	for _, target := range targets {
		if key := target.activeRoute(); key != "" {
			return nil, fmt.Errorf("WindTerm session %q: cannot export %s", target.Name, key)
		}
		if !representable(target.Name) {
			continue
		}
		host, user, port, err := target.siteFields()
		if err != nil {
			return nil, err
		}
		if strings.Contains(host, ":") && !(strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]")) {
			host = "[" + host + "]"
		}
		if user != "" {
			host = user + "@" + host
		}
		var identity string
		if paths := target.Options["identityfile"]; len(paths) != 0 {
			if len(paths) != 1 || !validWindIdentityFile(paths[0]) {
				return nil, fmt.Errorf("WindTerm session %q: expected one literal absolute IdentityFile path", target.Name)
			}
			identity = paths[0]
		}
		var id [16]byte
		rand.Read(id[:])
		id[6] = id[6]&0x0f | 0x40
		id[8] = id[8]&0x3f | 0x80
		sessions = append(sessions, windSession{
			Protocol: "SSH", Target: host, Label: target.Name, Port: strconv.AppendUint(nil, port, 10),
			UUID: fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]), IdentityFile: identity,
		})
	}
	return json.MarshalIndent(sessions, "", "  ")
}

func validWindIdentityFile(value string) bool {
	if value == "" {
		return true
	}
	if strings.ContainsFunc(value, unicode.IsControl) || strings.ContainsAny(value, "%\"'") || strings.Contains(value, "${") || strings.Contains(value, "-----BEGIN ") {
		return false
	}
	if strings.HasPrefix(value, "/") {
		return !strings.HasPrefix(value, "//")
	}
	return len(value) >= 3 && (value[0] >= 'A' && value[0] <= 'Z' || value[0] >= 'a' && value[0] <= 'z') &&
		value[1] == ':' && (value[2] == '\\' || value[2] == '/')
}
