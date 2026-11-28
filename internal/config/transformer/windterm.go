package transformer

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

type windSession struct {
	Protocol string          `json:"session.protocol"`
	Target   string          `json:"session.target"`
	Label    string          `json:"session.label"`
	Port     json.RawMessage `json:"session.port"`
	UUID     string          `json:"session.uuid,omitempty"`
}

func ParseWindTerm(input io.Reader) (Targets, error) {
	text, err := readSiteText(input)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	var targets Targets
	taken := make(map[string]struct{})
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
			name := uniqueName(taken, session.Label, host)
			taken[name] = struct{}{}
			targets = append(targets, Target{Name: name, Options: options})
		}
	}
}

func MarshalWindTerm(targets Targets) ([]byte, error) {
	sessions := make([]windSession, 0, len(targets))
	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}
		host, user, port, err := target.siteFields()
		if err != nil {
			return nil, err
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if user != "" {
			host = user + "@" + host
		}
		var id [16]byte
		rand.Read(id[:])
		id[6] = id[6]&0x0f | 0x40
		id[8] = id[8]&0x3f | 0x80
		sessions = append(sessions, windSession{
			Protocol: "SSH", Target: host, Label: target.Name, Port: strconv.AppendUint(nil, port, 10),
			UUID: fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]),
		})
	}
	return json.MarshalIndent(sessions, "", "  ")
}
