package transformer

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"uuid"
)

type jsonFormat struct{}

func (jsonFormat) Parse(input io.Reader) ([]Target, error) {
	return parseJSONTargets(input, []string{"hosts", "servers", "nodes", "items"}, "")
}

func (jsonFormat) Marshal(targets []Target) ([]byte, error) {
	type host struct {
		Name           string              `json:"name"`
		Host           string              `json:"host"`
		User           string              `json:"user,omitempty"`
		Port           any                 `json:"port,omitempty"`
		IdentityFile   string              `json:"identity_file,omitempty"`
		IdentityFiles  []string            `json:"identity_files,omitempty"`
		ProxyJump      string              `json:"proxy_jump,omitempty"`
		ProxyCommand   string              `json:"proxy_command,omitempty"`
		OpenSSHOptions map[string][]string `json:"openssh_options,omitempty"`
	}

	document := struct {
		Hosts []host `json:"hosts"`
	}{Hosts: make([]host, 0, len(targets))}

	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}

		item := host{
			Name:         target.Name,
			Host:         cmp.Or(first(target.Options, "hostname"), target.Name),
			User:         first(target.Options, "user"),
			ProxyJump:    first(target.Options, "proxyjump"),
			ProxyCommand: first(target.Options, "proxycommand"),
		}

		paths := target.Options["identityfile"]
		for _, path := range paths {
			if strings.TrimSpace(path) == "" || hasControl("identityfile", path) || strings.Contains(path, "-----BEGIN ") {
				return nil, fmt.Errorf("target %q has invalid identityfile", target.Name)
			}
		}

		if len(paths) == 1 {
			item.IdentityFile = paths[0]
		} else if len(paths) > 1 {
			item.IdentityFiles = paths
		}

		if port := first(target.Options, "port"); port != "" {
			if n, err := strconv.ParseUint(port, 10, 16); err == nil {
				item.Port = n
			} else {
				item.Port = port
			}
		}

		if len(target.Options["hostname"]) == 0 {
			item.OpenSSHOptions = map[string][]string{"hostname": {}}
		}

		for _, key := range slices.Sorted(maps.Keys(target.Options)) {
			values := target.Options[key]
			if _, core := opensshKeywords[key]; core && (len(values) <= 1 || key == "identityfile") {
				continue
			}

			if !validSSHOption(key) {
				return nil, fmt.Errorf("target %q has invalid OpenSSH option %q", target.Name, key)
			}

			for _, value := range values {
				if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\r\n\x00") || strings.Contains(value, "-----BEGIN ") {
					return nil, fmt.Errorf("target %q has invalid %s value", target.Name, key)
				}
			}

			if item.OpenSSHOptions == nil {
				item.OpenSSHOptions = make(map[string][]string)
			}

			item.OpenSSHOptions[key] = values
		}

		document.Hosts = append(document.Hosts, item)
	}

	return json.MarshalIndent(document, "", "  ")
}

//nolint:maintidx // single-use helpers are inlined into this entry point.
func parseJSONTargets(input io.Reader, wrappers []string, source string) ([]Target, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}

	var document any
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, err
	}

	rows, ok := document.([]any)

	if object, isObject := document.(map[string]any); isObject {
		document = []any{object}

		for _, key := range wrappers {
			if wrapped, exists := object[key]; exists {
				if _, isArray := wrapped.([]any); !isArray {
					return nil, fmt.Errorf("json import requires %s to be an array", key)
				}

				document = wrapped

				break
			}
		}

		rows, ok = document.([]any)

		if groups, isGroups := object["groups"].([]any); isGroups && source == "termius" {
			if len(rows) == 1 && object["hosts"] == nil && object["items"] == nil {
				rows = nil
			}

			for _, group := range groups {
				fields, _ := group.(map[string]any)
				hosts, _ := fields["hosts"].([]any)
				rows = append(rows, hosts...)
			}
		}
	}

	if !ok {
		return nil, errors.New("json import requires an array or a host object")
	}

	optionFields := []struct {
		key   string
		names []string
	}{
		{"identityfile", []string{"identity_file", "identityFile", "key_path", "keyPath", "privateKeyPath"}},
		{"proxyjump", []string{"proxy_jump", "proxyJump", "jump_host", "jumpHost", "bastion"}},
		{"proxycommand", []string{"proxy_command", "proxyCommand"}},
	}
	if source == "electerm" {
		optionFields = optionFields[:1]
		optionFields[0].names = []string{"privateKeyPath"}
	}

	var targets []Target

	taken := make(map[string]int)

	for i, row := range rows {
		record, ok := row.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("json record %d must be an object", i+1)
		}

		switch source {
		case "electerm":
			if kind, ok := record["type"].(string); ok && kind != "" && !strings.EqualFold(kind, "ssh") {
				continue
			}

			if raw := record["connectionHoppings"]; raw != nil {
				if hops, ok := raw.([]any); !ok || len(hops) != 0 {
					return nil, fmt.Errorf("electerm record %d: connectionHoppings is not supported", i+1)
				}
			}

			proxy := record["proxy"]
			if legacy, ok := proxy.(map[string]any); ok {
				proxy = legacy["proxyIp"]
			}

			if proxy != nil && proxy != "" {
				return nil, fmt.Errorf("electerm record %d: proxy is not supported", i+1)
			}
		case "finalshell":
			//nolint:misspell // FinalShell spells the field this way.
			if kind, ok := record["conection_type"]; ok && kind != float64(100) && kind != "100" {
				continue
			}

			if deleted, ok := record["delete_time"]; ok && deleted != float64(0) && deleted != "0" {
				continue
			}
		}

		nested, _ := record["ssh_config"].(map[string]any)
		objects := [...]map[string]any{record, nested}

		for _, object := range objects {
			if command := object["proxyCommand"]; source == "electerm" && command != nil {
				value, ok := command.(string)

				value = strings.TrimSpace(value)
				if !ok || value != "" && !strings.EqualFold(value, "none") {
					return nil, fmt.Errorf("electerm record %d: proxyCommand is not supported", i+1)
				}
			}

			if port, exists := object["port"]; exists {
				switch port.(type) {
				case string, float64:
				default:
					return nil, fmt.Errorf("json record %d has invalid port type", i+1)
				}
			}
		}

		field := func(trim bool, keys ...string) string {
			for _, object := range objects {
				for _, key := range keys {
					switch value := object[key].(type) {
					case string:
						if stripped := strings.TrimSpace(value); stripped != "" {
							if trim {
								return stripped
							}

							return value
						}
					case float64:
						if key == "port" {
							return strconv.FormatFloat(value, 'f', -1, 64)
						}
					}
				}
			}

			return ""
		}

		host := field(true, "host", "hostname", "ip", "address", "server")
		if host == "" {
			if source == "electerm" {
				continue
			}

			return nil, fmt.Errorf("json record %d has no hostname", i+1)
		}

		name := uniqueName(taken, field(true, "name", "label", "alias", "title", "id"), host)

		options, err := targetOptions(host, field(true, "user", "username", "user_name", "userName", "login"), field(true, "port"))
		if err != nil {
			return nil, fmt.Errorf("json record %d: %w", i+1, err)
		}

		for _, option := range optionFields {
			if value := field(option.key != "identityfile", option.names...); value != "" {
				if hasControl(option.key, value) || strings.Contains(value, "-----BEGIN ") {
					return nil, fmt.Errorf("json record %d has invalid %s", i+1, option.key)
				}

				options[option.key] = []string{value}
			}
		}

		if source != "electerm" {
			for _, object := range objects {
				values, exists := object["identity_files"]
				if !exists {
					continue
				}

				paths, isArray := values.([]any)
				if !isArray {
					return nil, fmt.Errorf("json record %d identity_files must be an array", i+1)
				}

				delete(options, "identityfile")

				for _, value := range paths {
					path, isString := value.(string)
					if !isString || strings.TrimSpace(path) == "" || strings.ContainsFunc(path, unicode.IsControl) || strings.Contains(path, "-----BEGIN ") {
						return nil, fmt.Errorf("json record %d has invalid identityfile", i+1)
					}

					options["identityfile"] = append(options["identityfile"], path)
				}

				break
			}
		}

		if raw, exists := record["openssh_options"]; exists && source == "" {
			extra, isObject := raw.(map[string]any)
			if !isObject {
				return nil, fmt.Errorf("json record %d openssh_options must be an object", i+1)
			}

			for _, key := range slices.Sorted(maps.Keys(extra)) {
				if !validSSHOption(key) {
					return nil, fmt.Errorf("json record %d invalid openssh_options key %q", i+1, key)
				}

				values, isArray := extra[key].([]any)
				if !isArray {
					return nil, fmt.Errorf("json record %d openssh_options.%s must be an array", i+1, key)
				}

				delete(options, key)

				for _, item := range values {
					value, isString := item.(string)
					if !isString || strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\r\n\x00") || strings.Contains(value, "-----BEGIN ") {
						return nil, fmt.Errorf("json record %d has invalid openssh_options.%s value", i+1, key)
					}

					if key == "port" {
						if port, err := strconv.ParseUint(value, 10, 16); err != nil || port == 0 {
							return nil, fmt.Errorf("json record %d has invalid openssh_options.port value", i+1)
						}
					}

					options[key] = append(options[key], value)
				}
			}
		}

		targets = append(targets, Target{Name: name, Options: options})
	}

	return targets, nil
}

type (
	electermFormat   struct{}
	finalShellFormat struct{}
)

func (electermFormat) Parse(input io.Reader) ([]Target, error) {
	return parseJSONTargets(input, []string{"bookmarks"}, "electerm")
}

func (electermFormat) Marshal(targets []Target) ([]byte, error) {
	type bookmark struct {
		ID             string `json:"id"`
		Type           string `json:"type"`
		Title          string `json:"title"`
		Host           string `json:"host"`
		Username       string `json:"username,omitempty"`
		Port           uint64 `json:"port"`
		PrivateKeyPath string `json:"privateKeyPath,omitempty"`
		EnableSSH      bool   `json:"enableSsh"`
		EnableSFTP     bool   `json:"enableSftp"`
	}

	bookmarks := make([]bookmark, 0, len(targets))

	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}

		host, user, port, err := target.siteFields()
		if err != nil {
			return nil, err
		}

		var identity string

		for _, path := range target.Options["identityfile"] {
			if strings.EqualFold(path, "none") {
				continue
			}

			if identity != "" || strings.TrimSpace(path) == "" || hasControl("identityfile", path) || strings.Contains(path, "-----BEGIN ") {
				return nil, fmt.Errorf("electerm bookmark %q: expected one valid private key path", target.Name)
			}

			identity = path
		}

		bookmarks = append(bookmarks, bookmark{
			ID: target.Name, Type: "ssh", Title: target.Name, Host: host, Username: user, Port: port,
			PrivateKeyPath: identity, EnableSSH: true, EnableSFTP: true,
		})
	}

	return json.MarshalIndent(struct {
		Bookmarks      []bookmark `json:"bookmarks"`
		BookmarkGroups []struct{} `json:"bookmarkGroups"`
	}{bookmarks, []struct{}{}}, "", "  ")
}

func (finalShellFormat) Parse(input io.Reader) ([]Target, error) {
	return parseJSONTargets(input, []string{"connections", "conn"}, "finalshell")
}

func (finalShellFormat) Marshal(targets []Target) ([]byte, error) {
	type connection struct {
		Name     string `json:"name"`
		Host     string `json:"host"`
		UserName string `json:"user_name,omitempty"`
		Port     uint64 `json:"port"`
		Type     int    `json:"conection_type"` //nolint:misspell // FinalShell spells the field this way.
	}

	result := make([]connection, 0, len(targets))

	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}

		port, err := strconv.ParseUint(cmp.Or(first(target.Options, "port"), "22"), 10, 16)
		if err != nil {
			return nil, err
		}

		result = append(result, connection{target.Name, cmp.Or(first(target.Options, "hostname"), target.Name), first(target.Options, "user"), port, 100})
	}

	if len(result) == 1 {
		return json.MarshalIndent(result[0], "", "  ")
	}

	return json.MarshalIndent(result, "", "  ")
}

type termiusFormat struct{}

func (termiusFormat) Parse(input io.Reader) ([]Target, error) {
	text, err := readText(input)
	if err != nil {
		return nil, err
	}

	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		return parseJSONTargets(strings.NewReader(text), []string{"hosts", "items"}, "termius")
	}

	blocks, err := openSSHFormat{}.Parse(strings.NewReader(text))
	if err != nil {
		return nil, err
	}

	return resolveHosts(blocks)
}

func (termiusFormat) Marshal(targets []Target) ([]byte, error) {
	aliases := make(map[string]string, len(targets))
	taken := make(map[string]int, len(targets))

	for _, target := range targets {
		if representable(target.Name) && target.Name != "" && !strings.ContainsAny(target.Name, "#\"'\\,") && !strings.ContainsFunc(target.Name, unicode.IsControl) {
			aliases[target.Name] = target.Name
			taken[target.Name] = 2
		}
	}

	for _, target := range targets {
		if aliases[target.Name] != "" || strings.ContainsAny(target.Name, "*?") || strings.HasPrefix(target.Name, "!") {
			continue
		}

		name := strings.Map(func(r rune) rune {
			if strings.ContainsRune("#\"'\\,", r) || unicode.IsSpace(r) || unicode.IsControl(r) {
				return '-'
			}

			return r
		}, target.Name)
		aliases[target.Name] = uniqueName(taken, name, "host")
	}

	hosts := make([]Target, 0, len(targets))

	for _, target := range targets {
		alias := aliases[target.Name]
		if alias == "" {
			continue
		}

		if command := strings.TrimSpace(first(target.Options, "proxycommand")); command != "" && !strings.EqualFold(command, "none") {
			return nil, fmt.Errorf("termius host %q: cannot export ProxyCommand for Termius import", alias)
		}

		host, user, _, err := target.siteFields()
		if err != nil {
			return nil, err
		}

		options, err := targetOptions(strings.ReplaceAll(host, "%", "%%"), user, first(target.Options, "port"))
		if err != nil {
			return nil, err
		}

		for _, path := range target.Options["identityfile"] {
			if strings.TrimSpace(path) == "" || strings.ContainsFunc(path, unicode.IsControl) || strings.Contains(path, "-----BEGIN ") {
				return nil, fmt.Errorf("termius host %q has an invalid private key path", target.Name)
			}

			options["identityfile"] = append(options["identityfile"], path)
		}

		if jump := first(target.Options, "proxyjump"); strings.EqualFold(jump, "none") {
			options["proxyjump"] = []string{jump}
		} else if jump != "" {
			chain := strings.Split(jump, ",")
			for i, part := range chain {
				if mapped := aliases[part]; mapped != "" {
					chain[i] = mapped
				}
			}

			options["proxyjump"] = []string{strings.Join(chain, ",")}
		}

		hosts = append(hosts, Target{Name: alias, Options: options})
	}

	return openSSHFormat{}.Marshal(hosts)
}

type windSession struct {
	Protocol     string          `json:"session.protocol"`
	Target       string          `json:"session.target"`
	Label        string          `json:"session.label"`
	Port         json.RawMessage `json:"session.port"`
	UUID         string          `json:"session.uuid,omitempty"`
	IdentityFile string          `json:"ssh.identityFilePath,omitempty"`
}

type windTermFormat struct{}

func (windTermFormat) Parse(input io.Reader) ([]Target, error) {
	text, err := readText(input)
	if err != nil {
		return nil, err
	}

	decoder := json.NewDecoder(strings.NewReader(text))
	taken := make(map[string]int)

	var targets []Target

	for {
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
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

			targets = append(targets, Target{Name: uniqueName(taken, session.Label, host), Options: options})
		}
	}
}

func (windTermFormat) Marshal(targets []Target) ([]byte, error) {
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

		if strings.Contains(host, ":") && (!strings.HasPrefix(host, "[") || !strings.HasSuffix(host, "]")) {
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

		sessions = append(sessions, windSession{
			Protocol: "SSH", Target: host, Label: target.Name, Port: strconv.AppendUint(nil, port, 10),
			UUID: uuid.New().String(), IdentityFile: identity,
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
