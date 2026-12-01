package transformer

import (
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
			IdentityFile: first(target.Options, "identityfile"),
			ProxyJump:    first(target.Options, "proxyjump"),
			ProxyCommand: first(target.Options, "proxycommand"),
		}

		if paths := target.Options["identityfile"]; len(paths) > 1 {
			item.IdentityFile, item.IdentityFiles = "", paths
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

func parseJSONTargets(input io.Reader, wrappers []string, source string) ([]Target, error) {
	rows, err := jsonRows(input, wrappers, source == "termius")
	if err != nil {
		return nil, err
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
			if err := jsonIdentityFiles(i+1, objects, options); err != nil {
				return nil, err
			}
		}

		if raw, exists := record["openssh_options"]; exists && source == "" {
			if err := jsonOpenSSHOptions(i+1, raw, options); err != nil {
				return nil, err
			}
		}

		targets = append(targets, Target{Name: name, Options: options})
	}

	return targets, nil
}

func jsonRows(input io.Reader, wrappers []string, termius bool) ([]any, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}

	var document any
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, err
	}

	if object, ok := document.(map[string]any); ok {
		document = []any{object}

		for _, key := range wrappers {
			if rows, exists := object[key]; exists {
				document = rows

				break
			}
		}

		if groups, ok := object["groups"].([]any); ok && termius {
			rows, _ := document.([]any)
			if len(rows) == 1 && object["hosts"] == nil && object["items"] == nil {
				rows = nil
			}

			for _, group := range groups {
				fields, _ := group.(map[string]any)
				hosts, _ := fields["hosts"].([]any)
				rows = append(rows, hosts...)
			}

			return rows, nil
		}
	}

	rows, ok := document.([]any)
	if !ok {
		return nil, errors.New("json import requires an array or a host object")
	}

	return rows, nil
}

func jsonIdentityFiles(number int, objects [2]map[string]any, options map[string][]string) error {
	for _, object := range objects {
		values, ok := object["identity_files"]
		if !ok {
			continue
		}

		paths, ok := values.([]any)
		if !ok {
			return fmt.Errorf("json record %d identity_files must be an array", number)
		}

		delete(options, "identityfile")

		for _, value := range paths {
			path, ok := value.(string)
			if !ok || strings.TrimSpace(path) == "" || strings.ContainsFunc(path, unicode.IsControl) || strings.Contains(path, "-----BEGIN ") {
				return fmt.Errorf("json record %d has invalid identityfile", number)
			}

			options["identityfile"] = append(options["identityfile"], path)
		}

		break
	}

	return nil
}

func jsonOpenSSHOptions(number int, raw any, options map[string][]string) error {
	extra, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("json record %d openssh_options must be an object", number)
	}

	for _, key := range slices.Sorted(maps.Keys(extra)) {
		if !validSSHOption(key) {
			return fmt.Errorf("json record %d invalid openssh_options key %q", number, key)
		}

		values, ok := extra[key].([]any)
		if !ok {
			return fmt.Errorf("json record %d openssh_options.%s must be an array", number, key)
		}

		delete(options, key)

		for _, item := range values {
			value, ok := item.(string)
			if !ok || strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\r\n\x00") || strings.Contains(value, "-----BEGIN ") {
				return fmt.Errorf("json record %d has invalid openssh_options.%s value", number, key)
			}

			if key == "port" {
				if port, err := strconv.ParseUint(value, 10, 16); err != nil || port == 0 {
					return fmt.Errorf("json record %d has invalid openssh_options.port value", number)
				}
			}

			options[key] = append(options[key], value)
		}
	}

	return nil
}
