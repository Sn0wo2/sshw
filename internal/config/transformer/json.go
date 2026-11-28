package transformer

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
)

// ParseJSON reads a common JSON host list: a top-level array, a single host
// object or an object with a hosts, servers, nodes or items array. Recognized
// fields are name/label/alias/title/id, host/hostname/ip/address/server,
// user/username/user_name/userName/login, port, identity_file/identityFile/
// key_path/private_key/privateKey, proxy_jump/proxyJump/jump_host/jumpHost/
// bastion and a nested ssh_config object. Everything else, including
// credentials, is ignored.
func ParseJSON(input io.Reader) (Targets, error) {
	return parseJSONTargets(input, []string{"hosts", "servers", "nodes", "items"}, "")
}

func parseJSONTargets(input io.Reader, wrappers []string, source string) (Targets, error) {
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
		if source == "termius" {
			if groups, ok := object["groups"].([]any); ok {
				rows, _ := document.([]any)
				if len(rows) == 1 && object["hosts"] == nil && object["items"] == nil {
					rows = nil
				}
				for _, group := range groups {
					fields, _ := group.(map[string]any)
					hosts, _ := fields["hosts"].([]any)
					rows = append(rows, hosts...)
				}
				document = rows
			}
		}
	}
	rows, ok := document.([]any)
	if !ok {
		return nil, fmt.Errorf("json import requires an array or a host object")
	}
	identityFields := []string{"identity_file", "identityFile", "key_path", "keyPath", "privateKeyPath", "private_key", "privateKey"}
	jumpFields := []string{"proxy_jump", "proxyJump", "jump_host", "jumpHost", "bastion"}
	if source == "electerm" {
		identityFields = []string{"privateKeyPath"}
		jumpFields = nil
	}
	var targets Targets
	taken := map[string]struct{}{}
	for i, row := range rows {
		record, ok := row.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("json record %d must be an object", i+1)
		}
		if source == "electerm" {
			if kind, ok := record["type"].(string); ok && kind != "" && !strings.EqualFold(kind, "ssh") {
				continue
			}
		}
		if source == "finalshell" {
			if kind, ok := record["conection_type"]; ok && kind != float64(100) && kind != "100" {
				continue
			}
			if deleted, ok := record["delete_time"]; ok && deleted != float64(0) && deleted != "0" {
				continue
			}
		}
		nested, _ := record["ssh_config"].(map[string]any)
		field := func(keys ...string) string {
			for _, object := range []map[string]any{record, nested} {
				for _, key := range keys {
					switch value := object[key].(type) {
					case string:
						if value = strings.TrimSpace(value); value != "" {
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
		host := field("host", "hostname", "ip", "address", "server")
		if host == "" {
			if source == "electerm" {
				continue
			}
			return nil, fmt.Errorf("json record %d has no hostname", i+1)
		}
		name := uniqueName(taken, field("name", "label", "alias", "title", "id"), host)
		options, err := targetOptions(host, field("user", "username", "user_name", "userName", "login"), field("port"))
		if err != nil {
			return nil, fmt.Errorf("json record %d: %w", i+1, err)
		}
		for key, keys := range map[string][]string{"identityfile": identityFields, "proxyjump": jumpFields, "proxycommand": {"proxy_command", "proxyCommand"}} {
			if source == "electerm" && key == "proxycommand" {
				continue
			}
			if value := field(keys...); value != "" {
				if strings.ContainsFunc(value, unicode.IsControl) || strings.Contains(value, "-----BEGIN ") {
					return nil, fmt.Errorf("json record %d has invalid %s", i+1, key)
				}
				options[key] = []string{value}
			}
		}
		for _, object := range []map[string]any{record, nested} {
			if source == "electerm" {
				break
			}
			values, ok := object["identity_files"]
			if !ok {
				continue
			}
			paths, ok := values.([]any)
			if !ok {
				return nil, fmt.Errorf("json record %d identity_files must be an array", i+1)
			}
			delete(options, "identityfile")
			for _, value := range paths {
				path, ok := value.(string)
				if !ok || strings.TrimSpace(path) == "" || strings.ContainsFunc(path, unicode.IsControl) || strings.Contains(path, "-----BEGIN ") {
					return nil, fmt.Errorf("json record %d has invalid identityfile", i+1)
				}
				options["identityfile"] = append(options["identityfile"], path)
			}
			break
		}
		if source == "" {
			if raw, exists := record["openssh_options"]; exists {
				extra, ok := raw.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("json record %d openssh_options must be an object", i+1)
				}
				for key, rawValues := range extra {
					if !validSSHOption(key) {
						return nil, fmt.Errorf("json record %d invalid openssh_options key %q", i+1, key)
					}
					values, ok := rawValues.([]any)
					if !ok {
						return nil, fmt.Errorf("json record %d openssh_options.%s must be an array", i+1, key)
					}
					delete(options, key)
					for _, rawValue := range values {
						value, ok := rawValue.(string)
						if !ok || strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\r\n\x00") || strings.Contains(value, "-----BEGIN ") {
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
		}
		taken[name] = struct{}{}
		targets = append(targets, Target{Name: name, Options: options})
	}
	return targets, nil
}

func MarshalJSON(targets Targets) ([]byte, error) {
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
			Host:         first(target.Options, "hostname"),
			User:         first(target.Options, "user"),
			IdentityFile: first(target.Options, "identityfile"),
			ProxyJump:    first(target.Options, "proxyjump"),
			ProxyCommand: first(target.Options, "proxycommand"),
		}
		if item.Host == "" {
			item.Host = target.Name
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
		for key, values := range target.Options {
			if _, core := opensshKeywords[key]; !core || len(values) > 1 && key != "identityfile" {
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
		}
		document.Hosts = append(document.Hosts, item)
	}
	return json.MarshalIndent(document, "", "  ")
}
