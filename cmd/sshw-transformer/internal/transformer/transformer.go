package transformer

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	textunicode "golang.org/x/text/encoding/unicode"
)

type Provider interface {
	Parse(input io.Reader) ([]Target, error)
	Marshal(targets []Target) ([]byte, error)
}

const winSCPRegistry = `HKEY_CURRENT_USER\Software\Martin Prikryl\WinSCP 2\Sessions\`

var providers = map[string]Provider{
	"json": jsonFormat{}, "csv": csvFormat{}, "openssh": openSSHFormat{}, "tabby": tabbyFormat{},
	"xshell": xshellFormat{}, "securecrt": secureCRTFormat{}, "mobaxterm": mobaXtermFormat{},
	"termius": termiusFormat{}, "finalshell": finalShellFormat{}, "electerm": electermFormat{},
	"windterm": windTermFormat{}, "rdm": rdmFormat{xml: true}, "rdm-json": rdmFormat{},
	"putty":      sitesFormat{"putty", `HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\`, true},
	"kitty":      sitesFormat{"kitty", `HKEY_CURRENT_USER\Software\9bis.com\KiTTY\Sessions\`, true},
	"winscp":     sitesFormat{"winscp", winSCPRegistry, false},
	"winscp-reg": sitesFormat{"winscp", winSCPRegistry, true},
}

func Formats() []string {
	return slices.Sorted(maps.Keys(providers))
}

func Lookup(name string) (Provider, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	switch key {
	case "mxt":
		key = "mobaxterm"
	case "rdm-xml":
		key = "rdm"
	case "yaml":
		key = "tabby"
	case "ssh", "ssh_config", "sshconfig":
		key = "openssh"
	}

	if provider, ok := providers[key]; ok {
		return provider, nil
	}

	return nil, fmt.Errorf("unsupported format %q (supported: %s)", name, strings.Join(Formats(), ", "))
}

func readText(input io.Reader) (string, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return "", err
	}

	var decoder encoding.Encoding

	switch {
	case bytes.HasPrefix(data, []byte("\xff\xfe")), bytes.HasPrefix(data, []byte("\xfe\xff")):
		decoder = textunicode.UTF16(textunicode.LittleEndian, textunicode.ExpectBOM)
	case bytes.HasPrefix(data, []byte("<\x00")):
		decoder = textunicode.UTF16(textunicode.LittleEndian, textunicode.IgnoreBOM)
	case bytes.HasPrefix(data, []byte("\x00<")):
		decoder = textunicode.UTF16(textunicode.BigEndian, textunicode.IgnoreBOM)
	}

	if decoder != nil {
		if len(data)%2 != 0 {
			return "", errors.New("truncated UTF-16 input")
		}

		data, err = decoder.NewDecoder().Bytes(data)
	} else if !utf8.Valid(data) {
		data, err = charmap.Windows1252.NewDecoder().Bytes(data)
	}

	if err != nil {
		return "", err
	}

	return strings.TrimPrefix(string(data), "\ufeff"), nil
}

func iniSection(line string) (string, bool) {
	if len(line) >= 2 && line[0] == '[' && line[len(line)-1] == ']' {
		return line[1 : len(line)-1], true
	}

	return "", false
}

func Convert(source, destination Provider, input io.Reader) ([]byte, error) {
	targets, err := source.Parse(input)
	if err != nil {
		return nil, fmt.Errorf("parse input: %w", err)
	}

	_, sourceHasBlocks := source.(openSSHFormat)
	_, destinationHasBlocks := destination.(openSSHFormat)

	if format, ok := source.(sitesFormat); ok && format.source == "winscp" {
		switch destination.(type) {
		case openSSHFormat, jsonFormat, csvFormat:
			aliases := make(map[string]string, len(targets))
			for _, target := range targets {
				aliases[strings.ToLower(target.Name)] = target.Name
			}

			for _, target := range targets {
				if !target.literalJump {
					continue
				}

				jump := first(target.Options, "proxyjump")
				if _, address, hasUser := strings.Cut(jump, "@"); hasUser {
					jump = address
				}

				host, _, err := net.SplitHostPort(jump)
				if err != nil {
					return nil, fmt.Errorf("target %q: invalid WinSCP tunnel address %q: %w", target.Name, jump, err)
				}

				if alias, exists := aliases[strings.ToLower(host)]; exists {
					return nil, fmt.Errorf("target %q: literal WinSCP tunnel host %q collides with exported alias %q", target.Name, host, alias)
				}
			}
		}
	}

	switch {
	case sourceHasBlocks && !destinationHasBlocks:
		if targets, err = resolveHosts(targets); err != nil {
			return nil, err
		}
	case destinationHasBlocks && !sourceHasBlocks:
		for i := range targets {
			targets[i].Name = sshQuote(targets[i].Name)
			if hosts := targets[i].Options["hostname"]; len(hosts) != 0 {
				for j, host := range hosts {
					hosts[j] = strings.ReplaceAll(host, "%", "%%")
				}
			}
		}
	}

	var dropsRoute bool

	switch format := destination.(type) {
	case electermFormat, finalShellFormat, mobaXtermFormat, secureCRTFormat, xshellFormat:
		dropsRoute = true
	case sitesFormat:
		dropsRoute = format.source != "winscp"
	}

	if dropsRoute {
		for _, target := range targets {
			if key := target.activeRoute(); key != "" {
				return nil, fmt.Errorf("target %q: destination cannot preserve %s", target.Name, key)
			}
		}
	}

	output, err := destination.Marshal(targets)
	if err != nil {
		return nil, fmt.Errorf("encode output: %w", err)
	}

	return output, nil
}

func resolveHosts(blocks []Target) ([]Target, error) {
	type pattern struct {
		literal string
		match   *regexp.Regexp
		exclude bool
	}

	patterns := make([][]pattern, len(blocks))
	literals := make(map[string][]int)
	glob := strings.NewReplacer(`\*`, `.*`, `\?`, `.`)

	var (
		wildcard []int
		names    []string
	)

	for i, block := range blocks {
		tokens, _, err := sshTokens(block.Name)
		if err != nil {
			return nil, fmt.Errorf("invalid Host pattern list %q: %w", block.Name, err)
		}

		wild := false

		for _, name := range tokens {
			value, exclude := strings.CutPrefix(name, "!")
			if value == "" {
				continue
			}

			p := pattern{literal: value, exclude: exclude}
			if strings.ContainsAny(value, "*?") {
				if p.match, err = regexp.Compile("^" + glob.Replace(regexp.QuoteMeta(value)) + "$"); err != nil {
					return nil, fmt.Errorf("invalid Host pattern %q: %w", value, err)
				}

				wild = wild || !exclude
			}

			patterns[i] = append(patterns[i], p)

			if exclude || !representable(value) {
				continue
			}

			indices := literals[value]
			if len(indices) == 0 {
				names = append(names, value)
			}

			if len(indices) == 0 || indices[len(indices)-1] != i {
				literals[value] = append(indices, i)
			}
		}

		if wild {
			wildcard = append(wildcard, i)
		}
	}

	targets := make([]Target, 0, len(names))

	for _, name := range names {
		options := make(map[string][]string)
		matched := false
		exact, wild := literals[name], wildcard

		for len(exact) != 0 || len(wild) != 0 {
			var i int
			if len(wild) == 0 || len(exact) != 0 && exact[0] < wild[0] {
				i, exact = exact[0], exact[1:]
			} else {
				i, wild = wild[0], wild[1:]
				if len(exact) != 0 && exact[0] == i {
					exact = exact[1:]
				}
			}

			positive := false

			for _, p := range patterns[i] {
				if p.literal == name || p.match != nil && p.match.MatchString(name) {
					if p.exclude {
						positive = false

						break
					}

					positive = true
				}
			}

			if !positive {
				continue
			}

			matched = true

			if jump := blocks[i].Options["proxyjump"]; len(jump) != 0 && len(options["proxyjump"]) == 0 && len(options["proxycommand"]) == 0 {
				options["proxyjump"] = jump
			}

			if command := blocks[i].Options["proxycommand"]; len(command) != 0 && len(options["proxycommand"]) == 0 {
				if len(options["proxyjump"]) == 0 || strings.EqualFold(first(options, "proxyjump"), "none") {
					options["proxycommand"] = command
				}
			}

			for key, values := range blocks[i].Options {
				if key == "proxycommand" || key == "proxyjump" {
					continue
				}

				for _, value := range values {
					mergeOption(options, key, value)
				}
			}
		}

		if !matched {
			continue
		}

		if mode := first(options, "canonicalizehostname"); mode != "" && !strings.EqualFold(mode, "no") {
			return nil, fmt.Errorf("host %q: cannot flatten CanonicalizeHostname settings", name)
		}

		if len(options["proxycommand"]) != 0 {
			delete(options, "proxyjump")
		}

		if host := first(options, "hostname"); strings.ContainsRune(host, '%') {
			options["hostname"] = []string{strings.NewReplacer("%h", name, "%%", "%").Replace(host)}
		}

		if port := first(options, "port"); port != "" {
			number, err := net.LookupPort("tcp", port)
			if err != nil || number == 0 {
				return nil, fmt.Errorf("host %q has an invalid port: %q", name, port)
			}

			options["port"] = []string{strconv.Itoa(number)}
		}

		targets = append(targets, Target{Name: name, Options: options})
	}

	return targets, nil
}

type Target struct {
	Name        string
	Options     map[string][]string
	literalJump bool
}

func (target Target) siteFields() (string, string, uint64, error) {
	host, user := cmp.Or(first(target.Options, "hostname"), target.Name), first(target.Options, "user")

	number, err := strconv.ParseUint(cmp.Or(first(target.Options, "port"), "22"), 10, 16)
	if err != nil || number == 0 {
		return "", "", 0, fmt.Errorf("target %q has an invalid port", target.Name)
	}

	if strings.ContainsFunc(host, unicode.IsControl) || strings.ContainsFunc(user, unicode.IsControl) {
		return "", "", 0, fmt.Errorf("target %q has an invalid hostname or username", target.Name)
	}

	return host, user, number, nil
}

func (target Target) activeRoute() string {
	for _, key := range [...]string{"proxyjump", "proxycommand"} {
		if value := first(target.Options, key); value != "" && !strings.EqualFold(value, "none") {
			return key
		}
	}

	return ""
}

func targetOptions(host, user, port string) (map[string][]string, error) {
	if strings.ContainsFunc(host, unicode.IsControl) {
		return nil, errors.New("invalid hostname")
	}

	options := map[string][]string{"hostname": {host}}

	if port != "" && port != "0" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, errors.New("invalid port")
		}

		options["port"] = []string{port}
	}

	if user != "" {
		if strings.ContainsFunc(user, unicode.IsControl) || strings.Contains(user, "-----BEGIN ") {
			return nil, errors.New("invalid username")
		}

		options["user"] = []string{user}
	}

	return options, nil
}

func uniqueName(taken map[string]int, name, fallback string) string {
	alias := strings.Map(func(c rune) rune {
		if c == '*' || c == '?' || c == '!' {
			return '-'
		}

		return c
	}, cmp.Or(strings.Join(strings.Fields(name), "-"), fallback))

	if taken == nil {
		return alias
	}

	next, exists := taken[alias]
	if !exists {
		taken[alias] = 2

		return alias
	}

	for suffix := max(2, next); ; suffix++ {
		result := alias + "-" + strconv.Itoa(suffix)
		if _, exists := taken[result]; !exists {
			taken[alias], taken[result] = suffix+1, 2

			return result
		}
	}
}

func hasControl(key, value string) bool {
	return strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) && (key != "proxycommand" || r != '\t')
	})
}

func representable(name string) bool {
	return !strings.ContainsAny(name, "*?") && !strings.HasPrefix(name, "!") && !strings.ContainsFunc(name, unicode.IsSpace)
}

func first(options map[string][]string, key string) string {
	if values := options[key]; len(values) != 0 {
		return values[0]
	}

	return ""
}

func firstNonempty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}

	return ""
}
