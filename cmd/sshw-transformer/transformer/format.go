package transformer

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

type Provider interface {
	Parse(io.Reader) (Targets, error)
	Marshal(Targets) ([]byte, error)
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
