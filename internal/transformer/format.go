package transformer

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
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
