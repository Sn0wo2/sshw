package transformer

import (
	"fmt"
	"io"
	"strings"
)

// Format pairs a parser with a marshaller for one supported file format.
type Format struct {
	Parse   func(io.Reader) (Targets, error)
	Marshal func(Targets) ([]byte, error)
}

// Lookup resolves a format name or alias. Supported: json; tabby, yaml;
// openssh, ssh, ssh_config, sshconfig.
func Lookup(name string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "json":
		return Format{Parse: ParseJSON, Marshal: MarshalJSON}, nil
	case "termius":
		return Format{Parse: (clientJSON{"termius", []string{"hosts", "items"}}).Parse, Marshal: MarshalJSON}, nil
	case "finalshell":
		return Format{Parse: (clientJSON{"finalshell", []string{"connections", "conn"}}).Parse, Marshal: marshalFinalShell}, nil
	case "csv":
		return Format{Parse: ParseCSV, Marshal: MarshalCSV}, nil
	case "tabby", "yaml":
		return Format{Parse: ParseTabby, Marshal: MarshalTabby}, nil
	case "openssh", "ssh", "ssh_config", "sshconfig":
		return Format{Parse: ParseOpenSSH, Marshal: MarshalOpenSSH}, nil
	case "putty":
		format := sitesFormat{"putty", `HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\`, true}
		return Format{Parse: format.Parse, Marshal: format.Marshal}, nil
	case "kitty":
		format := sitesFormat{"kitty", `HKEY_CURRENT_USER\Software\9bis.com\KiTTY\Sessions\`, true}
		return Format{Parse: format.Parse, Marshal: format.Marshal}, nil
	case "winscp", "winscp-reg":
		format := sitesFormat{"winscp", `HKEY_CURRENT_USER\Software\Martin Prikryl\WinSCP 2\Sessions\`, strings.EqualFold(strings.TrimSpace(name), "winscp-reg")}
		return Format{Parse: format.Parse, Marshal: format.Marshal}, nil
	}
	return Format{}, fmt.Errorf("unsupported format %q (supported: csv, json, tabby, openssh, putty, kitty, winscp, winscp-reg, termius, finalshell)", name)
}
