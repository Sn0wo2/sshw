package transformer

import (
	"bytes"
	"io"
	"reflect"
	"strings"
	"testing"
)

const jsonInput = `{
  "hosts": [
    {"name": "web", "host": "web.example.com", "user": "deploy", "port": 22,
     "identity_file": "~/.ssh/id_ed25519", "proxy_jump": "bastion"},
    {"host": "db.invalid", "port": "2222"},
    {"name": "nested", "ssh_config": {"host": "real.invalid", "user": "ops"}},
    {"name": "bastion", "host": "bastion.example.com", "user": "root"}
  ]
}`

func mustParse(t *testing.T, parse func(io.Reader) (Targets, error), input string) Targets {
	t.Helper()
	targets, err := parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("parse %q: %v", input, err)
	}
	return targets
}

// checkRoundTrip parses input, marshals, re-parses and requires the data and
// the marshalled bytes to be stable.
func checkRoundTrip(t *testing.T, format Format, input string) {
	t.Helper()
	targets, err := format.Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	first, err := format.Marshal(targets)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	again, err := format.Parse(bytes.NewReader(first))
	if err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	if !reflect.DeepEqual(targets, again) {
		t.Fatalf("round trip mismatch:\n got %#v\nwant %#v", again, targets)
	}
	second, err := format.Marshal(again)
	if err != nil {
		t.Fatalf("re-marshal: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("unstable output:\n first %q\nsecond %q", first, second)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	checkRoundTrip(t, Format{Parse: ParseJSON, Marshal: MarshalJSON}, jsonInput)
	targets := mustParse(t, ParseJSON, jsonInput)
	if len(targets) != 4 {
		t.Fatalf("parsed %d targets, want 4", len(targets))
	}
	if targets[1].Name != "db.invalid" || targets[1].Options["port"][0] != "2222" {
		t.Fatalf("fallback name or port wrong: %#v", targets[1])
	}
	if targets[2].Options["hostname"][0] != "real.invalid" || targets[2].Options["user"][0] != "ops" {
		t.Fatalf("nested ssh_config ignored: %#v", targets[2])
	}
}

func TestJSONErrors(t *testing.T) {
	for input, problem := range map[string]string{
		`{"hosts":[{"name":"a"}]}`:                        "hostname",
		`{"hosts":[{"host":"h","port":70000}]}`:           "port",
		`{"hosts":[{"host":"h","port":"abc"}]}`:           "port",
		`{"hosts":[{"host":"h","user":"a\nb"}]}`:          "user",
		`{"hosts":["nope"]}`:                              "object",
		`{"servers":"nope"}`:                              "array",
		`{"hosts":[{"host":"h","identity_file":"a\nb"}]}`: "identityfile",
	} {
		if _, err := ParseJSON(strings.NewReader(input)); err == nil || !strings.Contains(err.Error(), problem) {
			t.Errorf("ParseJSON(%s) error %v, want %q", input, err, problem)
		}
	}
}

func TestTabbyRoundTrip(t *testing.T) {
	const input = `profiles:
  - name: web
    type: ssh
    options:
      host: web.example.com
      user: deploy
      port: "22"
      privateKeys:
        - file://~/.ssh/id_ed25519
      proxyCommand: ssh -W %h:%p j
  - name: console
    type: serial
    options:
      host: /dev/ttyUSB0
`
	checkRoundTrip(t, Format{Parse: ParseTabby, Marshal: MarshalTabby}, input)
	targets := mustParse(t, ParseTabby, input)
	if len(targets) != 1 {
		t.Fatalf("parsed %d targets, want 1 (serial profile skipped)", len(targets))
	}
	if !reflect.DeepEqual(targets[0].Options["identityfile"], []string{"~/.ssh/id_ed25519"}) {
		t.Fatalf("privateKeys wrong: %#v", targets[0])
	}
	if targets[0].Options["proxycommand"][0] != "ssh -W %h:%p j" {
		t.Fatalf("proxyCommand wrong: %#v", targets[0])
	}
}

// TestTabbyStaticProfiles covers a bare profile sequence with a jump host
// referenced by the identifier derived from the profile name.
func TestTabbyStaticProfiles(t *testing.T) {
	targets := mustParse(t, ParseTabby, `
- name: Target
  type: local
  options:
    host: target.invalid
    jumpHost: file-config:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
- name: abc
  id: ignored
  options:
    host: jump.invalid
    user: deploy
`)
	want := Targets{
		{Name: "Target", Options: map[string][]string{"hostname": {"target.invalid"}, "proxyjump": {"abc"}}},
		{Name: "abc", Options: map[string][]string{"hostname": {"jump.invalid"}, "user": {"deploy"}}},
	}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("got %#v, want %#v", targets, want)
	}
	checkRoundTrip(t, Format{Parse: ParseTabby, Marshal: MarshalTabby}, `
- name: Target
  options:
    host: target.invalid
    jumpHost: file-config:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
- name: abc
  options:
    host: jump.invalid
`)
}

func TestTabbyJumpByName(t *testing.T) {
	mustParse(t, ParseTabby, `profiles:
  - name: a
    type: ssh
    options:
      host: a.invalid
      jumpHost: b
  - name: b
    type: ssh
    options:
      host: b.invalid
`)
	if _, err := ParseTabby(strings.NewReader(`profiles:
  - name: a
    type: ssh
    options:
      host: a.invalid
      jumpHost: missing
`)); err == nil {
		t.Fatal("dangling jump host accepted")
	}
}

const opensshInput = `# comment
Host web bastion
  HostName web.example.com
  User deploy
  Port 2222
  IdentityFile ~/.ssh/id_ed25519
  IdentityFile ~/.ssh/ids/old
  ProxyCommand ssh -W %h:%p j
  SendEnv LANG_*
  IPQoS cs0

Host bastion
  HostName bastion.example.com
  User root

Host plain
  User ops
`

func TestOpenSSHRoundTrip(t *testing.T) {
	checkRoundTrip(t, Format{Parse: ParseOpenSSH, Marshal: MarshalOpenSSH}, opensshInput)
	targets := mustParse(t, ParseOpenSSH, opensshInput)
	if len(targets) != 4 || targets[0].Name != "web" || targets[1].Name != "bastion" || targets[2].Name != "bastion-2" || targets[3].Name != "plain" {
		t.Fatalf("names wrong: %#v", targets)
	}
	want := map[string][]string{
		"hostname":     {"web.example.com"},
		"user":         {"deploy"},
		"port":         {"2222"},
		"identityfile": {"~/.ssh/id_ed25519", "~/.ssh/ids/old"},
		"proxycommand": {"ssh -W %h:%p j"},
		"sendenv":      {"LANG_*"},
		"ipqos":        {"cs0"},
	}
	if !reflect.DeepEqual(targets[0].Options, want) {
		t.Fatalf("web options:\n got %#v\nwant %#v", targets[0].Options, want)
	}
	if _, ok := targets[3].Options["hostname"]; ok {
		t.Fatal("plain must not invent a hostname option")
	}
}

func TestOpenSSHKeywordForms(t *testing.T) {
	targets := mustParse(t, ParseOpenSSH, `
Host legacy
  IdentityFile=~/.ssh/id_ed25519
  HOSTNAME quoted.invalid
  ProxyCommand "ssh -W %h:%p j"
`)
	options := targets[0].Options
	if !reflect.DeepEqual(options["identityfile"], []string{"~/.ssh/id_ed25519"}) ||
		!reflect.DeepEqual(options["hostname"], []string{"quoted.invalid"}) ||
		!reflect.DeepEqual(options["proxycommand"], []string{`"ssh -W %h:%p j"`}) {
		t.Fatalf("forms misparsed: %#v", options)
	}
}

func TestOpenSSHWildcardPatterns(t *testing.T) {
	targets := mustParse(t, ParseOpenSSH, "Host *\n  Compression yes\n")
	if len(targets) != 1 || targets[0].Name != "*" {
		t.Fatalf("wildcard block lost: %#v", targets)
	}
	data, err := MarshalOpenSSH(targets)
	if err != nil || string(data) != "Host *\n  compression yes\n" {
		t.Fatalf("openssh output %q, %v", data, err)
	}
	document, err := MarshalJSON(targets)
	if err != nil {
		t.Fatal(err)
	}
	if want := "{\n  \"hosts\": []\n}"; string(document) != want {
		t.Fatalf("json output %q, want %q", document, want)
	}
}

func TestOpenSSHUnsupported(t *testing.T) {
	for input, problem := range map[string]string{
		"Host a\n  HostName h\n\nMatch host b\n  User root\n": "Match",
		"Include ~/.ssh/others\n":                             "Include",
		"User root\nHost a\n  HostName h\n":                   "outside",
		"Host\n":                                              "argument",
		"Host a\n  HostName\n":                                "argument",
		"Host a\n  Port 0\n":                                  "port",
	} {
		if _, err := ParseOpenSSH(strings.NewReader(input)); err == nil || !strings.Contains(err.Error(), problem) {
			t.Errorf("ParseOpenSSH(%q) error %v, want %q", input, err, problem)
		}
	}
}

func TestCrossFormat(t *testing.T) {
	targets := mustParse(t, ParseJSON, jsonInput)
	for name, format := range map[string]Format{
		"openssh": {Parse: ParseOpenSSH, Marshal: MarshalOpenSSH},
		"tabby":   {Parse: ParseTabby, Marshal: MarshalTabby},
	} {
		data, err := format.Marshal(targets)
		if err != nil {
			t.Fatalf("%s marshal: %v", name, err)
		}
		parsed, err := format.Parse(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("%s re-parse %q: %v", name, data, err)
		}
		if !reflect.DeepEqual(targets, parsed) {
			t.Fatalf("%s round trip mismatch:\n got %#v\nwant %#v", name, parsed, targets)
		}
	}
}

func TestLookup(t *testing.T) {
	for _, name := range []string{"csv", "json", "tabby", "yaml", "openssh", "ssh", "ssh_config", "sshconfig", " Tabby ", "putty", "kitty", "winscp", "winscp-reg", "termius", "finalshell"} {
		if _, err := Lookup(name); err != nil {
			t.Errorf("Lookup(%q): %v", name, err)
		}
	}
	if _, err := Lookup("unsupported"); err == nil {
		t.Error("unknown format accepted")
	}
}

func TestUniqueName(t *testing.T) {
	taken := map[string]struct{}{"a": {}}
	if got := uniqueName(taken, "a", "x"); got != "a-2" {
		t.Fatalf("dedupe got %q, want %q", got, "a-2")
	}
	if got := uniqueName(taken, "  b  c ", "x"); got != "b-c" {
		t.Fatalf("alias got %q, want %q", got, "b-c")
	}
	if got := uniqueName(taken, " ", "fallback"); got != "fallback" {
		t.Fatalf("fallback got %q, want %q", got, "fallback")
	}
}
