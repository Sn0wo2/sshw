package scp

import (
	"runtime"
	"slices"
	"testing"
)

func TestParseNative(t *testing.T) {
	t.Parallel()

	o, err := parse([]string{"--sudo", "-rpS", "/opt/ssh", "-P", "2222", "-oPort=1", "a", "host:b"})
	if err != nil {
		t.Fatal(err)
	}

	if o.transfer || o.sudoUser != "root" || o.program != "/opt/ssh" || o.port != "2222" || !o.recursive || !o.preserve {
		t.Fatalf("unexpected options %+v", o)
	}

	want := []string{"-S", "/self", "-rp", "-P", "2222", "-o", "Port=1", "a", "host:b"}
	if got := o.nativeArgs("/self"); !slices.Equal(got, want) {
		t.Fatalf("native args %q, want %q", got, want)
	}

	if want := []string{"-o", "Port=1"}; !slices.Equal(o.sshOptions, want) {
		t.Fatalf("ssh options %q, want %q", o.sshOptions, want)
	}
}

func TestParseTransfer(t *testing.T) {
	t.Parallel()

	o, err := parse([]string{
		"--sudo-user", "deploy", "--mkdir", "--atomic", "--backup=.orig", "--chmod", "0640", "--chown=web:www",
		"--validate", "nginx -t -c %s", "--checksum", "--resume", "--parallel=4", "--retry", "2", "--dry-run",
		"-q", "-X", "nrequests=8", "--", "-local", "h:/x",
	})
	if err != nil {
		t.Fatal(err)
	}

	if !o.transfer || o.sudoUser != "deploy" || !o.mkdir || !o.atomic || o.backup != ".orig" || *o.chmod != 0o640 ||
		o.chown != "web:www" || o.validate != "nginx -t -c %s" || !o.checksum || !o.resume || o.parallel != 4 ||
		o.retry != 2 || !o.dryRun || !o.quiet || o.requests != 8 || !o.staging() {
		t.Fatalf("unexpected options %+v", o)
	}

	if !slices.Equal(o.operands, []string{"-local", "h:/x"}) {
		t.Fatalf("operands %q", o.operands)
	}
}

func TestParseBackupDefaultAndOperandsEndOptions(t *testing.T) {
	t.Parallel()

	o, err := parse([]string{"--backup", "file", "--mkdir", "h:"})
	if err != nil {
		t.Fatal(err)
	}

	if o.backup != "~" || o.mkdir || !slices.Equal(o.operands, []string{"file", "--mkdir", "h:"}) {
		t.Fatalf("unexpected options %+v", o)
	}
}

func TestParseErrors(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"--chmod", "rw"},
		{"--chmod=4755"},
		{"--parallel", "0"},
		{"--retry=-1"},
		{"--unknown"},
		{"--mkdir=yes"},
		{"--backup="},
		{"--backup=a/b"},
		{"--sudo-user"},
		{"-P"},
		{"-Z"},
		{"-X", "foo=1"},
		{"--validate", " "},
		{"--chown", ":"},
	} {
		if _, err := parse(args); err == nil {
			t.Errorf("parse(%q) succeeded", args)
		}
	}
}

func TestParseUnsupportedInTransferMode(t *testing.T) {
	t.Parallel()

	o, err := parse([]string{"-3", "-l", "100", "--mkdir", "a", "h:b"})
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(o.unsupported, []string{"-3", "-l"}) {
		t.Fatalf("unsupported %q", o.unsupported)
	}

	if _, err := o.runTransfer(Environment{}, ""); err == nil {
		t.Fatal("transfer mode accepted unsupported options")
	}
}

func TestParseLocation(t *testing.T) {
	t.Parallel()

	cases := map[string]location{
		"user@Host:/tmp":           {user: "user", host: "Host", path: "/tmp"},
		"host:":                    {host: "host"},
		"a@b@host:x":               {user: "a@b", host: "host", path: "x"},
		"[::1]:/p":                 {host: "::1", path: "/p"},
		"u@[fe80::1%eth0]:x":       {user: "u", host: "fe80::1%eth0", path: "x"},
		"scp://u@h2:2222/dir/file": {user: "u", host: "h2", port: "2222", path: "dir/file"},
		"scp://h3//abs":            {host: "h3", path: "/abs"},
		"./a:b":                    {path: "./a:b"},
		"/abs:x":                   {path: "/abs:x"},
		":x":                       {path: ":x"},
		"plain":                    {path: "plain"},
	}

	if runtime.GOOS == "windows" {
		cases[`C:\x`] = location{path: `C:\x`}
		cases["d:rel"] = location{path: "d:rel"}
	}

	for operand, want := range cases {
		got, err := parseLocation(operand)
		if err != nil || got != want {
			t.Errorf("parseLocation(%q) = %+v, %v; want %+v", operand, got, err, want)
		}
	}

	for _, operand := range []string{"@:x", "scp://", "[]:x"} {
		if _, err := parseLocation(operand); err == nil {
			t.Errorf("parseLocation(%q) succeeded", operand)
		}
	}
}

func TestRemotePath(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{"": ".", "~": ".", "~/a/b": "./a/b", "/etc": "/etc", "rel": "rel"} {
		if got, err := remotePath(in); err != nil || got != want {
			t.Errorf("remotePath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}

	if _, err := remotePath("~root/x"); err == nil {
		t.Error("remotePath accepted ~user")
	}
}

func TestFormatBytes(t *testing.T) {
	t.Parallel()

	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 3 << 20: "3.0 MiB"} {
		if got := formatBytes(n); got != want {
			t.Errorf("formatBytes(%d) = %q, want %q", n, got, want)
		}
	}
}
