//go:build !windows

package scp

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fakeSudoScript = `#!/bin/sh
prompt= user=
while [ $# -gt 0 ]; do
  case $1 in
    -S) shift ;;
    -p) prompt=$2; shift 2 ;;
    -u) user=$2; shift 2 ;;
    --) shift; break ;;
    *) echo "sudo: bad option $1" >&2; exit 2 ;;
  esac
done
[ "$user" = deploy ] || { echo "sudo: unknown user $user" >&2; exit 1; }
for attempt in 1 2 3; do
  printf '%s' "$prompt" | sed "s/%p/$user/" >&2
  IFS= read -r pw || exit 1
  [ "$pw" = secret ] && exec "$@"
  echo "Sorry, try again." >&2
done
echo "sudo: 3 incorrect password attempts" >&2
exit 1
`

const fakeSSHScript = `
subsystem=
while [ $# -gt 0 ]; do
  case $1 in
    -s) subsystem=1; shift ;;
    --) shift; break ;;
    -l|-p|-o|-i|-F|-J|-c) shift 2 ;;
    *) shift ;;
  esac
done
shift
[ -n "$subsystem" ] && exec sftp-server
exec sh -c "$1"
`

func fakeHost(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	for name, content := range map[string]string{
		"sftp-server": "#!/bin/sh\nSSHW_TEST_SFTP_SERVER=1 exec " + quote(self) + "\n",
		"sudo":        fakeSudoScript,
		"ssh":         "#!/bin/sh\nPATH=" + quote(dir) + ":$PATH; export PATH\n" + fakeSSHScript,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o700); err != nil { //nolint:gosec // G306: test scripts must be executable.
			t.Fatal(err)
		}
	}

	return filepath.Join(dir, "ssh")
}

func TestEndToEndSudoTransfer(t *testing.T) {
	t.Parallel()

	ask, prompts := scripted("wrong", "secret")
	r := &remote{executable: fakeHost(t), host: "example", options: []string{"-l", "bob"}, sudo: newSudo("deploy")}
	r.sudo.ask = ask

	local, remoteDir := t.TempDir(), t.TempDir()
	src := filepath.Join(local, "app.conf")

	if err := os.WriteFile(src, []byte("payload\x00\xff"), 0o600); err != nil {
		t.Fatal(err)
	}

	o, err := parse([]string{"--atomic", "--validate", "test -s %s", "--checksum", "--mkdir"})
	if err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(remoteDir, "etc", "app.conf")
	tr := &transfer{
		opts: o, upload: true, label: "example:", sources: []string{src}, target: target,
		dial: r.dial, exec: r.run, out: io.Discard, errOut: io.Discard,
	}

	if code, err := tr.run(t.Context()); code != 0 || err != nil {
		t.Fatalf("transfer: %d, %v", code, err)
	}

	data, err := os.ReadFile(target) //nolint:gosec // G304: reads a test file.
	if err != nil || string(data) != "payload\x00\xff" {
		t.Fatalf("content %q, %v", data, err)
	}

	if len(*prompts) != 2 || (*prompts)[0] != "[sudo] password for deploy: " {
		t.Fatalf("prompts %q", *prompts)
	}
}

func TestEndToEndSubsystem(t *testing.T) {
	t.Parallel()

	r := &remote{executable: fakeHost(t), host: "example"}

	client, closeClient, err := r.dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = closeClient() }()

	if _, err := client.Stat(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestEndToEndSudoStreamIsolation(t *testing.T) {
	t.Parallel()

	ask, _ := scripted("secret")
	r := &remote{executable: fakeHost(t), host: "example", sudo: newSudo("deploy")}
	r.sudo.ask = ask

	cmd := r.command(false, r.sudo.command("cat"))

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	var diagnostics lockedBuffer

	proc, err := r.start(t.Context(), cmd, &diagnostics)
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte("[sudo] password for deploy: \n" + r.sudo.prefix() + "ready\n\x00\x01binary")

	go func() {
		_, _ = proc.stdin.Write(payload)
		_ = proc.stdin.Close()
	}()

	echoed, err := io.ReadAll(stdout)
	if err != nil {
		t.Fatal(err)
	}

	if err := proc.wait(); err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(echoed, payload) || strings.Contains(diagnostics.String(), "secret") {
		t.Fatalf("stream %q diagnostics %q", echoed, diagnostics.String())
	}
}

func TestEndToEndSudoFailure(t *testing.T) {
	t.Parallel()

	ask, _ := scripted("a", "b", "c")
	r := &remote{executable: fakeHost(t), host: "example", sudo: newSudo("deploy")}
	r.sudo.ask = ask

	if _, _, err := r.dial(t.Context()); err == nil || !strings.Contains(err.Error(), "incorrect password attempts") {
		t.Fatalf("error %v", err)
	}
}
