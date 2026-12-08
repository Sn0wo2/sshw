package scp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
)

type harness struct {
	t      *testing.T
	local  string
	remote string
	dials  atomic.Int32
	fail   int32
	execs  []string
	exec   func(command string) error
	out    bytes.Buffer
}

func newHarness(t *testing.T) *harness {
	t.Helper()

	return &harness{t: t, local: t.TempDir(), remote: t.TempDir()}
}

func (h *harness) dial(context.Context) (*sftp.Client, func() error, error) {
	if h.dials.Add(1) <= h.fail {
		return nil, nil, errors.New("connection refused")
	}

	clientConn, serverConn := net.Pipe()

	server, err := sftp.NewServer(serverConn, sftp.WithServerWorkingDirectory(h.remote))
	if err != nil {
		return nil, nil, err
	}

	go func() { _ = server.Serve() }()

	client, err := sftp.NewClientPipe(clientConn, clientConn)
	if err != nil {
		return nil, nil, err
	}

	return client, func() error {
		_ = client.Close()

		return server.Close()
	}, nil
}

func (h *harness) run(upload bool, flags []string, sources []string, target string) (int, error) {
	h.t.Helper()

	o, err := parse(flags)
	if err != nil {
		h.t.Fatal(err)
	}

	tr := &transfer{
		opts: o, upload: upload, label: "test:", sources: sources, target: target, dial: h.dial,
		out: &h.out, errOut: io.Discard, wait: func(int) time.Duration { return 0 },
		exec: func(_ context.Context, command string) error {
			h.execs = append(h.execs, command)
			if h.exec != nil {
				return h.exec(command)
			}

			return nil
		},
	}

	return tr.run(h.t.Context())
}

func (h *harness) write(root, name, content string) string {
	h.t.Helper()

	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		h.t.Fatal(err)
	}

	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		h.t.Fatal(err)
	}

	return p
}

func (h *harness) read(root, name string) string {
	h.t.Helper()

	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name))) //nolint:gosec // G304: reads test fixtures.
	if err != nil {
		h.t.Fatal(err)
	}

	return string(data)
}

func (h *harness) leftovers(dir string) []string {
	h.t.Helper()

	var found []string

	_ = filepath.WalkDir(dir, func(p string, _ fs.DirEntry, _ error) error {
		if strings.Contains(filepath.Base(p), ".sshw") {
			found = append(found, p)
		}

		return nil
	})

	return found
}

func expectSuccess(t *testing.T, code int, err error) {
	t.Helper()

	if code != 0 || err != nil {
		t.Fatalf("transfer failed: code %d, %v", code, err)
	}
}

func TestRecursiveRoundTrip(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	src := filepath.Join(h.local, "tree")
	h.write(src, "a.txt", "alpha")
	h.write(src, "sub/b.txt", "beta")
	h.write(src, "sub/deep/c.txt", strings.Repeat("c", 300_000))

	code, err := h.run(true, []string{"-r", "--parallel", "3"}, []string{src}, "copy")
	expectSuccess(t, code, err)

	if h.read(h.remote, "copy/sub/deep/c.txt") != strings.Repeat("c", 300_000) || h.read(h.remote, "copy/a.txt") != "alpha" {
		t.Fatal("upload content mismatch")
	}

	back := filepath.Join(h.local, "back")
	code, err = h.run(false, []string{"-r", "--checksum"}, []string{"copy"}, back)
	expectSuccess(t, code, err)

	if h.read(back, "sub/b.txt") != "beta" || h.read(back, "sub/deep/c.txt") != strings.Repeat("c", 300_000) {
		t.Fatal("download content mismatch")
	}
}

func TestDirectoryWithoutRecursionFails(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.write(h.local, "dir/a", "a")

	if code, _ := h.run(true, []string{"--atomic"}, []string{filepath.Join(h.local, "dir")}, "x"); code == 0 {
		t.Fatal("copied a directory without -r")
	}
}

func TestMkdirAtomicBackupChmod(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.write(h.remote, "etc/app/app.conf", "old")
	src := h.write(h.local, "app.conf", "new")

	code, err := h.run(true, []string{"--mkdir", "--atomic", "--backup", "--chmod", "0640"}, []string{src}, "etc/app/app.conf")
	expectSuccess(t, code, err)

	if h.read(h.remote, "etc/app/app.conf") != "new" || h.read(h.remote, "etc/app/app.conf~") != "old" {
		t.Fatal("atomic replace with backup failed")
	}

	if left := h.leftovers(h.remote); len(left) != 0 {
		t.Fatalf("temporary files left: %q", left)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(h.remote, "etc", "app", "app.conf"))
		if err != nil || info.Mode().Perm() != 0o640 {
			t.Fatalf("mode %v, %v", info.Mode(), err)
		}
	}

	code, err = h.run(true, []string{"--mkdir"}, []string{src}, "new/nested/dir/")
	expectSuccess(t, code, err)

	if h.read(h.remote, "new/nested/dir/app.conf") != "new" {
		t.Fatal("--mkdir did not create the target directory")
	}
}

func TestNonAtomicBackup(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.write(h.remote, "data.txt", "keep me")
	src := h.write(h.local, "data.txt", "replacement")

	code, err := h.run(true, []string{"--backup=.bak"}, []string{src}, "data.txt")
	expectSuccess(t, code, err)

	if h.read(h.remote, "data.txt") != "replacement" || h.read(h.remote, "data.txt.bak") != "keep me" {
		t.Fatal("non-atomic backup failed")
	}
}

func TestValidateRollsBack(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.write(h.remote, "sudoers", "good")
	src := h.write(h.local, "sudoers", "broken")

	var staged string

	h.exec = func(command string) error {
		path := strings.Trim(strings.TrimPrefix(command, "visudo -cf "), "'")
		staged = h.read(h.remote, path)

		return errors.New("syntax error")
	}

	code, err := h.run(true, []string{"--validate", "visudo -cf %s", "--backup"}, []string{src}, "sudoers")
	if code == 0 || err == nil {
		t.Fatal("validation failure was ignored")
	}

	if staged != "broken" || h.read(h.remote, "sudoers") != "good" || len(h.leftovers(h.remote)) != 0 {
		t.Fatalf("rollback failed: staged %q, leftovers %q", staged, h.leftovers(h.remote))
	}

	if _, err := os.Stat(filepath.Join(h.remote, "sudoers~")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("backup created for a rejected file")
	}

	h.exec = nil

	code, err = h.run(true, []string{"--validate", "check"}, []string{src}, "sudoers")
	expectSuccess(t, code, err)

	if last := h.execs[len(h.execs)-1]; !strings.HasPrefix(last, "check '.sudoers.sshw-") || h.read(h.remote, "sudoers") != "broken" {
		t.Fatalf("validate command %q", last)
	}
}

func TestDownloadValidateRunsLocally(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.write(h.remote, "conf", "ok\n")
	dst := filepath.Join(h.local, "conf")

	command := "grep -q ok %s"
	if runtime.GOOS == "windows" {
		command = "findstr ok %s"
	}

	code, err := h.run(false, []string{"--validate", command}, []string{"conf"}, dst)
	expectSuccess(t, code, err)

	if h.read(h.local, "conf") != "ok\n" || len(h.execs) != 0 {
		t.Fatal("local validation failed")
	}

	h.write(h.remote, "conf", "bad\n")

	if code, _ := h.run(false, []string{"--validate", command}, []string{"conf"}, dst); code == 0 || h.read(h.local, "conf") != "ok\n" {
		t.Fatal("rejected download replaced the local file")
	}
}

func TestResume(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	content := strings.Repeat("0123456789", 50_000)
	src := h.write(h.local, "big.bin", content)

	h.write(h.remote, "big.bin", content[:123_456])

	code, err := h.run(true, []string{"--resume"}, []string{src}, "big.bin")
	expectSuccess(t, code, err)

	if h.read(h.remote, "big.bin") != content {
		t.Fatal("resumed upload mismatch")
	}

	h.write(h.remote, ".staged.bin.sshw.part", content[:77_777])

	code, err = h.run(true, []string{"--resume", "--atomic"}, []string{src}, "staged.bin")
	expectSuccess(t, code, err)

	h.write(h.remote, ".staged.bin.sshw.part", content[:77_777])

	code, err = h.run(true, []string{"--resume", "--atomic", "--checksum"}, []string{src}, "staged.bin")
	expectSuccess(t, code, err)

	if h.read(h.remote, "staged.bin") != content || len(h.leftovers(h.remote)) != 0 {
		t.Fatalf("staged resume mismatch, leftovers %q", h.leftovers(h.remote))
	}

	dst := h.write(h.local, "down.bin", content[:5])

	code, err = h.run(false, []string{"--resume"}, []string{"big.bin"}, dst)
	expectSuccess(t, code, err)

	if h.read(h.local, "down.bin") != content {
		t.Fatal("resumed download mismatch")
	}
}

func TestChecksumMismatchRetriesFromScratch(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	content := strings.Repeat("x", 100_000)
	src := h.write(h.local, "f", content)
	h.write(h.remote, "f", "corrupt-prefix")

	if code, _ := h.run(true, []string{"--resume", "--checksum"}, []string{src}, "f"); code == 0 {
		t.Fatal("checksum mismatch was ignored")
	}

	h.write(h.remote, "f", "corrupt-prefix")

	code, err := h.run(true, []string{"--resume", "--checksum", "--retry", "1"}, []string{src}, "f")
	expectSuccess(t, code, err)

	if h.read(h.remote, "f") != content {
		t.Fatal("retry did not repair the file")
	}
}

func TestRetryReconnects(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	src := h.write(h.local, "f", "data")
	h.fail = 2

	if code, err := h.run(true, []string{"--retry", "1"}, []string{src}, "f"); code == 0 || err == nil {
		t.Fatal("expected failure after one retry")
	}

	h.dials.Store(0)

	code, err := h.run(true, []string{"--retry", "2"}, []string{src}, "f")
	expectSuccess(t, code, err)

	if h.read(h.remote, "f") != "data" || h.dials.Load() != 3 {
		t.Fatalf("dials %d", h.dials.Load())
	}
}

func TestParallelManyFiles(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	sources := make([]string, 0, 24)
	for i := range 24 {
		sources = append(sources, h.write(h.local, fmt.Sprintf("f%02d", i), strings.Repeat(strconv.Itoa(i), 40_000)))
	}

	code, err := h.run(true, []string{"--parallel", "6", "--mkdir", "--atomic"}, sources, "many/")
	expectSuccess(t, code, err)

	for i := range 24 {
		if h.read(h.remote, fmt.Sprintf("many/f%02d", i)) != strings.Repeat(strconv.Itoa(i), 40_000) {
			t.Fatalf("file %d mismatch", i)
		}
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	src := h.write(h.local, "tree/a", "a")

	code, err := h.run(true, []string{"-r", "--dry-run", "--mkdir", "--atomic"}, []string{filepath.Dir(src)}, "out/")
	expectSuccess(t, code, err)

	entries, _ := os.ReadDir(h.remote)
	if len(entries) != 0 {
		t.Fatalf("dry run created %d entries", len(entries))
	}

	for _, want := range []string{"mkdir test:out/\n", "mkdir test:out/tree\n", "copy " + src + " -> test:out/tree/a (1 B) [mkdir,atomic]\n"} {
		if !strings.Contains(h.out.String(), want) {
			t.Fatalf("plan %q lacks %q", h.out.String(), want)
		}
	}
}

func TestPreserveTimesAndGlob(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	stamp := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)

	for _, name := range []string{"logs/a.log", "logs/b.log", "logs/c.txt"} {
		p := h.write(h.remote, name, name)
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}

	dst := filepath.Join(h.local, "logs")
	if err := os.Mkdir(dst, 0o750); err != nil {
		t.Fatal(err)
	}

	code, err := h.run(false, []string{"-p", "--atomic"}, []string{"logs/*.log"}, dst)
	expectSuccess(t, code, err)

	info, err := os.Stat(filepath.Join(dst, "b.log"))
	if err != nil || !info.ModTime().Equal(stamp) {
		t.Fatalf("mtime %v, %v", info.ModTime(), err)
	}

	if _, err := os.Stat(filepath.Join(dst, "c.txt")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("glob matched c.txt")
	}
}

func TestTargetMustBeDirectory(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	a, b := h.write(h.local, "a", "a"), h.write(h.local, "b", "b")

	if code, err := h.run(true, []string{"--retry", "2"}, []string{a, b}, "missing"); code == 0 || err == nil {
		t.Fatal("multiple sources copied to a missing directory")
	}

	if h.dials.Load() != 1 {
		t.Fatalf("plan error was retried: %d dials", h.dials.Load())
	}
}

func TestChownNumeric(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		t.Skip("ownership is not supported on Windows")
	}

	h := newHarness(t)
	src := h.write(h.local, "f", "data")
	spec := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())

	code, err := h.run(true, []string{"--chown", spec, "--atomic"}, []string{src}, "f")
	expectSuccess(t, code, err)

	client, closeClient, err := h.dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = closeClient() }()

	c := &copier{transfer: &transfer{opts: &options{}}, dst: remoteEndpoint(client, "")}
	if id, err := c.lookup("root", "/etc/passwd", nil); err != nil || id != 0 {
		t.Fatalf("lookup root = %d, %v", id, err)
	}
}

func TestResumeAppendsToPartialData(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	src := h.write(h.local, "f", "0123456789")
	h.write(h.remote, "f", "ABCD")

	code, err := h.run(true, []string{"--resume"}, []string{src}, "f")
	expectSuccess(t, code, err)

	if got := h.read(h.remote, "f"); got != "ABCD456789" {
		t.Fatalf("resume rewrote the file: %q", got)
	}
}
