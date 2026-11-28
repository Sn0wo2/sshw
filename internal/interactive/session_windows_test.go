//go:build windows

package interactive

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/terminal"

	xssh "golang.org/x/crypto/ssh"
)

const fakeListenEnv = "SSHW_TEST_FAKELISTEN"

var (
	fakeMu     sync.Mutex
	fakeConns  []*fakeSSH
	fakeAddr   string
	sshwPath   string
	fixtureDir string
)

type fakeSSH struct {
	pid   int
	args  []string
	execs int
}

func TestMain(m *testing.M) {
	if addr := os.Getenv(fakeListenEnv); addr != "" {
		runFakeSSH(addr)
	}
	os.Exit(fixtureMain(m))
}

func fixtureMain(m *testing.M) int {
	dir, err := os.MkdirTemp("", "sshw-reattach-")
	if err == nil && len(filepath.Join(dir, "home", ".ssh", "sshw", "daemon-v2.sock")) > 103 {
		_ = os.RemoveAll(dir)
		err = fmt.Errorf("temp path %s is too long for a session socket", dir)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sshw fixture:", err)
		return 1
	}
	fixtureDir = dir
	home := filepath.Join(dir, "home")
	bin := filepath.Join(dir, "bin")
	for _, path := range []string{home, bin} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			fmt.Fprintln(os.Stderr, "sshw fixture:", err)
			return 1
		}
	}
	sshwPath = filepath.Join(dir, "sshw.exe")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", sshwPath, "github.com/Sn0wo2/sshw/cmd/sshw")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "sshw fixture: build sshw: %v\n%s", err, out)
		return 1
	}
	warmup, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(warmup, sshwPath, "plugin", "list")
	cmd.Env = childEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "sshw fixture: warm up sshw: %v\n%s", err, out)
		return 1
	}
	self, err := os.Executable()
	if err == nil {
		err = copyFile(filepath.Join(bin, "ssh.exe"), self)
	}
	listener, listenErr := net.Listen("tcp4", "127.0.0.1:0")
	if listenErr != nil {
		err = listenErr
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sshw fixture:", err)
		return 1
	}
	fakeAddr = listener.Addr().String()
	go acceptFakeSSH(listener)
	code := m.Run()
	_ = listener.Close()
	_ = os.RemoveAll(dir)
	return code
}

func copyFile(dst, src string) error {
	source, err := os.Open(src)
	if err != nil {
		return err
	}
	defer source.Close()
	target, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer target.Close()
	_, err = io.Copy(target, source)
	return err
}

func acceptFakeSSH(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go serveFakeSSH(conn)
	}
}

func serveFakeSSH(conn net.Conn) {
	defer conn.Close()
	record := &fakeSSH{pid: -1}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 8192), 1<<20)
	for scanner.Scan() {
		kind, payload, _ := strings.Cut(scanner.Text(), " ")
		switch kind {
		case "open":
			var open struct {
				PID  int      `json:"pid"`
				Args []string `json:"args"`
			}
			if json.Unmarshal([]byte(payload), &open) == nil {
				record.pid, record.args = open.PID, open.Args
				fakeMu.Lock()
				fakeConns = append(fakeConns, record)
				fakeMu.Unlock()
			}
		case "done":
			var done struct {
				Execs int `json:"execs"`
			}
			if json.Unmarshal([]byte(payload), &done) == nil {
				fakeMu.Lock()
				record.execs = done.Execs
				fakeMu.Unlock()
			}
		}
	}
}

func fakeSnapshot() []fakeSSH {
	fakeMu.Lock()
	defer fakeMu.Unlock()
	out := make([]fakeSSH, len(fakeConns))
	for i, conn := range fakeConns {
		out[i] = *conn
	}
	return out
}

var (
	readyRe   = regexp.MustCompile(`printf '%s' '([^']*)'`)
	execTagRe = regexp.MustCompile(`':sshw:' '([0-9a-z]+)'`)
	exportRe  = regexp.MustCompile(`^export ([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)
	echoVarRe = regexp.MustCompile(`^echo \$([A-Za-z_][A-Za-z0-9_]*)$`)

	stripControls = func(r rune) bool { return r < 0x20 }
)

// runFakeSSH runs inside the ssh.exe copy of the test binary. It proxies one
// "SSH transport" by dialing the fixture listener, emulates the persistent
// remote shell, and reports stats/exec attempts so tests can prove none
// happen on the reattach path.
func runFakeSSH(listen string) {
	host, _, err := net.SplitHostPort(listen)
	if err != nil || host != "127.0.0.1" || len(os.Args) < 2 {
		os.Exit(2)
	}
	args := os.Args[1:]
	if slices.Contains(args, "-G") {
		os.Exit(255)
	}
	var marker string
	if found := readyRe.FindStringSubmatch(args[len(args)-1]); found != nil {
		marker = found[1]
	}
	conn, err := net.DialTimeout("tcp", listen, 5*time.Second)
	if err != nil {
		os.Exit(3)
	}
	report, _ := json.Marshal(map[string]any{"pid": os.Getpid(), "args": args})
	fmt.Fprintf(conn, "open %s\n", report)
	execs := 0
	if marker != "" {
		fmt.Print(marker)
	}
	// Plain shell sessions invoke the fake ssh without a remote command;
	// bootstrap sessions carry the ready marker. Both emulate the persistent
	// shell, and marker protocol attempts are counted so tests can prove none
	// happen on the reattach path.
	emulateShell(os.Stdin, os.Stdout, func() { execs++ })
	done, _ := json.Marshal(map[string]int{"execs": execs})
	fmt.Fprintf(conn, "done %s\n", done)
	os.Exit(0)
}

// emulateShell responds to fixture shell commands on out until the shell
// exits or input reaches EOF; onExecTag reports :sshw: exec protocol
// attempts, which must stay zero on the reattach path. Lines end at \r or
// \n because both the console and SSH channels deliver bare carriage returns.
func emulateShell(in io.Reader, out io.Writer, onExecTag func()) {
	vars := make(map[string]string)
	buf := make([]byte, 8192)
	var pending []byte
	for {
		n, err := in.Read(buf)
		if n > 0 {
			pending = append(pending, buf[:n]...)
			for len(pending) > 0 {
				i := bytes.IndexAny(pending, "\r\n")
				if i < 0 {
					break
				}
				line := string(pending[:i])
				pending = pending[i+1:]
				if !respondFixtureLine(out, vars, line, onExecTag) {
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func respondFixtureLine(out io.Writer, vars map[string]string, line string, onExecTag func()) bool {
	line = strings.TrimFunc(line, stripControls)
	if line == "" {
		return true
	}
	if tag := execTagRe.FindStringSubmatch(line); tag != nil {
		onExecTag()
		fmt.Fprintf(out, ":sshw:%s:s::sshw:%s:e:0:", tag[1], tag[1])
		return true
	}
	if set := exportRe.FindStringSubmatch(line); set != nil {
		vars[set[1]] = set[2]
		fmt.Fprintf(out, "FIXTURE-SET:%s\r\n", set[1])
		return true
	}
	if get := echoVarRe.FindStringSubmatch(line); get != nil {
		fmt.Fprintf(out, "FIXTURE:%s=%s\r\n", get[1], vars[get[1]])
		return true
	}
	if strings.TrimSpace(line) == "exit" {
		return false
	}
	fmt.Fprintf(out, "FIXTURE-ERR:%q\r\n", line)
	return true
}

type interactiveRun struct {
	term      *terminal.Terminal
	mu        sync.Mutex
	out       bytes.Buffer
	wait      chan int
	closeOnce sync.Once
}

func childEnv() []string {
	home := filepath.Join(fixtureDir, "home")
	overrides := map[string]string{
		"USERPROFILE": home,
		"HOME":        home,
		"PATH":        filepath.Join(fixtureDir, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"),
		fakeListenEnv: fakeAddr,
	}
	env := make([]string, 0, len(os.Environ())+len(overrides))
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		match := false
		for name := range overrides {
			if strings.EqualFold(key, name) {
				match = true
				break
			}
		}
		if !match {
			env = append(env, kv)
		}
	}
	for name, value := range overrides {
		env = append(env, name+"="+value)
	}
	return env
}

func writeFixtureConfig(t *testing.T) {
	t.Helper()
	dir := filepath.Join(fixtureDir, "home", ".ssh", "sshw")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	config := "[Plugins.stats]\nEnabled = true\nInterval = \"50ms\"\nTimeout = \"1s\"\n\n[Plugins.renderer]\nEnabled = true\n"
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
}

func childEnvWithoutShim() []string {
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(key, "USERPROFILE") || strings.EqualFold(key, "HOME") {
			continue
		}
		env = append(env, kv)
	}
	home := filepath.Join(fixtureDir, "home")
	return append(env, "USERPROFILE="+home, "HOME="+home)
}

func startInteractiveEnv(t *testing.T, env []string, args ...string) *interactiveRun {
	t.Helper()
	cmd := exec.Command(sshwPath, args...)
	cmd.Env = env
	return startInteractiveCommand(t, cmd)
}

func startInteractiveCommand(t *testing.T, cmd *exec.Cmd) *interactiveRun {
	t.Helper()
	term, err := terminal.Start(cmd, terminal.Size{Width: 110, Height: 32})
	if err != nil {
		t.Fatalf("start sshw: %v", err)
	}
	run := &interactiveRun{term: term, wait: make(chan int, 1)}
	go func() {
		code, _ := term.Wait()
		run.wait <- code
	}()
	go func() {
		buf := make([]byte, 8192)
		for {
			n, err := term.Read(buf)
			if n > 0 {
				run.mu.Lock()
				run.out.Write(buf[:n])
				run.mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { run.stop() })
	return run
}

func (r *interactiveRun) stop() {
	r.closeOnce.Do(func() { _ = r.term.Close() })
}

func (r *interactiveRun) send(t *testing.T, data string) {
	t.Helper()
	if _, err := r.term.Write([]byte(data)); err != nil {
		t.Fatalf("write to sshw terminal: %v", err)
	}
}

func (r *interactiveRun) waitFor(t *testing.T, substr string, timeout time.Duration) {
	t.Helper()
	if !r.waitForQuiet(t, substr, timeout) {
		r.mu.Lock()
		tail := r.out.String()
		r.mu.Unlock()
		if len(tail) > 4000 {
			tail = tail[len(tail)-4000:]
		}
		t.Fatalf("timed out waiting for %q; output tail: %s", substr, tail)
	}
}

func (r *interactiveRun) waitForQuiet(t *testing.T, substr string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		found := bytes.Contains(r.out.Bytes(), []byte(substr))
		r.mu.Unlock()
		if found {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}
	return false
}

func startAttachedEnv(t *testing.T, env []string, args ...string) *interactiveRun {
	t.Helper()
	return startInteractiveEnv(t, env, args...)
}

func (r *interactiveRun) exitCode(t *testing.T, timeout time.Duration) int {
	t.Helper()
	select {
	case code := <-r.wait:
		r.stop()
		return code
	case <-time.After(timeout):
		r.mu.Lock()
		tail := r.out.String()
		r.mu.Unlock()
		if len(tail) > 2000 {
			tail = tail[len(tail)-2000:]
		}
		_ = r.term.Stop()
		t.Fatalf("sshw invocation did not exit; output tail: %q", tail)
		return -1
	}
}

func runSSHW(t *testing.T, args ...string) (string, error) {
	t.Helper()
	out, err := runSSHWTimeout(30*time.Second, args...)
	return out, err
}

func runSSHWTimeout(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, sshwPath, args...)
	cmd.Env = childEnv()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func waitSessionStatus(t *testing.T, id, status string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var out string
	var err error
	for {
		out, err = runSSHW(t, "session", "list")
		if err == nil && strings.Contains(out, id) && strings.Contains(out, status) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("session %q never reached %q; list: %q (err: %v)", id, status, out, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func assertSessionArgs(t *testing.T, got []string, want ...string) {
	t.Helper()
	// Plain shell sessions spawn ssh -tt with the OpenSSH arguments only: no
	// injected remote command, so OpenSSH owns the remote shell.
	if len(got) != len(want)+1 || got[0] != "-tt" || !slices.Equal(got[1:], want) {
		t.Fatalf("persistent session ssh arguments = %q, want [-tt %s]", got, strings.Join(want, " "))
	}
}

func TestReattachID(t *testing.T) {
	id := reattachID(ssh.Arguments{"fixture-host"})
	if id != reattachID(ssh.Arguments{"fixture-host"}) {
		t.Fatal("reattach ID is not stable for identical arguments")
	}
	for _, other := range [][]string{
		{"-p", "2222", "fixture-host"},
		{"other-host"},
		{"--", "fixture-host"},
	} {
		if id == reattachID(other) {
			t.Fatalf("reattach ID collides between %q and %q", []string{"fixture-host"}, other)
		}
	}
	if len(id) != len("interactive-")+32 {
		t.Fatalf("reattach ID %q is not a 128-bit digest (32 hex characters)", id)
	}
	if len(id) > 512 {
		t.Fatal("reattach ID exceeds the daemon session ID limit")
	}
}

func TestWindowsInteractiveReattach(t *testing.T) {
	writeFixtureConfig(t)
	host := "fixture-host"
	id := reattachID(ssh.Arguments{host})
	optionID := reattachID(ssh.Arguments{"-p", "2222", host})
	t.Cleanup(func() {
		for _, session := range []string{id, optionID} {
			_, _ = runSSHW(t, "session", "close", session)
		}
	})

	// First invocation opens the daemon session and attaches to it.
	first := startAttachedEnv(t, childEnv(), host)
	value := rand.Text()
	first.send(t, "export FV="+value+"\r")
	first.waitFor(t, "FIXTURE-SET:FV", 15*time.Second)
	waitSessionStatus(t, id, "attached")
	list, err := runSSHW(t, "session", "list")
	if err != nil {
		t.Fatalf("session list: %v", err)
	}
	if entries := nonEmptyLines(list); len(entries) != 1 {
		t.Fatalf("session list = %q, want exactly the persistent session", list)
	}

	// Command execution is explicitly rejected on plain shell sessions: the
	// legacy session exec API and any marker protocol attempts fail without
	// touching the SSH transport.
	if out, err := runSSHW(t, "session", "exec", id, "echo $FV"); err == nil {
		t.Fatalf("exec on a plain shell session succeeded: %s", out)
	} else if !strings.Contains(out, "plain shell session") {
		t.Fatalf("exec on a plain shell session failed unexpectedly: %v (%s)", err, out)
	}
	if conns := fakeSnapshot(); len(conns) != 1 || conns[0].execs != 0 {
		t.Fatalf("rejected exec touched the SSH transport: %d connections, execs %d", len(conns), conns[0].execs)
	}

	// Second invocation reattaches the same shell without a new SSH transport.
	second := startAttachedEnv(t, childEnv(), host)
	second.send(t, "echo $FV\r")
	second.waitFor(t, "FIXTURE:FV="+value, 15*time.Second)
	first.waitFor(t, "FIXTURE:FV="+value, 15*time.Second)
	second.send(t, "exit\r")
	if code := second.exitCode(t, 15*time.Second); code != 0 {
		t.Fatalf("second invocation exited with %d, want 0", code)
	}

	conns := fakeSnapshot()
	if len(conns) != 1 {
		t.Fatalf("SSH transport connections after reattach = %d, want 1", len(conns))
	}
	if conns[0].execs != 0 {
		t.Fatalf("stats/exec attempts on the persistent session = %d, want 0", conns[0].execs)
	}
	assertSessionArgs(t, conns[0].args, host)

	// OpenSSH options are preserved and map to their own persistent session.
	optionValue := rand.Text()
	optFirst := startAttachedEnv(t, childEnv(), "-p", "2222", host)
	optFirst.send(t, "export GZ="+optionValue+"\r")
	optFirst.waitFor(t, "FIXTURE-SET:GZ", 15*time.Second)
	waitSessionStatus(t, optionID, "attached")

	optSecond := startAttachedEnv(t, childEnv(), "-p", "2222", host)
	optSecond.send(t, "echo $GZ\r")
	optSecond.waitFor(t, "FIXTURE:GZ="+optionValue, 15*time.Second)
	optSecond.send(t, "exit\r")
	if code := optSecond.exitCode(t, 15*time.Second); code != 0 {
		t.Fatalf("option reattach exited with %d, want 0", code)
	}

	conns = fakeSnapshot()
	if len(conns) != 2 {
		t.Fatalf("SSH transport connections after option session = %d, want 2", len(conns))
	}
	for i, conn := range conns {
		if conn.execs != 0 {
			t.Fatalf("connection %d ran %d stats/exec attempts, want 0", i, conn.execs)
		}
	}
	assertSessionArgs(t, conns[1].args, "-p", "2222", host)

	// Redirected input stays plain OpenSSH passthrough: no daemon session.
	plainID := reattachID(ssh.Arguments{"other-host"})
	if out, err := runSSHW(t, "other-host"); err != nil {
		t.Fatalf("redirected passthrough exited with %v: %s", err, out)
	}
	conns = fakeSnapshot()
	if len(conns) != 3 {
		t.Fatalf("SSH transport connections after passthrough = %d, want 3", len(conns))
	}
	if !slices.Equal(conns[2].args, []string{"other-host"}) {
		t.Fatalf("passthrough ssh arguments = %q, want [other-host]", conns[2].args)
	}
	if out, err := runSSHW(t, "session", "close", plainID); err == nil {
		t.Fatalf("passthrough created a daemon session: close succeeded: %s", out)
	}
}

func nonEmptyLines(text string) []string {
	var lines []string
	for line := range strings.Lines(text) {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, strings.TrimRight(line, "\r\n"))
		}
	}
	return lines
}

type stockSSHServer struct {
	mu      sync.Mutex
	accepts int
	shells  int
	execs   int
	tags    int
}

func (s *stockSSHServer) recordShell() {
	s.mu.Lock()
	s.shells++
	s.mu.Unlock()
}

func (s *stockSSHServer) recordExec() {
	s.mu.Lock()
	s.execs++
	s.mu.Unlock()
}

func (s *stockSSHServer) recordTag() {
	s.mu.Lock()
	s.tags++
	s.mu.Unlock()
}

func (s *stockSSHServer) snapshot() (accepts, shells, execs, tags int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepts, s.shells, s.execs, s.tags
}

func startStockSSHServer(t *testing.T, hostKeyPath, authorizedPub string) (*stockSSHServer, string) {
	t.Helper()
	hostPEM, err := os.ReadFile(hostKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := xssh.ParseRawPrivateKey(hostPEM)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := xssh.NewSignerFromKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	allowed, _, _, _, err := xssh.ParseAuthorizedKey([]byte(authorizedPub))
	if err != nil {
		t.Fatal(err)
	}
	server := &stockSSHServer{}
	config := &xssh.ServerConfig{
		PublicKeyCallback: func(_ xssh.ConnMetadata, key xssh.PublicKey) (*xssh.Permissions, error) {
			matched := bytes.Equal(key.Marshal(), allowed.Marshal())
			fmt.Fprintf(os.Stderr, "stock-ssh-fixture: publickey type=%s matched=%v\n", key.Type(), matched)
			if matched {
				return &xssh.Permissions{}, nil
			}
			return nil, errors.New("public key rejected")
		},
	}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server.mu.Lock()
			server.accepts++
			server.mu.Unlock()
			fmt.Fprintf(os.Stderr, "stock-ssh-fixture: tcp accept\n")
			go serveStockConn(conn, config, server)
		}
	}()
	return server, listener.Addr().String()
}

func serveStockConn(conn net.Conn, config *xssh.ServerConfig, server *stockSSHServer) {
	serverConn, channels, requests, err := xssh.NewServerConn(conn, config)
	if err != nil {
		fmt.Fprintf(os.Stderr, "stock-ssh-fixture: handshake error: %v\n", err)
		return
	}
	fmt.Fprintln(os.Stderr, "stock-ssh-fixture: handshake ok")
	defer serverConn.Close()
	go xssh.DiscardRequests(requests)
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			newChannel.Reject(xssh.UnknownChannelType, "unsupported")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			continue
		}
		go handleStockSession(channel, requests, server)
	}
}

func handleStockSession(channel xssh.Channel, requests <-chan *xssh.Request, server *stockSSHServer) {
	defer channel.Close()
	for req := range requests {
		fmt.Fprintf(os.Stderr, "stock-ssh-fixture: request %s\n", req.Type)
		switch req.Type {
		case "shell":
			// The plain daemon session must let OpenSSH own the remote shell:
			// a shell request, never an exec.
			server.recordShell()
			req.Reply(req.WantReply, nil)
			emulateShell(channel, channel, server.recordTag)
			sendStockExitStatus(channel, 0)
			return
		case "exec":
			server.recordExec()
			req.Reply(false, nil)
			fmt.Fprint(channel, "sshw-stock-fixture: exec rejected on plain shell sessions")
			sendStockExitStatus(channel, 1)
			return
		default:
			req.Reply(req.WantReply, nil)
		}
	}
}

func sendStockExitStatus(channel xssh.Channel, code int) {
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, uint32(code))
	_, _ = channel.SendRequest("exit-status", false, payload)
	_ = channel.Close()
}

func generateKey(t *testing.T, sshKeygen, path string) {
	t.Helper()
	out, err := exec.Command(sshKeygen, "-q", "-t", "ed25519", "-N", "", "-C", "sshw-fixture", "-f", path).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen %s: %v\n%s", path, err, out)
	}
}

func restrictKeyACL(t *testing.T, path string) {
	t.Helper()
	user, err := exec.Command("whoami").Output()
	if err != nil {
		t.Fatal(err)
	}
	name := strings.TrimSpace(string(user))
	for _, args := range [][]string{
		{"icacls", path, "/inheritance:r"},
		{"icacls", path, "/grant:r", name + ":F"},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("icacls %s %s: %v\n%s", path, args[2], err, out)
		}
	}
}

// TestWindowsStockSSHReattach runs the prioritized smoke against the actual
// Windows stock OpenSSH ssh.exe: two sshw invocations attach to the same
// daemon session over exactly one SSH TCP connection that OpenSSH opened
// with a real shell request (no exec), with no stats or marker exec.
func TestWindowsStockSSHReattach(t *testing.T) {
	openSSH := filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH")
	stockSSH := filepath.Join(openSSH, "ssh.exe")
	sshKeygen := filepath.Join(openSSH, "ssh-keygen.exe")
	if _, err := os.Stat(stockSSH); err != nil {
		t.Skipf("stock OpenSSH ssh.exe unavailable: %v", err)
	}
	writeFixtureConfig(t)
	sshHome := filepath.Join(fixtureDir, "home", ".ssh")
	legacy, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(sshHome, "sshw", "daemon.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	if err := os.MkdirAll(sshHome, 0o700); err != nil {
		t.Fatal(err)
	}
	hostKey := filepath.Join(fixtureDir, "host_ed25519")
	userKey := filepath.Join(sshHome, "id_ed25519")
	knownHosts := filepath.Join(sshHome, "known_hosts")
	generateKey(t, sshKeygen, hostKey)
	generateKey(t, sshKeygen, userKey)
	restrictKeyACL(t, userKey)
	userPub, err := os.ReadFile(userKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	server, address := startStockSSHServer(t, hostKey, string(userPub))
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-p", port, "-i", userKey, "-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + knownHosts, "127.0.0.1"}
	id := reattachID(ssh.Arguments(args))
	env := childEnvWithoutShim()
	t.Cleanup(func() {
		_, _ = runSSHWTimeout(10*time.Second, "session", "close", id)
	})

	localShell := exec.Command("cmd.exe", "/d", "/q")
	value := rand.Text()
	localPrompt := "LOCAL-PROMPT-" + value
	setCheck, printCheck := "set SSHW_LOCAL_CHECK="+value, "echo LOCAL-%SSHW_LOCAL_CHECK%"
	if fish := os.Getenv("SSHW_TEST_FISH"); fish != "" {
		localShell = exec.Command(fish, "--no-config", "-i", "-C", "function fish_prompt; printf '%s' "+localPrompt+"; end")
		setCheck, printCheck = "set SSHW_LOCAL_CHECK "+value, "echo LOCAL-$SSHW_LOCAL_CHECK"
	}
	localShell.Env = append(slices.Clone(env), "PROMPT="+localPrompt+"$G")
	if os.Getenv("SSHW_TEST_FISH") != "" {
		localShell.Env = append(localShell.Env, "MSYSTEM=MSYS")
	} else {
		localShell.Env = append(localShell.Env, "MSYSTEM=")
	}
	first := startInteractiveCommand(t, localShell)
	first.waitFor(t, localPrompt, 15*time.Second)
	line := `"` + filepath.ToSlash(sshwPath) + `"`
	for _, arg := range args {
		line += ` "` + arg + `"`
	}
	first.send(t, line+"\r")
	first.send(t, "export SV="+value+"\r")
	first.waitFor(t, "FIXTURE-SET:SV", 15*time.Second)

	second := startAttachedEnv(t, env, args...)
	second.send(t, "echo $SV\r")
	second.waitFor(t, "FIXTURE:SV="+value, 15*time.Second)
	first.waitFor(t, "FIXTURE:SV="+value, 15*time.Second)
	first.mu.Lock()
	first.out.Reset()
	first.mu.Unlock()
	if os.Getenv("SSHW_TEST_FISH") != "" {
		first.send(t, "\x1b\x04")
	} else {
		first.send(t, "\x1b[68;32;4;1;10;1_")
	}
	first.waitFor(t, localPrompt, 15*time.Second)
	first.send(t, setCheck+"\r")
	first.send(t, printCheck+"\r")
	first.waitFor(t, "LOCAL-"+value, 15*time.Second)
	first.send(t, "exit\r")
	if code := first.exitCode(t, 15*time.Second); code != 0 {
		t.Fatalf("local shortcut exited with %d, want 0", code)
	}
	second.send(t, "export AFTER="+value+"\r")
	second.waitFor(t, "FIXTURE-SET:AFTER", 15*time.Second)

	accepts, shells, execs, tags := server.snapshot()
	if accepts != 1 {
		t.Fatalf("stock ssh TCP connections = %d, want 1", accepts)
	}
	if shells != 1 {
		t.Fatalf("stock ssh shell requests = %d, want 1: OpenSSH must own the remote shell", shells)
	}
	if execs != 0 || tags != 0 {
		t.Fatalf("stock ssh exec attempts = execs:%d tags:%d, want 0", execs, tags)
	}
	if err := second.term.Stop(); err != nil {
		t.Fatal(err)
	}
	second.exitCode(t, 15*time.Second)
	deadline := time.Now().Add(10 * time.Second)
	for {
		out, err := runSSHW(t, "session", "list")
		if err == nil && !strings.Contains(out, id) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("last client disconnected but session still exists: %s (%v)", out, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	third := startAttachedEnv(t, env, args...)
	third.send(t, "echo $SV\r")
	third.waitFor(t, "FIXTURE:SV=", 15*time.Second)
	third.send(t, "exit\r")
	if code := third.exitCode(t, 15*time.Second); code != 0 {
		t.Fatalf("fresh invocation exited with %d, want 0", code)
	}
	if accepts, shells, _, _ := server.snapshot(); accepts != 2 || shells != 2 {
		t.Fatalf("last client disconnect did not force a new shell: TCP=%d shell=%d", accepts, shells)
	}
	if err := legacy.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := legacy.AcceptUnix(); err == nil {
		conn.Close()
		t.Fatal("new client connected to the old daemon socket")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
}
