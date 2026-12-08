package scp

import (
	"bufio"
	"bytes"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Sn0wo2/sshw/internal/expect"
)

type fakeSudo struct {
	stderr      *io.PipeReader
	stdin       *io.PipeWriter
	diagnostics bytes.Buffer
	lines       chan string
}

func startFakeSudo(t *testing.T, script func(stderr io.Writer, stdin *bufio.Reader)) *fakeSudo {
	t.Helper()

	f := &fakeSudo{lines: make(chan string, 8)}
	stderrReader, stderrWriter := io.Pipe()
	stdinReader, stdinWriter := io.Pipe()
	f.stderr, f.stdin = stderrReader, stdinWriter

	go func() {
		script(stderrWriter, bufio.NewReader(stdinReader))
		_ = stderrWriter.Close()
	}()

	t.Cleanup(func() {
		_ = stdinWriter.Close()
		_ = stderrReader.Close()
	})

	return f
}

func scripted(answers ...string) (func(string, *expect.Expect) ([]byte, error), *[]string) {
	var (
		mu      sync.Mutex
		prompts []string
	)

	return func(prompt string, _ *expect.Expect) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()

		prompts = append(prompts, prompt)
		answer := answers[0]
		answers = answers[1:]

		return []byte(answer), nil
	}, &prompts
}

func TestSudoCommandQuoting(t *testing.T) {
	t.Parallel()

	s := &sudo{user: "o'brien", nonce: "N"}

	got := s.command(`printf '%s' "$HOME"`)
	want := `sudo -S -p 'sshw:N:[sudo] password for %p: ' -u 'o'\''brien' -- sh -c ` +
		`'printf '\''%s\n'\'' '\''sshw:N:ready'\'' >&2; printf '\''%s'\'' "$HOME"'`

	if got != want {
		t.Fatalf("command:\n%s\nwant:\n%s", got, want)
	}
}

func TestSudoHandshakeRetriesAndCaches(t *testing.T) {
	t.Parallel()

	s := newSudo("root")
	ask, prompts := scripted("wrong", "right")
	s.ask = ask

	var received []string

	f := startFakeSudo(t, func(stderr io.Writer, stdin *bufio.Reader) {
		_, _ = io.WriteString(stderr, "lecture\n"+s.prefix()+"[sudo] password for alice: ")
		line, _ := stdin.ReadString('\n')
		received = append(received, line)
		_, _ = io.WriteString(stderr, "Sorry, try again.\n"+s.prefix()+"[sudo] password for alice: ")
		line, _ = stdin.ReadString('\n')
		received = append(received, line)
		_, _ = io.WriteString(stderr, s.prefix()+"ready\nafter\n")
	})

	rest, err := s.handshake(f.stderr, f.stdin, &f.diagnostics, nil)
	if err != nil {
		t.Fatal(err)
	}

	tail, _ := io.ReadAll(rest)

	if string(tail) != "after\n" || f.diagnostics.String() != "lecture\nSorry, try again.\n" {
		t.Fatalf("tail %q diagnostics %q", tail, f.diagnostics.String())
	}

	if !slices.Equal(received, []string{"wrong\n", "right\n"}) ||
		!slices.Equal(*prompts, []string{"[sudo] password for alice: ", "[sudo] password for alice: "}) {
		t.Fatalf("received %q prompts %q", received, *prompts)
	}

	if string(s.cached) != "right" {
		t.Fatalf("cached %q", s.cached)
	}

	second := startFakeSudo(t, func(stderr io.Writer, stdin *bufio.Reader) {
		_, _ = io.WriteString(stderr, s.prefix()+"[sudo] password for alice: ")
		line, _ := stdin.ReadString('\n')
		received = append(received, line)
		_, _ = io.WriteString(stderr, s.prefix()+"ready\n")
	})

	if _, err := s.handshake(second.stderr, second.stdin, &second.diagnostics, nil); err != nil {
		t.Fatal(err)
	}

	if received[2] != "right\n" || len(*prompts) != 2 {
		t.Fatalf("cached password not reused: %q %q", received, *prompts)
	}
}

func TestSudoHandshakeWithoutPassword(t *testing.T) {
	t.Parallel()

	s := newSudo("root")
	s.ask = func(string, *expect.Expect) ([]byte, error) {
		t.Error("asked for a password")

		return nil, io.EOF
	}

	f := startFakeSudo(t, func(stderr io.Writer, _ *bufio.Reader) {
		_, _ = io.WriteString(stderr, s.prefix()+"rea")
		_, _ = io.WriteString(stderr, "dy\n")
	})

	if _, err := s.handshake(f.stderr, f.stdin, &f.diagnostics, nil); err != nil {
		t.Fatal(err)
	}

	if s.cached != nil {
		t.Fatalf("cached %q without a prompt", s.cached)
	}
}

func TestSudoHandshakeFallbackPrompt(t *testing.T) {
	t.Parallel()

	s := newSudo("root")
	ask, prompts := scripted("pw")
	s.ask = ask

	f := startFakeSudo(t, func(stderr io.Writer, stdin *bufio.Reader) {
		_, _ = io.WriteString(stderr, "Password: ")
		_, _ = stdin.ReadString('\n')
		_, _ = io.WriteString(stderr, s.prefix()+"ready\n")
	})

	if _, err := s.handshake(f.stderr, f.stdin, &f.diagnostics, nil); err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(*prompts, []string{"Password: "}) {
		t.Fatalf("prompts %q", *prompts)
	}
}

func TestSudoHandshakeFailure(t *testing.T) {
	t.Parallel()

	s := newSudo("root")

	f := startFakeSudo(t, func(stderr io.Writer, _ *bufio.Reader) {
		_, _ = io.WriteString(stderr, "alice is not in the sudoers file.\n")
	})

	_, err := s.handshake(f.stderr, f.stdin, &f.diagnostics, nil)
	if err == nil || !strings.Contains(err.Error(), "not in the sudoers file") {
		t.Fatalf("error %v", err)
	}
}

func TestSudoProgramArgs(t *testing.T) {
	t.Parallel()

	s := &sudo{user: "root", nonce: "N"}

	args := []string{"-x", "-oRequestTTY=no", "-l", "bob", "-s", "--", "host", "sftp"}
	got := sudoArgs(args, 6, s)

	want := []string{"-x", "-oRequestTTY=no", "-l", "bob", "--", "host", s.command(sftpServerScript)}
	if !slices.Equal(got, want) {
		t.Fatalf("args %q", got)
	}

	legacy := []string{"-x", "--", "host", "scp", "-t", "--", "'/etc/a b'"}
	if got := sudoArgs(legacy, 2, s); got[len(got)-1] != s.command("scp -t -- '/etc/a b'") {
		t.Fatalf("legacy args %q", got)
	}
}
