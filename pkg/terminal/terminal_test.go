package terminal_test

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/Sn0wo2/sshw/pkg/terminal"

	"golang.org/x/term"
)

func TestPTYSmoke(t *testing.T) {
	if os.Getenv("SSHW_PTY_SMOKE_CHILD") == "1" {
		if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
			os.Exit(2)
		}
		w, h, err := term.GetSize(int(os.Stdout.Fd()))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		fmt.Printf("sshw-tail-%dx%d\n", w, h)
		os.Exit(7)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestPTYSmoke$")
	cmd.Env = append(os.Environ(), "SSHW_PTY_SMOKE_CHILD=1")
	p, err := terminal.Start(cmd, terminal.Size{Width: 80, Height: 24})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	defer p.Stop()
	type result struct {
		bytes []byte
		err   error
	}
	drained := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(p)
		drained <- result{data, terminal.ReadError(err)}
	}()
	if err := p.Resize(110, 31); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(p, "go\r"); err != nil {
		t.Fatal(err)
	}
	code, err := p.Wait()
	output := <-drained
	if code != 7 || err != nil || output.err != nil || !strings.Contains(string(output.bytes), "sshw-tail-110x31") {
		t.Fatalf("exit=%d err=%v read=%v output=%q", code, err, output.err, output.bytes)
	}
	t.Logf("resize observed by child: 110x31; exit=%d; final output drained", code)
}
