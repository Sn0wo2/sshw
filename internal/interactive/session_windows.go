//go:build windows

package interactive

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/Sn0wo2/sshw/internal/session/client"
	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/pkg/plugin"

	"golang.org/x/term"
)

var detachInputMode = regexp.MustCompile(`\x1b\[(\d+);\d+;\d+;1;(\d+)(?:;\d+)?_`)
var detachInputPrefix = regexp.MustCompile(`^\x1b(?:\[(?:\d+;){0,5}\d*)?$`)

func sessionRun(args ssh.Arguments, quiet bool, auth plugin.Authentication, sessions plugin.Loaded) (int, error, bool) {
	host, index := args.Destination()
	if !sessions.Enabled || host == "" || index != len(args)-1 ||
		!term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return 0, nil, false
	}
	var settings struct{ DetachKey string }
	if err := sessions.Config.Decode(&settings); err != nil {
		return 1, err, true
	}
	var detach func([]byte) (int, bool)
	if key := strings.ToUpper(strings.TrimSpace(settings.DetachKey)); key != "" {
		letter, ok := strings.CutPrefix(key, "CTRL+ALT+")
		if !ok || len(letter) != 1 || letter[0] < 'A' || letter[0] > 'Z' {
			return 1, fmt.Errorf("invalid session DetachKey %q: use Ctrl+Alt+A through Ctrl+Alt+Z or an empty string", settings.DetachKey), true
		}
		escape := []byte{0x1b, letter[0] - 'A' + 1}
		detach = func(input []byte) (int, bool) {
			match := bytes.Index(input, escape)
			for _, loc := range detachInputMode.FindAllSubmatchIndex(input, -1) {
				key, _ := strconv.Atoi(string(input[loc[2]:loc[3]]))
				modifiers, _ := strconv.Atoi(string(input[loc[4]:loc[5]]))
				if key == int(letter[0]) && modifiers&3 != 0 && modifiers&12 != 0 && modifiers&16 == 0 {
					if match < 0 || loc[0] < match {
						return loc[0], true
					}
				}
			}
			if match >= 0 {
				return match, true
			}
			if start := bytes.LastIndexByte(input, 0x1b); start >= 0 && len(input)-start <= 128 && detachInputPrefix.Match(input[start:]) {
				return start, false
			}
			return len(input), false
		}
	}
	id := reattachID(args)
	command := client.Command{Operation: "join", Args: append([]string{id}, args...), Quiet: quiet, Detach: detach}
	if os.Getenv("MSYSTEM") != "" {
		command.Filter = (&win32InputFilter{}).Filter
	}
	code, err := command.Run()
	return code, err, true
}

type win32InputFilter struct{ pending []byte }

func (f *win32InputFilter) Filter(p []byte) []byte {
	const prefix = "\x1b[?9001"
	if len(f.pending) > 0 {
		p = append(f.pending, p...)
		f.pending = nil
	}
	for at := 0; ; {
		offset := bytes.Index(p[at:], []byte(prefix))
		if offset < 0 {
			break
		}
		start := at + offset
		at = start + len(prefix)
		if at == len(p) {
			f.pending = bytes.Clone(p[start:])
			return p[:start]
		}
		if p[at] == 'h' || p[at] == 'l' {
			p = append(p[:start], p[at+1:]...)
			at = start
		}
	}
	for n := min(len(p), len(prefix)-1); n > 0; n-- {
		if bytes.HasSuffix(p, []byte(prefix[:n])) {
			f.pending = bytes.Clone(p[len(p)-n:])
			return p[:len(p)-n]
		}
	}
	return p
}

// reattachID derives the daemon session ID for an interactive invocation:
// a SHA-256 digest over the NUL-separated arguments, kept at 128 bits.
func reattachID(args ssh.Arguments) string {
	sum := sha256.Sum256([]byte(strings.Join(args, "\x00")))
	return "interactive-" + hex.EncodeToString(sum[:16])
}
