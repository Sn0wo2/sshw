package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"sync"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Sn0wo2/sshw/internal/session/local"
	"github.com/Sn0wo2/sshw/internal/session/protocol"
	"github.com/Sn0wo2/sshw/pkg/terminal"
)

type Command struct {
	Operation string
	Args      []string
	Quiet     bool
	Plain     bool
	JSON      bool
}

// The detach key is Ctrl-], reported as byte 29 by consoles in raw mode.
const detachKey = 29

// Consoles with virtual terminal input under ConPTY report keys as
// win32-input-mode sequences: ESC [ vkey ; scan ; char ; keyDown ; mods ; repeat _.
var win32InputSequence = regexp.MustCompile(`^\x1b\[(\d+);(\d+);(\d+);(\d+);(\d+);(\d+)_`)

// detachInput splits a console input chunk at the detach key. Chunks without
// the detach key are returned verbatim so key sequences survive for the SSH
// terminal; with the detach key present, everything before it is decoded to
// the characters the user typed.
func detachInput(raw []byte) ([]byte, bool) {
	decoded := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); {
		if raw[i] == 0x1b {
			if match := win32InputSequence.FindSubmatchIndex(raw[i:]); match != nil {
				code, _ := strconv.Atoi(string(raw[i+match[6] : i+match[7]]))
				down, _ := strconv.Atoi(string(raw[i+match[8] : i+match[9]]))
				if down == 1 && code != 0 {
					if code == detachKey {
						return decoded, true
					}
					if !utf16.IsSurrogate(rune(code)) {
						decoded = utf8.AppendRune(decoded, rune(code))
					}
				}
				i += match[1]
				continue
			}
		}
		if raw[i] == detachKey {
			return decoded, true
		}
		decoded = append(decoded, raw[i])
		i++
	}
	return raw, false
}

func (cmd Command) Run() (int, error) {
	operation, args := cmd.Operation, cmd.Args
	if operation != "list" && (len(args) == 0 || args[0] == "") {
		return 1, errors.New("session ID cannot be empty")
	}
	if operation == "exec" && len(args) < 2 {
		return 1, errors.New("exec requires a command")
	}
	start := operation == "open" || operation == "exec"
	request := protocol.Request{Operation: operation, Size: terminal.CurrentSize(), Quiet: cmd.Quiet, JSON: cmd.JSON}
	if len(args) > 0 {
		request.ID = args[0]
	}
	switch operation {
	case "open":
		request.Args = args[1:]
		request.Plain = cmd.Plain
	case "exec":
		request.Command, request.Args = args[1], args[2:]
	}
	if start {
		dir, err := os.Getwd()
		if err != nil {
			return 1, err
		}
		request.Dir = dir
	}
	conn, err := local.Connect(start || operation == "list")
	if err != nil {
		return 1, err
	}
	defer conn.Close()
	if request.Operation == "attach" {
		// The notice goes out before the console mode transitions: console
		// writes after the raw input switch can stall on a wedged conhost.
		if !cmd.Quiet {
			fmt.Fprintln(os.Stderr, "sshw: Ctrl-] detaches")
		}
		restore, err := terminal.RawInput()
		if err != nil {
			return 1, err
		}
		defer restore()
		defer terminal.EnableOutput()()
	}
	encoder := json.NewEncoder(conn)
	if err := encoder.Encode(request); err != nil {
		return 1, err
	}
	if request.Operation == "attach" {
		var mu sync.Mutex
		send := func(r protocol.Request) error {
			mu.Lock()
			defer mu.Unlock()
			return encoder.Encode(r)
		}
		defer terminal.WatchSize(request.Size, func(s terminal.Size) { _ = send(protocol.Request{Size: s}) })()
		go func() {
			defer conn.Close()
			buf := make([]byte, 4096)
			for {
				n, err := os.Stdin.Read(buf)
				input, detach := detachInput(buf[:n])
				if len(input) > 0 && send(protocol.Request{Input: input}) != nil {
					return
				}
				if err != nil || detach {
					return
				}
			}
		}()
	}
	decoder := json.NewDecoder(conn)
	for {
		var reply protocol.Reply
		if err := decoder.Decode(&reply); err != nil {
			if request.Operation == "attach" && errors.Is(err, net.ErrClosed) {
				return 0, nil
			}
			return 1, err
		}
		if _, err := os.Stdout.Write(reply.Output); err != nil {
			return 1, err
		}
		if reply.Done {
			if reply.Error != "" {
				return reply.Code, errors.New(reply.Error)
			}
			return reply.Code, nil
		}
	}
}
