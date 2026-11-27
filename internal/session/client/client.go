package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"

	"github.com/Sn0wo2/sshw/internal/session/local"
	"github.com/Sn0wo2/sshw/internal/session/protocol"
	"github.com/Sn0wo2/sshw/pkg/terminal"
	"github.com/Sn0wo2/sshw/pkg/utils"
)

type Command struct {
	Operation string
	Args      []string
	Quiet     bool
	JSON      bool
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
		if !cmd.Quiet {
			fmt.Fprintln(os.Stderr, "sshw: Ctrl-] detaches")
		}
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
				input, _, detach := bytes.Cut(buf[:n], []byte{29})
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
		if err := (utils.IO{}).WriteAll(os.Stdout, reply.Output); err != nil {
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
