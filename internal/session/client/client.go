package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"sync"
	"time"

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
	Detach    func([]byte) (forward int, detach bool)
	Filter    func([]byte) []byte
}

func (cmd Command) Run() (int, error) {
	operation, args := cmd.Operation, cmd.Args
	if operation != "list" && (len(args) == 0 || args[0] == "") {
		return 1, errors.New("session ID cannot be empty")
	}
	if operation == "exec" && len(args) < 2 {
		return 1, errors.New("exec requires a command")
	}
	start := operation == "open" || operation == "exec" || operation == "join"
	interactive := operation == "attach" || operation == "join"
	request := protocol.Request{Operation: operation, Size: terminal.CurrentSize(), Quiet: cmd.Quiet, JSON: cmd.JSON}
	if len(args) > 0 {
		request.ID = args[0]
	}
	switch operation {
	case "open", "join":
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
	if interactive {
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
	if interactive {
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
			var pending []byte
			var flush *time.Timer
			var inputMu sync.Mutex
			for {
				n, err := os.Stdin.Read(buf)
				inputMu.Lock()
				if flush != nil {
					flush.Stop()
					flush = nil
				}
				input := buf[:n]
				if len(pending) != 0 {
					input = append(pending, input...)
					pending = nil
				}
				forward, detach := len(input), false
				if cmd.Detach != nil {
					forward, detach = cmd.Detach(input)
				}
				if !detach && forward < len(input) {
					if err != nil {
						forward = len(input)
					} else {
						pending = bytes.Clone(input[forward:])
						var timer *time.Timer
						timer = time.AfterFunc(40*time.Millisecond, func() {
							inputMu.Lock()
							defer inputMu.Unlock()
							if flush == timer {
								flush = nil
								if send(protocol.Request{Input: pending}) != nil {
									_ = conn.Close()
								}
								pending = nil
							}
						})
						flush = timer
					}
				}
				if forward > 0 && send(protocol.Request{Input: input[:forward]}) != nil {
					err = net.ErrClosed
				}
				if err != nil && flush != nil {
					flush.Stop()
					flush = nil
				}
				inputMu.Unlock()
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
			if interactive && errors.Is(err, net.ErrClosed) {
				return 0, nil
			}
			return 1, err
		}
		output := reply.Output
		if cmd.Filter != nil && len(output) != 0 {
			output = cmd.Filter(output)
		}
		if _, err := os.Stdout.Write(output); err != nil {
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
