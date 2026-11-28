package protocol

import "github.com/Sn0wo2/sshw/pkg/terminal"

type Request struct {
	Operation string
	ID        string
	Args      []string
	Dir       string
	Command   string
	Quiet     bool
	Plain     bool
	Size      terminal.Size
	Input     []byte
	JSON      bool
}

type Reply struct {
	Output []byte
	Error  string
	Code   int
	Done   bool
}
