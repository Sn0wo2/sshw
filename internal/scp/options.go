package scp

import (
	"github.com/Sn0wo2/sshw/internal/scp/transfer"
)

type options struct {
	transfer.Options
	sudoUser   string
	help       bool
	program    string
	port       string
	sshOptions []string
	buffer     int
	requests   int
	operands   []string

	native      []string
	nativeRetry int
	transfer    bool
	unsupported []string
}
