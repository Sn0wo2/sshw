//go:build sshw_minimal && !sshw_scp

package scp

import (
	"errors"

	"github.com/veynu/nodus"
)

const Help = ""

func Run(*nodus.Context) (int, error) {
	return 1, errors.New("scp is unavailable in this build (enable sshw_scp)")
}
