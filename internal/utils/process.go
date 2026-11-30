package utils

import (
	"errors"
	"os/exec"
	"syscall"
)

func ExitCode(err error) (int, error) {
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal()), nil
		}

		return exit.ExitCode(), nil
	}

	if err != nil {
		return 1, err
	}

	return 0, nil
}
