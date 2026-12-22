package utils

import (
	"errors"
	"os/exec"
	"syscall"

	"github.com/Sn0wo2/caelum"
	"github.com/veynu/nodus"
)

type WarningError struct {
	Message string
	Fields  []caelum.Field
}

func (w WarningError) Error() string { return w.Message }

var HandleError nodus.ErrorHandler = func(_ *nodus.Context, err error) error {
	if warning, ok := errors.AsType[WarningError](err); ok {
		_ = caelum.Warn(warning.Message, warning.Fields...)

		return nil
	}

	_ = caelum.Error("sshw", caelum.Err(err))

	return err
}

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
