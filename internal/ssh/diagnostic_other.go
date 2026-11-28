//go:build !windows

package ssh

import "io"

func diagnosticOutput(out io.Writer) (io.Writer, func() error) {
	return out, func() error { return nil }
}
