//go:build !windows

package askpass

import "os"

func openConsoleInput() (*os.File, error) { return os.Open("/dev/tty") }

func openConsoleOutput() (*os.File, error) { return os.OpenFile("/dev/tty", os.O_WRONLY, 0) }
