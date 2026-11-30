//go:build !windows

package askpass

const consoleInput, consoleOutput = "/dev/tty", "/dev/tty"
