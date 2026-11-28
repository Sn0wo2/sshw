//go:build windows

package askpass

import "os"

func openConsole() (*os.File, *os.File, error) {
	input, err := os.Open("CONIN$")
	if err != nil {
		return nil, nil, err
	}
	output, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0)
	if err != nil {
		_ = input.Close()
		return nil, nil, err
	}
	return input, output, nil
}
