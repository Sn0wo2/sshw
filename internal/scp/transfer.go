//go:build !sshw_minimal || sshw_scp

package scp

import (
	"fmt"
	"strconv"
)

func count(name, value string, minimum int) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil || n < minimum {
		return 0, fmt.Errorf("%s needs an integer of at least %d, got %q", name, minimum, value)
	}

	return n, nil
}
