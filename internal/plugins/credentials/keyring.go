//go:build !sshw_minimal || sshw_keyring

package credentials

import (
	"errors"

	"github.com/zalando/go-keyring"
)

var keyringBackend = func(operation, name string, secret []byte) ([]byte, error) {
	switch operation {
	case "set":
		return nil, keyring.Set(service, name, string(secret))
	case "delete":
		err := keyring.Delete(service, name)
		if errors.Is(err, keyring.ErrNotFound) {
			err = nil
		}

		return nil, err
	default:
		value, err := keyring.Get(service, name)

		return []byte(value), err
	}
}
