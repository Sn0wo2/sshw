//go:build sshw_minimal && !sshw_keyring

package credentials

var keyringBackend func(operation, name string, secret []byte) ([]byte, error)
