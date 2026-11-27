package credential

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"time"

	"github.com/Sn0wo2/sshw/internal/config"

	"github.com/zalando/go-keyring"
	"golang.org/x/term"
)

type Store []string

func Command(operation, name string, quiet bool) error {
	if name == "" {
		return errors.New("credential name cannot be empty")
	}
	cfg, err := config.Load(nil)
	if err != nil {
		return err
	}
	store := Store(cfg.CredentialCommand)
	if operation == "delete" {
		if len(store) == 0 {
			err := keyring.Delete("sshw", name)
			if errors.Is(err, keyring.ErrNotFound) {
				return nil
			}
			return err
		}
		_, err := store.run("delete", name, nil)
		return err
	}
	if !quiet {
		fmt.Fprint(os.Stderr, "Credential: ")
	}
	secret, err := term.ReadPassword(int(os.Stdin.Fd()))
	if !quiet {
		fmt.Fprintln(os.Stderr)
	}
	if err != nil {
		return err
	}
	defer clear(secret)
	if len(secret) == 0 || bytes.ContainsAny(secret, "\x00\r\n") {
		return errors.New("credential must be a nonempty single line")
	}
	if len(store) == 0 {
		return keyring.Set("sshw", name, string(secret))
	}
	_, err = store.run("set", name, secret)
	return err
}

func (s Store) Get(account string) ([]byte, error) {
	var secret []byte
	var err error
	if len(s) == 0 {
		var value string
		value, err = keyring.Get("sshw", account)
		secret = []byte(value)
	} else {
		secret, err = s.run("get", account, nil)
	}
	if err == nil && (len(secret) == 0 || bytes.ContainsAny(secret, "\x00\r\n")) {
		err = errors.New("credential must be a nonempty single line")
	}
	if err != nil {
		clear(secret)
		return nil, err
	}
	return secret, nil
}

func (s Store) run(operation, account string, secret []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	args := slices.Concat(s[1:], []string{operation, "sshw", account})
	cmd := exec.CommandContext(ctx, s[0], args...)
	cmd.Stdin = bytes.NewReader(secret)
	cmd.WaitDelay = time.Second
	var output bytes.Buffer
	if operation == "get" {
		cmd.Stdout = &output
	}
	if err := cmd.Run(); err != nil {
		clear(output.Bytes())
		return nil, fmt.Errorf("credential backend %s: %w", operation, err)
	}
	return output.Bytes(), nil
}
