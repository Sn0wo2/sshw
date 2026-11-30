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

	"github.com/Sn0wo2/sshw/internal/utils"

	"github.com/zalando/go-keyring"
	"golang.org/x/term"
)

const service = "sshw"

type Store []string

func (s Store) Set(name string, quiet bool) error {
	if name == "" {
		return errors.New("credential name cannot be empty")
	}

	if !quiet {
		_, _ = fmt.Fprint(os.Stderr, "Credential: ")
	}

	secret, err := term.ReadPassword(int(os.Stdin.Fd()))
	if !quiet {
		_, _ = fmt.Fprintln(os.Stderr)
	}

	if err != nil {
		return err
	}

	defer clear(secret)

	if !utils.SingleLine(secret) {
		return errors.New("credential must be a nonempty single line")
	}

	if len(s) == 0 {
		return keyring.Set(service, name, string(secret))
	}

	_, err = s.run("set", name, secret)

	return err
}

func (s Store) Delete(name string) error {
	if name == "" {
		return errors.New("credential name cannot be empty")
	}

	if len(s) != 0 {
		_, err := s.run("delete", name, nil)

		return err
	}

	if err := keyring.Delete(service, name); !errors.Is(err, keyring.ErrNotFound) {
		return err
	}

	return nil
}

func (s Store) Get(name string) ([]byte, error) {
	var (
		secret []byte
		err    error
	)

	if len(s) == 0 {
		var value string

		value, err = keyring.Get(service, name)
		secret = []byte(value)
	} else {
		secret, err = s.run("get", name, nil)
	}

	if err == nil && !utils.SingleLine(secret) {
		err = errors.New("credential must be a nonempty single line")
	}

	if err != nil {
		clear(secret)

		return nil, err
	}

	return secret, nil
}

func (s Store) run(operation, name string, secret []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, s[0], slices.Concat(s[1:], []string{operation, service, name})...) //nolint:gosec // G204: runs the configured CredentialCommand.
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
