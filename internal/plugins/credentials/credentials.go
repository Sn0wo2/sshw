package credentials

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"time"

	"github.com/veynu/nodus"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/utils"

	"golang.org/x/term"
)

const service = "sshw"

var errKeyring = errors.New("keyring is unavailable in this build (configure CredentialCommand or enable sshw_keyring)")

func (p Store) Enable(ctx *nodus.Context) error {
	cfg, err := ctx.Require[config.Config]()
	if err != nil {
		return err
	}

	p.command = cfg.CredentialCommand
	_, err = ctx.Provide(p)

	return err
}

type Store struct {
	command []string
}

func (s Store) Source() string {
	if len(s.command) != 0 {
		return "external command"
	}

	if keyringBackend == nil {
		return "unavailable"
	}

	return "keyring"
}

func (s Store) Set(ctx *nodus.Context, name string) error {
	quiet := ctx.LookupOr(config.Quiet, false)

	if name == "" {
		return errors.New("credential name cannot be empty")
	}

	if len(s.command) == 0 && keyringBackend == nil {
		return errKeyring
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

	_, err = s.run(ctx, "set", name, secret)

	return err
}

func (s Store) Delete(ctx *nodus.Context, name string) error {
	if name == "" {
		return errors.New("credential name cannot be empty")
	}

	_, err := s.run(ctx, "delete", name, nil)

	return err
}

func (s Store) Get(ctx *nodus.Context, name string) ([]byte, error) {
	secret, err := s.run(ctx, "get", name, nil)
	if err == nil && !utils.SingleLine(secret) {
		err = errors.New("credential must be a nonempty single line")
	}

	if err != nil {
		clear(secret)

		return nil, err
	}

	return secret, nil
}

func (s Store) run(parent *nodus.Context, operation, name string, secret []byte) ([]byte, error) {
	if len(s.command) == 0 {
		if keyringBackend == nil {
			return nil, errKeyring
		}

		return keyringBackend(operation, name, secret)
	}

	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, s.command[0], slices.Concat(s.command[1:], []string{operation, service, name})...) //nolint:gosec // G204: runs the configured CredentialCommand.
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

type CredentialRule struct {
	Pattern     *regexp.Regexp
	LoginPrompt string
	Name        string
	Remaining   int
	Expires     time.Time
	Manual      bool
}

func (r CredentialRule) Active() bool {
	return r.Remaining > 0 && (r.Expires.IsZero() || time.Now().Before(r.Expires))
}

type RuleConfig struct {
	Mode, Pattern, Credential string
	Limit                     int
	Timeout                   string
}

func (r RuleConfig) Compile(defaultLimit int) (CredentialRule, error) {
	manual := r.Mode == "" || r.Mode == "manual"
	if !manual && r.Mode != "auto" {
		return CredentialRule{}, fmt.Errorf("invalid Mode %q: use manual or auto", r.Mode)
	}

	if r.Pattern == "" || r.Limit < 0 || !manual && r.Credential == "" {
		return CredentialRule{}, errors.New("rules require a Pattern, auto rules require a Credential, and Limit cannot be negative")
	}

	pattern, err := regexp.Compile(r.Pattern)
	if err != nil {
		return CredentialRule{}, err
	}

	if pattern.MatchString("") {
		return CredentialRule{}, errors.New("rule Pattern must not match empty input")
	}

	rule := CredentialRule{Pattern: pattern, Name: r.Credential, Remaining: cmp.Or(r.Limit, defaultLimit), Manual: manual}
	if r.Timeout != "" {
		timeout, err := utils.PositiveDuration("Timeout", r.Timeout)
		if err != nil {
			return CredentialRule{}, err
		}

		rule.Expires = time.Now().Add(timeout)
	}

	return rule, nil
}

func Rules[R interface {
	Compile(defaultLimit int) (T, error)
}, T any](ctx *nodus.Context, id string) ([]T, error) {
	settings := struct {
		DefaultLimit int
		Rules        []R
	}{DefaultLimit: 1}

	var local struct{ Rules []R }
	if enabled, err := config.Decode(ctx, id, &settings, &local); !enabled || err != nil {
		return nil, err
	}

	if settings.DefaultLimit < 1 {
		return nil, errors.New("DefaultLimit must be positive")
	}

	rules := make([]T, 0, len(settings.Rules)+len(local.Rules))
	for _, group := range [...][]R{settings.Rules, local.Rules} {
		for _, rule := range group {
			compiled, err := rule.Compile(settings.DefaultLimit)
			if err != nil {
				return nil, err
			}

			rules = append(rules, compiled)
		}
	}

	return rules, nil
}
