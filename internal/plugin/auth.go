package plugin

import (
	"cmp"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"time"
)

type Authentication struct {
	Login  Login
	Prompt Prompt
}

type Login interface {
	Rules(global, host Config) ([]CredentialRule, error)
	Configure(cmd *exec.Cmd, quiet bool, rules []CredentialRule, get func(string) ([]byte, error)) (func(), error)
}

type Prompt interface {
	Rules(global, host Config) ([]CredentialRule, error)
	Bind(quiet bool, rules []CredentialRule, get func(string) ([]byte, error)) PromptSession
}

type PromptSession interface {
	Feed(p []byte, send func([]byte) error, hint func(string) bool)
	Input(p []byte, send func([]byte) error) error
}

type CredentialRule struct {
	Pattern     *regexp.Regexp
	LoginPrompt string
	Name        string
	Remaining   int
	Expires     time.Time
	Manual      bool
	Hint        string
	Triggers    []string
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
		timeout, err := PositiveDuration("Timeout", r.Timeout)
		if err != nil {
			return CredentialRule{}, err
		}

		rule.Expires = time.Now().Add(timeout)
	}

	return rule, nil
}

func Rules[R interface {
	Compile(defaultLimit int) (CredentialRule, error)
}](global, host Config,
) ([]CredentialRule, error) {
	settings := struct {
		DefaultLimit int
		Rules        []R
	}{DefaultLimit: 1}

	var local struct{ Rules []R }
	if enabled, err := DecodeScoped(global, host, &settings, &local); !enabled || err != nil {
		return nil, err
	}

	if settings.DefaultLimit < 1 {
		return nil, errors.New("DefaultLimit must be positive")
	}

	rules := make([]CredentialRule, 0, len(settings.Rules)+len(local.Rules))
	for _, rule := range slices.Concat(settings.Rules, local.Rules) {
		compiled, err := rule.Compile(settings.DefaultLimit)
		if err != nil {
			return nil, err
		}

		rules = append(rules, compiled)
	}

	return rules, nil
}
