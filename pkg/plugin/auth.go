package plugin

import (
	"os/exec"
	"regexp"
	"time"
)

type CredentialRule struct {
	Pattern   *regexp.Regexp
	Name      string
	Remaining int
	Expires   time.Time
	Manual    bool
	Hint      string
	Triggers  []string
}

func (r CredentialRule) Active() bool {
	return r.Remaining > 0 && (r.Expires.IsZero() || time.Now().Before(r.Expires))
}

type SecretLookup func(string) ([]byte, error)

type Login interface {
	Configure(*exec.Cmd, bool, []CredentialRule, SecretLookup) (func(), error)
}

type Prompt interface {
	Observe(bool, []CredentialRule, SecretLookup) func([]byte, func([]byte) error)
}

type InteractivePrompt interface {
	Prompt
	Bind(bool, []CredentialRule, SecretLookup) PromptSession
}

type PromptSession interface {
	Feed([]byte, func([]byte) error, func(string) bool)
	Input([]byte, func([]byte) error) error
}

type Authentication struct {
	Login  Login
	Prompt Prompt
}
