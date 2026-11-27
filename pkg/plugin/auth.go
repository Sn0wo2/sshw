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

type Authentication struct {
	Login  Login
	Prompt Prompt
}
