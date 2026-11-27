package login

import (
	"os/exec"

	"github.com/Sn0wo2/sshw/internal/askpass"
	"github.com/Sn0wo2/sshw/pkg/plugin"
)

type Login struct{}

func Definition() plugin.Definition {
	return plugin.Definition{
		Metadata: plugin.Metadata{ID: "login", Description: "Fill OpenSSH password and passphrase prompts", DefaultOn: true},
		New:      func() any { return Login{} },
	}
}

func (Login) Configure(cmd *exec.Cmd, quiet bool, rules []plugin.CredentialRule, get plugin.SecretLookup) (func(), error) {
	return askpass.Configure(cmd, quiet, func(prompt string) ([]byte, error) {
		for i := range rules {
			rule := &rules[i]
			if rule.Active() && rule.Pattern.MatchString(prompt) {
				rule.Remaining--
				return get(rule.Name)
			}
		}
		return nil, nil
	})
}
