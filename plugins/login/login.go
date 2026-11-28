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
			if (rule.Manual || rule.Active()) && rule.Pattern.MatchString(prompt) {
				if rule.Manual {
					return nil, nil
				}
				rule.Remaining--
				secret, err := get(rule.Name)
				if err == nil && len(secret) == 0 {
					return nil, nil
				}
				return secret, err
			}
		}
		return nil, nil
	})
}
