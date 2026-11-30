package login

import (
	"os/exec"

	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/plugins/login/askpass"
)

type login struct{}

func Definition() plugin.Definition {
	return plugin.Definition{
		Metadata: plugin.Metadata{ID: "login", Description: "Fill OpenSSH password and passphrase prompts", DefaultOn: true},
		New:      func() any { return login{} },
	}
}

func (login) Rules(global, host plugin.Config) ([]plugin.CredentialRule, error) {
	return plugin.Rules[plugin.RuleConfig](global, host)
}

func (login) Configure(cmd *exec.Cmd, quiet bool, rules []plugin.CredentialRule, get func(string) ([]byte, error)) (func(), error) {
	return askpass.Configure(cmd, quiet, func(prompt string) ([]byte, error) {
		for i := range rules {
			rule := &rules[i]
			if !rule.Manual && !rule.Active() || !rule.Pattern.MatchString(prompt) {
				continue
			}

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

		return nil, nil
	})
}
