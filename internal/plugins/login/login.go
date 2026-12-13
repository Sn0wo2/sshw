package login

import (
	"fmt"
	"os/exec"
	"strings"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/plugins/login/askpass"
	"github.com/Sn0wo2/sshw/internal/utils"
)

type login struct{}

func Definition() plugin.Definition {
	return plugin.Definition{
		Metadata: plugin.Metadata{ID: "login", Description: "Fill OpenSSH password and passphrase prompts", DefaultOn: true},
		New:      func() *plugin.Capabilities { return &plugin.Capabilities{Login: login{}} },
	}
}

func (login) Rules(global, host config.PluginConfig) ([]plugin.CredentialRule, error) {
	return plugin.Rules[plugin.RuleConfig](global, host)
}

func (login) Configure(cmd *exec.Cmd, quiet bool, rules []plugin.CredentialRule, get func(string) ([]byte, error)) (func(), error) {
	return askpass.Configure(cmd, quiet, func(prompt string) ([]byte, error) {
		for i := range rules {
			rule := &rules[i]
			if rule.LoginPrompt != "" && strings.TrimSpace(prompt) != rule.LoginPrompt ||
				!rule.Manual && !rule.Active() || !rule.Pattern.MatchString(prompt) {
				continue
			}

			if rule.Manual {
				return nil, nil
			}

			secret, err := get(rule.Name)
			if err != nil {
				clear(secret)

				return nil, fmt.Errorf("credential %q: %w", rule.Name, err)
			}

			if !utils.SingleLine(secret) {
				clear(secret)

				return nil, fmt.Errorf("credential %q must be a nonempty single line", rule.Name)
			}

			rule.Remaining--

			return secret, nil
		}

		return nil, nil
	})
}
