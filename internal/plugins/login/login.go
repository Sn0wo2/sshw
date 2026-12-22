package login

import (
	"fmt"
	"os/exec"
	"strings"

	"github.com/veynu/nodus"

	"github.com/Sn0wo2/sshw/internal/plugins/credentials"
	"github.com/Sn0wo2/sshw/internal/plugins/login/askpass"
)

func (p *Login) Enable(ctx *nodus.Context) error {
	_, err := ctx.Provide(p)

	return err
}

type Login struct{}

func (*Login) Configure(ctx *nodus.Context, cmd *exec.Cmd, rules []credentials.CredentialRule) (func(), error) {
	return askpass.Configure(ctx, cmd, func(ctx *nodus.Context, prompt string) ([]byte, error) {
		for i := range rules {
			rule := &rules[i]
			if rule.LoginPrompt != "" && strings.TrimSpace(prompt) != rule.LoginPrompt ||
				!rule.Manual && !rule.Active() || !rule.Pattern.MatchString(prompt) {
				continue
			}

			if rule.Manual {
				return nil, nil
			}

			store, ok := ctx.Get[credentials.Store]()
			if !ok {
				return nil, fmt.Errorf("credential %q: plugin \"credential\" is disabled", rule.Name)
			}

			secret, err := store.Get(ctx, rule.Name)
			if err != nil {
				clear(secret)

				return nil, fmt.Errorf("credential %q: %w", rule.Name, err)
			}

			rule.Remaining--

			return secret, nil
		}

		return nil, nil
	})
}
