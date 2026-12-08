package expect

import (
	"fmt"
	"os/exec"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/credential"
	"github.com/Sn0wo2/sshw/internal/plugin"
)

type Expect struct {
	host      string
	kinds     []string
	login     plugin.Login
	local     []plugin.CredentialRule
	prompt    plugin.PromptSession
	store     credential.Store
	quiet     bool
	hasSecret bool
	autoLogin bool
}

type Explanation struct {
	Hostname         string   `json:"hostname"`
	Rules            []string `json:"rules"`
	CredentialSource string   `json:"credential_source,omitempty"`
	HostKeyPolicy    string   `json:"host_key_policy,omitempty"`
}

func Load(host string, quiet bool, auth plugin.Authentication, cfg config.Config) (*Expect, error) {
	e := &Expect{host: host, login: auth.Login, store: credential.Store(cfg.CredentialCommand), quiet: quiet}
	if host == "" {
		return e, nil
	}

	entry, err := cfg.MatchHost(host)
	if err != nil {
		return nil, err
	}

	if auth.Login != nil {
		if e.local, err = auth.Login.Rules(cfg.Plugin("login"), cfg.HostPlugin(entry, "login")); err != nil {
			return nil, fmt.Errorf("login: %w", err)
		}

		for _, rule := range e.local {
			if rule.Manual {
				e.kinds = append(e.kinds, "login:manual")
			} else {
				e.kinds = append(e.kinds, "login:auto")
				e.hasSecret, e.autoLogin = true, true
			}
		}
	}

	if auth.Prompt != nil {
		rules, err := auth.Prompt.Rules(cfg.Plugin("prompt"), cfg.HostPlugin(entry, "prompt"))
		if err != nil {
			return nil, fmt.Errorf("prompt: %w", err)
		}

		for _, rule := range rules {
			if rule.Manual {
				e.kinds = append(e.kinds, "prompt:manual")
			} else {
				e.kinds = append(e.kinds, "prompt:auto")
			}

			e.hasSecret = e.hasSecret || rule.Name != ""
		}

		if len(rules) != 0 {
			e.prompt = auth.Prompt.Bind(quiet, rules, e.store.Get)
		}
	}

	return e, nil
}

func (e *Expect) HasRemoteRules() bool { return e.prompt != nil }

func (e *Expect) DisableLogin() {
	e.local, e.autoLogin = nil, false
}

func (e *Expect) CollectLogin(prompt string, scoped *Expect) {
	if e == scoped {
		for i := range e.local {
			e.local[i].LoginPrompt = prompt
		}

		return
	}

	for _, rule := range scoped.local {
		rule.LoginPrompt = prompt
		e.local = append(e.local, rule)
	}

	e.autoLogin = e.autoLogin || scoped.autoLogin
}

func (e *Expect) ConfigureAskpass(cmd *exec.Cmd) (func(), error) {
	if !e.autoLogin {
		return func() {}, nil
	}

	return e.login.Configure(cmd, e.quiet, e.local, e.store.Get)
}

func (e *Expect) Explain() Explanation {
	result := Explanation{Hostname: e.host, Rules: append([]string{}, e.kinds...)}
	if e.hasSecret {
		result.HostKeyPolicy = "openssh"

		result.CredentialSource = "keyring"
		if len(e.store) > 0 {
			result.CredentialSource = "external command"
		}
	}

	return result
}

func (e *Expect) Feed(p []byte, send func([]byte) error, hint func(string) bool) {
	if e.prompt != nil {
		e.prompt.Feed(p, send, hint)
	}
}

func (e *Expect) Input(p []byte, send func([]byte) error) error {
	if e.prompt != nil {
		return e.prompt.Input(p, send)
	}

	return send(p)
}
