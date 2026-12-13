package plugin

import (
	"cmp"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"time"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/utils"
)

type Authentication struct {
	Credentials CredentialLookup
	Login       Login
	Prompt      Prompt
}

type CredentialLookup interface {
	Get(name string) ([]byte, error)
	Source() string
}

type Login interface {
	Rules(global, host config.PluginConfig) ([]CredentialRule, error)
	Configure(cmd *exec.Cmd, quiet bool, rules []CredentialRule, get func(string) ([]byte, error)) (func(), error)
}

type Prompt interface {
	Open(global, host config.PluginConfig, quiet bool, get func(string) ([]byte, error)) (session PromptSession, kinds []string, hasSecret bool, err error)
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
}

type HostAuthentication struct {
	Prompt      PromptSession
	explanation Explanation
	login       Login
	local       []CredentialRule
	get         func(string) ([]byte, error)
	quiet       bool
}

type Explanation struct {
	Hostname         string   `json:"hostname"`
	Rules            []string `json:"rules"`
	CredentialSource string   `json:"credential_source,omitempty"`
	HostKeyPolicy    string   `json:"host_key_policy,omitempty"`
}

func (auth Authentication) ForHost(host string, quiet bool, cfg config.Config) (*HostAuthentication, error) {
	a := &HostAuthentication{explanation: Explanation{Hostname: host}, login: auth.Login, quiet: quiet}
	if host == "" {
		return a, nil
	}

	var source string
	if auth.Credentials != nil {
		a.get, source = auth.Credentials.Get, auth.Credentials.Source()
	} else {
		a.get = func(string) ([]byte, error) {
			return nil, errors.New(`plugin "credential" is disabled`)
		}
	}

	entry, err := cfg.MatchHost(host)
	if err != nil {
		return nil, err
	}

	var hasSecret bool

	if auth.Login != nil {
		if a.local, err = auth.Login.Rules(cfg.Plugin("login"), cfg.HostPlugin(entry, "login")); err != nil {
			return nil, fmt.Errorf("login: %w", err)
		}

		for _, rule := range a.local {
			if rule.Manual {
				a.explanation.Rules = append(a.explanation.Rules, "login:manual")
			} else {
				a.explanation.Rules = append(a.explanation.Rules, "login:auto")
				hasSecret = true
			}
		}
	}

	if auth.Prompt != nil {
		session, kinds, promptHasSecret, err := auth.Prompt.Open(cfg.Plugin("prompt"), cfg.HostPlugin(entry, "prompt"), quiet, a.get)
		if err != nil {
			return nil, fmt.Errorf("prompt: %w", err)
		}

		a.Prompt = session
		a.explanation.Rules = append(a.explanation.Rules, kinds...)
		hasSecret = hasSecret || promptHasSecret
	}

	if hasSecret {
		a.explanation.HostKeyPolicy = "openssh"
		a.explanation.CredentialSource = source
	}

	return a, nil
}

func (a *HostAuthentication) DisableLogin() {
	a.local = nil
}

func (a *HostAuthentication) CollectLogin(prompt string, scoped *HostAuthentication) {
	if a == scoped {
		for i := range a.local {
			a.local[i].LoginPrompt = prompt
		}

		return
	}

	for _, rule := range scoped.local {
		rule.LoginPrompt = prompt
		a.local = append(a.local, rule)
	}
}

func (a *HostAuthentication) ConfigureAskpass(cmd *exec.Cmd) (func(), error) {
	for _, rule := range a.local {
		if !rule.Manual {
			return a.login.Configure(cmd, a.quiet, a.local, a.get)
		}
	}

	return func() {}, nil
}

func (a *HostAuthentication) Explain() Explanation {
	result := a.explanation
	result.Rules = append([]string{}, result.Rules...)

	return result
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
		timeout, err := (utils.Duration{}).Positive("Timeout", r.Timeout)
		if err != nil {
			return CredentialRule{}, err
		}

		rule.Expires = time.Now().Add(timeout)
	}

	return rule, nil
}

func Rules[R interface {
	Compile(defaultLimit int) (T, error)
}, T any](global, host config.PluginConfig,
) ([]T, error) {
	settings := struct {
		DefaultLimit int
		Rules        []R
	}{DefaultLimit: 1}

	var local struct{ Rules []R }
	if enabled, err := config.DecodeScopedPlugin(global, host, &settings, &local); !enabled || err != nil {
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
