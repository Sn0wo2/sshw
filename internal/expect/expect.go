package expect

import (
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/credential"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/pkg/sshconfig"
)

func Load(host string, cmd *exec.Cmd, quiet bool, auth plugin.Authentication, cfg config.Config) (Expect, error) {
	e := Expect{quiet: quiet, login: auth.Login}
	if host == "" {
		return e, nil
	}
	if strings.HasPrefix(host, "ssh://") {
		uri, err := url.Parse(host)
		if err != nil {
			return e, nil
		}
		host = uri.Hostname()
	}
	e.store = credential.Store(cfg.CredentialCommand)
	for _, entry := range cfg.Hosts {
		if entry.Host == "" && entry.HostRegex == "" && entry.HostnameRegex == "" {
			continue
		}
		match, err := e.matches(entry, host, cmd)
		if err != nil {
			return e, err
		}
		if !match {
			continue
		}
		err = e.apply(entry, quiet, auth, cfg)
		return e, err
	}
	return e, nil
}

func (e *Expect) matches(entry config.Host, host string, cmd *exec.Cmd) (bool, error) {
	if entry.Host != "" {
		match, err := path.Match(strings.ToLower(entry.Host), strings.ToLower(host))
		if err != nil {
			return false, fmt.Errorf("invalid Host %q: %w", entry.Host, err)
		}
		if !match {
			return false, nil
		}
	}
	if entry.HostRegex != "" {
		match, err := regexp.MatchString(entry.HostRegex, host)
		if err != nil {
			return false, fmt.Errorf("invalid HostRegex %q: %w", entry.HostRegex, err)
		}
		if !match {
			return false, nil
		}
	}
	if entry.HostnameRegex != "" {
		pattern, err := regexp.Compile(entry.HostnameRegex)
		if err != nil {
			return false, fmt.Errorf("invalid HostnameRegex %q: %w", entry.HostnameRegex, err)
		}
		resolved, err := e.resolve(cmd)
		if err != nil {
			return false, fmt.Errorf("resolve OpenSSH configuration: %w", err)
		}
		return resolved.Hostname != "" && pattern.MatchString(resolved.Hostname), nil
	}
	return true, nil
}

func (e *Expect) apply(entry config.Host, quiet bool, auth plugin.Authentication, cfg config.Config) error {
	var remote []plugin.CredentialRule
	get := e.store.Get
	if auth.Login != nil {
		for _, rule := range entry.Login {
			if rule.Mode == "" || rule.Mode == "manual" {
				e.kinds = append(e.kinds, "login:manual")
			} else {
				e.kinds = append(e.kinds, "login:"+rule.Mode)
				e.fresh = true
				e.autoLogin = true
			}
			compiled, err := compile(rule, cfg.PromptLimit)
			if err != nil {
				return fmt.Errorf("Login: %w", err)
			}
			e.local = append(e.local, compiled)
		}
	}
	if auth.Prompt != nil {
		binding, interactive := auth.Prompt.(plugin.InteractivePrompt)
		for _, rule := range entry.Prompts {
			compiled, err := compile(rule.Login, cfg.PromptLimit)
			if err != nil {
				return fmt.Errorf("Prompts: %w", err)
			}
			if !utf8.ValidString(rule.Hint) || strings.ContainsFunc(rule.Hint, unicode.IsControl) {
				return errors.New("Prompts Hint must be a single line without terminal controls")
			}
			if compiled.Manual && !interactive {
				continue
			}
			compiled.Hint, compiled.Triggers = rule.Hint, rule.Triggers
			if compiled.Manual {
				e.kinds = append(e.kinds, "prompt:manual")
			} else {
				e.kinds = append(e.kinds, "prompt:auto")
			}
			e.fresh = e.fresh || compiled.Name != ""
			remote = append(remote, compiled)
		}
		if len(remote) != 0 {
			if interactive {
				e.prompt = binding.Bind(quiet, remote, get)
			} else {
				e.observe = auth.Prompt.Observe(quiet, remote, get)
			}
		}
	}
	return nil
}

func compile(rule config.Login, defaultLimit int) (plugin.CredentialRule, error) {
	manual := rule.Mode == "" || rule.Mode == "manual"
	if !manual && rule.Mode != "auto" {
		return plugin.CredentialRule{}, fmt.Errorf("invalid Mode %q: use manual or auto", rule.Mode)
	}
	if rule.Pattern == "" || rule.Limit < 0 || rule.Credential == "" && (!manual || rule.Legacy()) {
		return plugin.CredentialRule{}, errors.New("Pattern is required, auto and legacy rules require Credential, and Limit cannot be negative")
	}
	pattern, err := regexp.Compile(rule.Pattern)
	if err != nil {
		return plugin.CredentialRule{}, err
	}
	if pattern.MatchString("") {
		return plugin.CredentialRule{}, errors.New("Pattern must not match empty input")
	}
	if rule.Limit == 0 {
		rule.Limit = defaultLimit
	}
	compiled := plugin.CredentialRule{Pattern: pattern, Name: rule.Credential, Remaining: rule.Limit, Manual: manual}
	if rule.Timeout != "" {
		timeout, err := time.ParseDuration(rule.Timeout)
		if err != nil || timeout <= 0 {
			return plugin.CredentialRule{}, fmt.Errorf("invalid Timeout %q: use a positive duration such as 30s", rule.Timeout)
		}
		compiled.Expires = time.Now().Add(timeout)
	}
	return compiled, nil
}

type Expect struct {
	kinds     []string
	local     []plugin.CredentialRule
	login     plugin.Login
	observe   func([]byte, func([]byte) error)
	prompt    plugin.PromptSession
	fresh     bool
	autoLogin bool
	quiet     bool
	store     credential.Store
	sshConfig *sshconfig.Config
}

func (e *Expect) HasRemoteRules() bool {
	return e.prompt != nil || e.observe != nil
}

func (e *Expect) RequiresFreshConnection() bool {
	return e.fresh
}

func (e *Expect) ConfigureAskpass(cmd *exec.Cmd) (func(), error) {
	if e.RequiresFreshConnection() {
		config, err := e.resolve(cmd)
		if err != nil {
			return nil, fmt.Errorf("resolve OpenSSH configuration: %w", err)
		}
		if config.ControlPath != "" && config.ControlPath != "none" {
			return nil, errors.New("automatic credentials require a fresh SSH connection; disable ControlPath")
		}
		cmd.Args = slices.Concat(cmd.Args[:1], []string{"-o", "StrictHostKeyChecking=yes", "-o", "ControlPath=none"}, cmd.Args[1:])
	}
	if !e.autoLogin {
		return func() {}, nil
	}
	return e.login.Configure(cmd, e.quiet, e.local, e.store.Get)
}

type Explanation struct {
	Hostname         string   `json:"hostname"`
	Rules            []string `json:"rules"`
	CredentialSource string   `json:"credential_source,omitempty"`
	HostKeyPolicy    string   `json:"host_key_policy,omitempty"`
	BlockedReason    string   `json:"blocked_reason,omitempty"`
}

func (e *Expect) Explain(cmd *exec.Cmd) (Explanation, error) {
	config, err := e.resolve(cmd)
	if err != nil {
		return Explanation{}, err
	}
	rules := make([]string, len(e.kinds))
	copy(rules, e.kinds)
	result := Explanation{Hostname: config.Hostname, Rules: rules}
	if e.RequiresFreshConnection() {
		result.HostKeyPolicy = "strict"
		if config.ControlPath != "" && config.ControlPath != "none" {
			result.BlockedReason = "automatic credentials require a fresh SSH connection; disable ControlPath"
		}
		result.CredentialSource = "keyring"
		if len(e.store) > 0 {
			result.CredentialSource = "external command"
		}
	}
	return result, nil
}

func (e *Expect) ForceTTY(cmd *exec.Cmd) bool {
	config, _ := e.resolve(cmd)
	return config != nil && config.RequestTTY == "force"
}

func (e *Expect) Feed(p []byte, send func([]byte) error, hint func(string) bool) {
	if e.prompt != nil {
		e.prompt.Feed(p, send, hint)
	} else if e.observe != nil {
		e.observe(p, send)
	}
}

func (e *Expect) Input(p []byte, send func([]byte) error) error {
	if e.prompt != nil {
		return e.prompt.Input(p, send)
	}
	return send(p)
}

func (e *Expect) resolve(cmd *exec.Cmd) (*sshconfig.Config, error) {
	if e.sshConfig != nil {
		return e.sshConfig, nil
	}
	resolved, err := sshconfig.Resolve(cmd)
	if err != nil {
		return nil, err
	}
	e.sshConfig = &resolved
	return e.sshConfig, nil
}
