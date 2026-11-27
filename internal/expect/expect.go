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

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/credential"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/pkg/sshconfig"
)

func Load(host string, cmd *exec.Cmd, quiet bool, auth plugin.Authentication) (Expect, error) {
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
	cfg, err := config.Load(nil)
	if err != nil {
		return e, err
	}
	e.store = credential.Store(cfg.CredentialCommand)
	for _, entry := range cfg.Hosts {
		if entry.Host == "" && entry.HostRegex == "" && entry.HostnameRegex == "" {
			continue
		}
		if entry.Host != "" {
			match, err := path.Match(strings.ToLower(entry.Host), strings.ToLower(host))
			if err != nil {
				return e, fmt.Errorf("invalid Host %q: %w", entry.Host, err)
			}
			if !match {
				continue
			}
		}
		if entry.HostRegex != "" {
			match, err := regexp.MatchString(entry.HostRegex, host)
			if err != nil {
				return e, fmt.Errorf("invalid HostRegex %q: %w", entry.HostRegex, err)
			}
			if !match {
				continue
			}
		}
		if entry.HostnameRegex != "" {
			pattern, err := regexp.Compile(entry.HostnameRegex)
			if err != nil {
				return e, fmt.Errorf("invalid HostnameRegex %q: %w", entry.HostnameRegex, err)
			}
			if e.sshConfig == nil {
				resolved, err := sshconfig.Resolve(cmd)
				if err != nil {
					return e, fmt.Errorf("resolve OpenSSH configuration: %w", err)
				}
				e.sshConfig = &resolved
			}
			if e.sshConfig.Hostname == "" || !pattern.MatchString(e.sshConfig.Hostname) {
				continue
			}
		}
		var remote []plugin.CredentialRule
		for _, rule := range entry.Rules {
			local := rule.Kind == "password" || rule.Kind == "passphrase"
			if local && auth.Login == nil || !local && auth.Prompt == nil {
				continue
			}
			pattern := rule.Pattern
			if pattern == "" {
				pattern = cfg.PromptPatterns[rule.Kind]
			}
			if pattern == "" || rule.Credential == "" || rule.Limit < 0 {
				return e, fmt.Errorf("invalid Expect rule for %q", entry.Host)
			}
			re, err := regexp.Compile(pattern)
			if err != nil {
				return e, fmt.Errorf("Expect pattern: %w", err)
			}
			if re.MatchString("") {
				return e, errors.New("Expect patterns must not match empty input")
			}
			limit := rule.Limit
			if limit == 0 {
				limit = cfg.PromptLimit
			}
			compiled := plugin.CredentialRule{Pattern: re, Name: rule.Credential, Remaining: limit}
			if rule.Timeout != "" {
				timeout, err := time.ParseDuration(rule.Timeout)
				if err != nil || timeout <= 0 {
					return e, fmt.Errorf("invalid Expect Timeout %q: use a positive duration such as 30s", rule.Timeout)
				}
				compiled.Expires = time.Now().Add(timeout)
			}
			e.kinds = append(e.kinds, rule.Kind)
			if local {
				e.local = append(e.local, compiled)
			} else {
				remote = append(remote, compiled)
			}
		}
		if len(remote) != 0 {
			e.observe = auth.Prompt.Observe(quiet, remote, e.store.Get)
		}
		break
	}
	return e, nil
}

type Expect struct {
	kinds     []string
	local     []plugin.CredentialRule
	login     plugin.Login
	observe   func([]byte, func([]byte) error)
	quiet     bool
	store     credential.Store
	sshConfig *sshconfig.Config
}

func (e *Expect) HasRemoteRules() bool {
	return e.observe != nil
}

func (e *Expect) RequiresFreshConnection() bool {
	return len(e.kinds) > 0
}

func (e *Expect) ConfigureAskpass(cmd *exec.Cmd) (func(), error) {
	if e.RequiresFreshConnection() {
		if e.sshConfig == nil {
			resolved, err := sshconfig.Resolve(cmd)
			if err != nil {
				return nil, fmt.Errorf("resolve OpenSSH configuration: %w", err)
			}
			e.sshConfig = &resolved
		}
		if e.sshConfig.ControlPath != "" && e.sshConfig.ControlPath != "none" {
			return nil, errors.New("automatic credentials require a fresh SSH connection; disable ControlPath")
		}
		cmd.Args = slices.Concat(cmd.Args[:1], []string{"-o", "StrictHostKeyChecking=yes", "-o", "ControlPath=none"}, cmd.Args[1:])
	}
	if len(e.local) == 0 {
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
	if e.sshConfig == nil {
		resolved, err := sshconfig.Resolve(cmd)
		if err != nil {
			return Explanation{}, err
		}
		e.sshConfig = &resolved
	}
	result := Explanation{Hostname: e.sshConfig.Hostname, Rules: append([]string{}, e.kinds...)}
	if e.RequiresFreshConnection() {
		result.HostKeyPolicy = "strict"
		if e.sshConfig.ControlPath != "" && e.sshConfig.ControlPath != "none" {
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
	if e.sshConfig != nil {
		return e.sshConfig.RequestTTY == "force"
	}
	resolved, _ := sshconfig.Resolve(cmd)
	return resolved.RequestTTY == "force"
}

func (e *Expect) Feed(p []byte, send func([]byte) error) {
	if e.observe != nil {
		e.observe(p, send)
	}
}
