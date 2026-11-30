package prompt

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/Sn0wo2/caelum"
	"github.com/Sn0wo2/sshw/internal/plugin"
	"github.com/Sn0wo2/sshw/internal/utils"
)

const bufferLimit = 8192

type ruleConfig struct {
	plugin.RuleConfig

	Hint     string
	Triggers []string
}

func (r ruleConfig) Compile(defaultLimit int) (plugin.CredentialRule, error) {
	compiled, err := r.RuleConfig.Compile(defaultLimit)
	if err != nil {
		return compiled, err
	}

	if !utf8.ValidString(r.Hint) || strings.ContainsFunc(r.Hint, unicode.IsControl) {
		return compiled, errors.New("rule Hint must be a single line without terminal controls")
	}

	compiled.Hint, compiled.Triggers = r.Hint, r.Triggers

	return compiled, nil
}

type prompt struct{}

func Definition() plugin.Definition {
	return plugin.Definition{
		Metadata: plugin.Metadata{ID: "prompt", Description: "Respond to user-defined remote prompts", DefaultOn: true},
		New:      func() any { return prompt{} },
	}
}

func (prompt) Rules(global, host plugin.Config) ([]plugin.CredentialRule, error) {
	return plugin.Rules[ruleConfig](global, host)
}

func (prompt) Bind(quiet bool, rules []plugin.CredentialRule, get func(string) ([]byte, error)) plugin.PromptSession {
	return &session{quiet: quiet, rules: rules, get: get}
}

type session struct {
	mu      sync.Mutex
	quiet   bool
	rules   []plugin.CredentialRule
	get     func(string) ([]byte, error)
	buffer  []byte
	pending *plugin.CredentialRule
}

func (s *session) Feed(p []byte, send func([]byte) error, hint func(string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pending = nil
	s.buffer = append(s.buffer, p...)

	for {
		var (
			match []int
			rule  *plugin.CredentialRule
		)

		for i := range s.rules {
			candidate := &s.rules[i]
			if !candidate.Active() {
				continue
			}

			if loc := candidate.Pattern.FindIndex(s.buffer); loc != nil && loc[0] != loc[1] && (match == nil || loc[0] < match[0]) {
				match, rule = loc, candidate
			}
		}

		if rule == nil {
			break
		}

		s.buffer = s.buffer[match[1]:]

		switch {
		case !rule.Manual:
			rule.Remaining--

			if s.submit(rule.Name, send) && hint != nil && rule.Hint != "" {
				hint(rule.Hint)
			}
		case len(s.buffer) == 0 && hint != nil && (rule.Hint == "" || hint(rule.Hint)) && rule.Name != "" && len(rule.Triggers) != 0:
			s.pending = rule
		}
	}

	if len(s.buffer) > bufferLimit {
		s.buffer = s.buffer[len(s.buffer)-bufferLimit:]
	}
}

func (s *session) Input(p []byte, send func([]byte) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(p) == 0 {
		return nil
	}

	pending := s.pending
	s.pending = nil

	if pending != nil && pending.Active() && slices.Contains(pending.Triggers, string(p)) {
		pending.Remaining--
		s.submit(pending.Name, send)

		return nil
	}

	return send(p)
}

func (s *session) submit(name string, send func([]byte) error) bool {
	secret, err := s.get(name)
	defer clear(secret)

	if err == nil && utils.SingleLine(secret) {
		line := slices.Concat(secret, []byte{'\r'})
		defer clear(line)

		if send(line) == nil {
			return true
		}
	}

	if !s.quiet {
		_ = caelum.Warn("Could not send the credential for the remote prompt")
	}

	return false
}
