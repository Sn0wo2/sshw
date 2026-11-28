package prompt

import (
	"slices"
	"sync"

	"github.com/Sn0wo2/sshw/internal/logging"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/pkg/utils"
)

type Prompt struct{}

func Definition() plugin.Definition {
	return plugin.Definition{
		Metadata: plugin.Metadata{ID: "prompt", Description: "Respond to user-defined remote prompts", DefaultOn: true},
		New:      func() any { return Prompt{} },
	}
}

func (Prompt) Observe(quiet bool, rules []plugin.CredentialRule, get plugin.SecretLookup) func([]byte, func([]byte) error) {
	session := Prompt{}.Bind(quiet, rules, get)
	return func(p []byte, send func([]byte) error) { session.Feed(p, send, nil) }
}

func (Prompt) Bind(quiet bool, rules []plugin.CredentialRule, get plugin.SecretLookup) plugin.PromptSession {
	return &session{quiet: quiet, rules: rules, get: get}
}

type session struct {
	mu      sync.Mutex
	quiet   bool
	rules   []plugin.CredentialRule
	get     plugin.SecretLookup
	buffer  []byte
	pending *plugin.CredentialRule
}

func (s *session) Feed(p []byte, send func([]byte) error, hint func(string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = nil
	s.buffer = append(s.buffer, p...)
	for {
		var match []int
		var rule *plugin.CredentialRule
		for i := range s.rules {
			candidate := &s.rules[i]
			if !candidate.Active() {
				continue
			}
			loc := candidate.Pattern.FindIndex(s.buffer)
			if loc != nil && loc[0] != loc[1] && (match == nil || loc[0] < match[0]) {
				match, rule = loc, candidate
			}
		}
		if rule == nil {
			break
		}
		s.buffer = s.buffer[match[1]:]
		if rule.Manual && len(s.buffer) != 0 {
			continue
		}
		text := rule.Hint
		if rule.Manual {
			if hint != nil && (text == "" || hint(text)) && rule.Name != "" && len(rule.Triggers) != 0 {
				s.pending = rule
			}
		} else {
			rule.Remaining--
			if s.submit(rule.Name, send) && hint != nil && text != "" {
				hint(text)
			}
		}
	}
	if len(s.buffer) > 8192 {
		s.buffer = s.buffer[len(s.buffer)-8192:]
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
		data := append(secret, '\r')
		defer clear(data)
		err = send(data)
		if err == nil {
			return true
		}
	}
	if !s.quiet {
		logging.Logger.Warn("Could not submit prompt credential")
	}
	return false
}
