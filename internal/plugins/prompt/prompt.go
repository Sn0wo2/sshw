package prompt

import (
	"bytes"
	"errors"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/veynu/nodus"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/plugins/credentials"
	"github.com/Sn0wo2/sshw/internal/utils"
	"github.com/charmbracelet/x/ansi/parser"
)

type ruleConfig struct {
	credentials.RuleConfig

	Hint     string
	Triggers []string
}

type rule struct {
	credentials.CredentialRule
	hint     string
	triggers []string
}

func (r ruleConfig) Compile(defaultLimit int) (rule, error) {
	compiled, err := r.RuleConfig.Compile(defaultLimit)
	if err != nil {
		return rule{}, err
	}

	if !utf8.ValidString(r.Hint) || strings.ContainsFunc(r.Hint, unicode.IsControl) {
		return rule{}, errors.New("rule Hint must be a single line without terminal controls")
	}

	return rule{CredentialRule: compiled, hint: r.Hint, triggers: r.Triggers}, nil
}

func (p Prompt) Enable(ctx *nodus.Context) error {
	_, err := ctx.Provide(p)

	return err
}

type Prompt struct{}

func (Prompt) Open(ctx *nodus.Context) (*Session, []string, bool, error) {
	rules, err := credentials.Rules[ruleConfig](ctx, "prompt")
	if len(rules) == 0 || err != nil {
		return nil, nil, false, err
	}

	kinds := make([]string, 0, len(rules))
	hasSecret := false

	for _, rule := range rules {
		if rule.Manual {
			kinds = append(kinds, "prompt:manual")
		} else {
			kinds = append(kinds, "prompt:auto")
		}

		hasSecret = hasSecret || rule.Name != ""
	}

	return &Session{ctx: ctx, rules: rules}, kinds, hasSecret, nil
}

type Session struct {
	mu    sync.Mutex
	ctx   *nodus.Context
	rules []rule

	buffer  []byte
	state   parser.State
	utf8    int
	pending *rule
}

func (s *Session) Feed(p []byte, send func([]byte) error, hint func(string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, b := range p {
		prev := s.state
		if prev == parser.Utf8State {
			s.utf8--
			if s.utf8 == 0 {
				s.state = parser.GroundState
			}
		} else {
			if (prev == parser.SosStringState || prev == parser.PmStringState || prev == parser.ApcStringState) && b >= 0x80 && b != 0x9C {
				continue
			}

			state, action := parser.Table.Transition(prev, b)

			s.state = state
			if state == parser.Utf8State {
				s.utf8 = bits.LeadingZeros8(^b) - 1
			} else if action != parser.PrintAction && (action != parser.ExecuteAction || prev != parser.GroundState) {
				continue
			}
		}

		s.buffer = append(s.buffer, b)
		if b > ' ' || b == '\n' || b == '\r' {
			s.pending = nil
		}
	}

	if s.pending != nil && hint != nil && s.pending.hint != "" {
		hint(s.pending.hint)
	}

	for {
		var (
			match   []int
			matched *rule
		)

		for i := range s.rules {
			candidate := &s.rules[i]
			if !candidate.Active() {
				continue
			}

			if loc := candidate.Pattern.FindIndex(s.buffer); loc != nil && loc[0] != loc[1] && (match == nil || loc[0] < match[0]) {
				match, matched = loc, candidate
			}
		}

		if matched == nil {
			break
		}

		s.buffer = s.buffer[match[1]:]

		if matched.Manual {
			if len(s.buffer) != 0 || matched.Name == "" || len(matched.triggers) == 0 {
				continue
			}

			s.pending = matched
		} else if !s.submit(matched, send) {
			continue
		}

		if hint != nil && matched.hint != "" {
			hint(matched.hint)
		}
	}

	const bufferLimit = 8192
	if len(s.buffer) > bufferLimit {
		s.buffer = s.buffer[len(s.buffer)-bufferLimit:]
	}
}

func (s *Session) Input(p []byte, send func([]byte) error, dismiss func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(p) == 0 {
		return nil
	}

	pending := s.pending
	trigger := false

	if pending != nil {
		key, passive := keys(p)

		trigger = pending.Active() && len(key) != 0 && slices.Contains(pending.triggers, string(key))
		if passive && !trigger {
			return send(p)
		}

		s.pending = nil
	}

	_ = dismiss()

	if trigger {
		s.submit(pending, send)

		return nil
	}

	return send(p)
}

func keys(p []byte) ([]byte, bool) {
	passive := true

	if !bytes.Contains(p, []byte("\x1b[")) {
		return p, false
	}

	out := make([]byte, 0, len(p))

	for i := 0; i < len(p); {
		if p[i] != 0x1b || i+1 >= len(p) || p[i+1] != '[' {
			passive = false

			out = append(out, p[i])
			i++

			continue
		}

		end := i + 2
		if end < len(p) && strings.IndexByte("IOABCD", p[end]) >= 0 {
			out = append(out, p[i:end+1]...)
			i = end + 1

			continue
		}

		for end < len(p) && p[end] >= 0x30 && p[end] <= 0x3b {
			end++
		}

		if end >= len(p) || p[end] != '_' {
			passive = false

			out = append(out, p[i])
			i++

			continue
		}

		fields := strings.Split(string(p[i+2:end]), ";")
		if len(fields) < 5 || fields[3] != "0" && fields[3] != "1" {
			return p, false
		}

		if fields[3] == "1" {
			state, stateErr := strconv.Atoi(fields[4])

			code, codeErr := strconv.ParseUint(fields[2], 10, 16)
			if stateErr != nil || codeErr != nil || fields[0] == "27" || code != 0 && state&0x1F != 0 {
				return p, false
			}

			if code != 0 {
				passive = false
				out = utf8.AppendRune(out, rune(code))
			}
		}

		i = end + 1
	}

	return out, passive
}

func (s *Session) submit(rule *rule, send func([]byte) error) bool {
	if store, ok := s.ctx.Get[credentials.Store](); ok {
		secret, err := store.Get(s.ctx, rule.Name)
		defer clear(secret)

		if err == nil {
			line := slices.Concat(secret, []byte{'\r'})
			defer clear(line)

			if send(line) == nil {
				rule.Remaining--

				return true
			}
		}
	}

	if !s.ctx.LookupOr(config.Quiet, false) {
		_ = utils.HandleError(s.ctx, utils.WarningError{Message: "Could not send the credential for the remote prompt"})
	}

	return false
}
