package prompt

import (
	"errors"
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

	text, printed := s.strip(p)

	if printed {
		s.pending = nil
	}

	s.buffer = append(s.buffer, text...)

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

		switch {
		case !matched.Manual:
			if s.submit(matched, send) && hint != nil && matched.hint != "" {
				hint(matched.hint)
			}
		case len(s.buffer) == 0 && matched.Name != "" && len(matched.triggers) != 0:
			s.pending = matched

			if hint != nil && matched.hint != "" {
				hint(matched.hint)
			}
		}
	}

	const bufferLimit = 8192
	if len(s.buffer) > bufferLimit {
		s.buffer = s.buffer[len(s.buffer)-bufferLimit:]
	}
}

func (s *Session) Input(p []byte, send func([]byte) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(p) == 0 {
		return nil
	}

	pending := s.pending
	s.pending = nil

	if pending != nil && pending.Active() && slices.Contains(pending.triggers, string(keys(p))) {
		s.submit(pending, send)

		return nil
	}

	return send(p)
}

// strip drops ANSI escape sequences from p so that patterns match the printed
// text only; parser state persists across feeds, so sequences split between
// chunks are dropped whole. The second result reports whether p contributed
// new printable content, which means any prompt offered earlier has left the
// screen.
func (s *Session) strip(p []byte) ([]byte, bool) {
	out := make([]byte, 0, len(p))

	for _, b := range p {
		if s.state == parser.Utf8State {
			out = append(out, b)

			s.utf8--
			if s.utf8 > 0 {
				continue
			}

			s.state = parser.GroundState

			continue
		}

		// APC/PM/SOS payloads keep high bytes in-context like DCS strings;
		// only C1 ST (0x9C) still terminates them.
		if (s.state == parser.SosStringState || s.state == parser.PmStringState || s.state == parser.ApcStringState) && b >= 0x80 && b != 0x9C {
			continue
		}

		prev := s.state
		state, action := parser.Table.Transition(prev, b)
		s.state = state

		switch {
		case state == parser.Utf8State:
			switch {
			case b >= 0xF0:
				s.utf8 = 3
			case b >= 0xE0:
				s.utf8 = 2
			default:
				s.utf8 = 1
			}

			out = append(out, b)
		case action == parser.PrintAction || action == parser.ExecuteAction && prev == parser.GroundState:
			out = append(out, b)
		}
	}

	return out, !s.blank(out)
}

func (s *Session) blank(p []byte) bool {
	for _, b := range p {
		if b > ' ' {
			return false
		}
	}

	return true
}

// keys projects p onto the characters the user pressed: win32 input mode
// records yield their key character on unmodified presses, other bytes pass
// through. Only trigger matching uses this; forwarding keeps p as-is.
func keys(p []byte) []byte {
	out := make([]byte, 0, len(p))

	for i := 0; i < len(p); {
		if p[i] != 0x1b || i+1 >= len(p) || p[i+1] != '[' {
			out = append(out, p[i])
			i++

			continue
		}

		end := i + 2
		for end < len(p) && p[end] >= 0x30 && p[end] <= 0x3b {
			end++
		}

		if end >= len(p) || p[end] != '_' {
			out = append(out, p[i])
			i++

			continue
		}

		fields := strings.Split(string(p[i+2:end]), ";")
		if len(fields) >= 5 && fields[3] == "1" {
			state, err := strconv.Atoi(fields[4])

			// state&0x1F: any Alt/Ctrl/Shift marks the press modified; lock
			// keys like NumLock stay unmodified.
			if err == nil && state&0x1F == 0 {
				if code, err := strconv.Atoi(fields[2]); err == nil && code > 0 && code <= 0xffff {
					out = utf8.AppendRune(out, rune(code))
				}
			}
		}

		i = end + 1
	}

	return out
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
