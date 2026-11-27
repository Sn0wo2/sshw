package prompt

import (
	"fmt"
	"os"

	"github.com/Sn0wo2/sshw/pkg/plugin"
)

type Prompt struct{}

func Definition() plugin.Definition {
	return plugin.Definition{
		Metadata: plugin.Metadata{ID: "prompt", Description: "Fill configured remote prompts such as sudo and su", DefaultOn: true},
		New:      func() any { return Prompt{} },
	}
}

func (Prompt) Observe(quiet bool, rules []plugin.CredentialRule, get plugin.SecretLookup) func([]byte, func([]byte) error) {
	var buffer []byte
	return func(p []byte, send func([]byte) error) {
		buffer = append(buffer, p...)
		for {
			var match []int
			var rule *plugin.CredentialRule
			for i := range rules {
				candidate := &rules[i]
				if !candidate.Active() {
					continue
				}
				loc := candidate.Pattern.FindIndex(buffer)
				if loc != nil && loc[0] != loc[1] && (match == nil || loc[0] < match[0]) {
					match, rule = loc, candidate
				}
			}
			if rule == nil {
				break
			}
			buffer = buffer[match[1]:]
			rule.Remaining--
			secret, err := get(rule.Name)
			if err == nil {
				data := append(secret, '\r')
				err = send(data)
				clear(data)
			}
			clear(secret)
			if err != nil && !quiet {
				fmt.Fprintln(os.Stderr, "sshw: Expect: could not submit credential")
			}
		}
		if len(buffer) > 8192 {
			buffer = buffer[len(buffer)-8192:]
		}
	}
}
