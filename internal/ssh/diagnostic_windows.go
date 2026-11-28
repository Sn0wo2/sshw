//go:build windows

package ssh

import (
	"bytes"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const dnsDiagnostic = "ssh: Could not resolve hostname "

var escapedUTF8 = regexp.MustCompile(`\\\\|(?:\\[23][0-7]{2})+`)

type diagnostics struct {
	mu          sync.Mutex
	out         io.Writer
	pending     []byte
	passthrough bool
}

func diagnosticOutput(out io.Writer) (io.Writer, func() error) {
	if out == nil {
		return out, func() error { return nil }
	}
	d := &diagnostics{out: out}
	return d, d.Flush
}

func (d *diagnostics) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for rest := p; len(rest) != 0; {
		end := bytes.IndexByte(rest, '\n') + 1
		if end == 0 {
			end = len(rest)
		}
		chunk := rest[:end]
		rest = rest[end:]
		newline := chunk[len(chunk)-1] == '\n'
		if !d.passthrough && len(d.pending) == 0 &&
			!bytes.HasPrefix([]byte(dnsDiagnostic), chunk[:min(len(chunk), len(dnsDiagnostic))]) {
			d.passthrough = true
		}
		if !d.passthrough {
			if len(d.pending)+len(chunk) <= 8192 {
				d.pending = append(d.pending, chunk...)
				prefix := d.pending[:min(len(d.pending), len(dnsDiagnostic))]
				if bytes.HasPrefix([]byte(dnsDiagnostic), prefix) {
					if newline {
						if err := d.flush(); err != nil {
							return 0, err
						}
					}
					continue
				}
				chunk = d.pending
				d.pending = nil
			} else if len(d.pending) != 0 {
				if _, err := d.out.Write(d.pending); err != nil {
					return 0, err
				}
				d.pending = nil
			}
		}
		if _, err := d.out.Write(chunk); err != nil {
			return 0, err
		}
		d.passthrough = !newline
	}
	return len(p), nil
}

func (d *diagnostics) Flush() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.flush()
}

func (d *diagnostics) flush() error {
	line := d.pending
	d.pending = nil
	if bytes.HasPrefix(line, []byte(dnsDiagnostic)) {
		if i := bytes.Index(line[len(dnsDiagnostic):], []byte(": ")); i >= 0 {
			i += len(dnsDiagnostic) + 2
			line = append(line[:i:i], escapedUTF8.ReplaceAllFunc(line[i:], func(escaped []byte) []byte {
				if len(escaped) == 2 {
					return escaped
				}
				text, err := strconv.Unquote(`"` + string(escaped) + `"`)
				if err != nil || !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }) {
					return escaped
				}
				return []byte(text)
			})...)
		}
	}
	if len(line) == 0 {
		return nil
	}
	_, err := d.out.Write(line)
	return err
}
