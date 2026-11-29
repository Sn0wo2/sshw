package ssh

import (
	"bytes"
	"io"
	"regexp"
	"runtime"
	"unicode"
	"unicode/utf8"
)

var octalBytes = regexp.MustCompile(`(?:\\[0-3][0-7]{2})+`)

type diagnosticOutput struct {
	out     io.Writer
	pending []byte
	bypass  bool
}

func (d *diagnosticOutput) Write(p []byte) (int, error) {
	if runtime.GOOS != "windows" {
		return d.out.Write(p)
	}
	const prefix = "ssh: Could not resolve hostname "
	n := 0
	for len(p) != 0 {
		end := bytes.IndexByte(p, '\n') + 1
		if end == 0 {
			end = len(p)
		}
		line := p[:end]
		p = p[end:]
		complete := line[len(line)-1] == '\n'
		buffered := len(d.pending)
		unchanged := buffered + end
		if !d.bypass && (len(d.pending) != 0 || bytes.HasPrefix([]byte(prefix), line[:min(len(line), len(prefix))])) {
			d.pending = append(d.pending, line...)
			if len(d.pending) <= 8192 && string(d.pending[:min(len(d.pending), len(prefix))]) == prefix[:min(len(d.pending), len(prefix))] {
				if !complete {
					n += end
					continue
				}
				if i := bytes.Index(d.pending[len(prefix):], []byte(": ")); i >= 0 {
					i += len(prefix) + 2
					d.pending = append(d.pending[:i], octalBytes.ReplaceAllFunc(d.pending[i:], func(match []byte) []byte {
						decoded := make([]byte, len(match)/4)
						for j := range decoded {
							a := match[j*4+1 : j*4+4]
							decoded[j] = (a[0]-'0')<<6 | (a[1]-'0')<<3 | (a[2] - '0')
						}
						if utf8.Valid(decoded) && bytes.IndexFunc(decoded, func(r rune) bool { return !unicode.IsPrint(r) }) < 0 {
							return decoded
						}
						return match
					})...)
					if len(d.pending) != unchanged {
						unchanged = i
					}
				}
			}
			line, d.pending = d.pending, nil
		}
		d.bypass = !complete
		written, err := d.out.Write(line)
		if written == len(line) {
			n += end
		} else {
			n += max(0, min(written, unchanged)-buffered)
			if err == nil {
				err = io.ErrShortWrite
			}
		}
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func (d *diagnosticOutput) flush() error {
	p := d.pending
	d.pending = nil
	if len(p) != 0 {
		n, err := d.out.Write(p)
		if err != nil {
			return err
		}
		if n != len(p) {
			return io.ErrShortWrite
		}
	}
	return nil
}
