package renderer

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Sn0wo2/sshw/pkg/plugin"

	"github.com/charmbracelet/x/ansi"
)

type Mode string

const (
	Inline           Mode = "inline"
	DECSTBM          Mode = "decstbm"
	defaultSeparator      = "  "
	rgbChannel            = `(?:[0-9]{1,2}|1[0-9]{2}|2[0-4][0-9]|25[0-5])`
)

var foregroundSGR = regexp.MustCompile(`\x1b\[(?:39|38;2;` + rgbChannel + `;` + rgbChannel + `;` + rgbChannel + `)m`)

type Renderer struct {
	Output    io.Writer
	Mode      Mode
	Separator *string
	AllowSGR  bool
	Wrap      bool

	mu                         sync.Mutex
	widgets                    []*widget
	rows                       int
	height                     int
	dirty                      bool
	partialRows, partialHeight int
}

var _ plugin.Renderer = (*Renderer)(nil)

func Definition() plugin.Definition {
	return plugin.Definition{
		Metadata: plugin.Metadata{ID: "renderer", Description: "Render terminal widgets"},
		Defaults: Defaults(),
		New:      func() any { return &Renderer{} },
	}
}

func Defaults() map[string]any {
	return map[string]any{"Mode": string(DECSTBM), "Refresh": "1s", "Separator": defaultSeparator}
}

func (r *Renderer) Attach(cfg plugin.Config, output io.Writer) (time.Duration, error) {
	refresh, err := r.Configure(cfg)
	if err != nil {
		return 0, err
	}
	if r.Mode != DECSTBM {
		return 0, errors.New("interactive OpenSSH requires decstbm; inline needs a renderer-owned output layout")
	}
	r.Output = output
	return refresh, nil
}

func (r *Renderer) Configure(config plugin.Config) (time.Duration, error) {
	var settings struct {
		AllowSGR, Wrap     bool
		Mode               Mode
		Refresh, Separator string
	}
	if err := config.Decode(&settings); err != nil {
		return 0, err
	}
	refresh, err := time.ParseDuration(settings.Refresh)
	if err != nil || refresh <= 0 {
		return 0, errors.New("plugin renderer: Refresh must be a positive duration")
	}
	r.Mode, r.Separator = settings.Mode, &settings.Separator
	r.AllowSGR, r.Wrap = settings.AllowSGR, settings.Wrap
	return refresh, nil
}

func (r *Renderer) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.Output.Write(p)
}

func (r *Renderer) Mount(slot plugin.Slot, id string) (plugin.Widget, error) {
	if slot != plugin.Footer || id == "" {
		return nil, errors.New("renderer: expected a named footer widget")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, current := range r.widgets {
		if current.id == id {
			return nil, fmt.Errorf("renderer: duplicate widget %q", id)
		}
	}
	w := &widget{renderer: r, id: id}
	r.widgets = append(r.widgets, w)
	return w, nil
}

func (r *Renderer) DrawFooter(width, height int) error {
	if width < 2 || height < 2 {
		return errors.New("renderer: terminal is too small")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Mode != Inline && r.Mode != DECSTBM {
		return fmt.Errorf("renderer: unknown mode %q", r.Mode)
	}
	var footer strings.Builder
	separator := defaultSeparator
	if r.Separator != nil {
		separator = *r.Separator
	}
	if !utf8.ValidString(separator) || strings.ContainsFunc(separator, unicode.IsControl) {
		return errors.New("renderer: invalid footer separator")
	}
	for _, w := range r.widgets {
		if strings.TrimSpace(ansi.Strip(w.text)) == "" {
			continue
		}
		if footer.Len() != 0 {
			footer.WriteString(separator)
		}
		footer.WriteString(w.text)
	}
	text := footer.String()
	if text == "" {
		return r.reset(height)
	}
	resetColor := ""
	if strings.ContainsRune(text, '\x1b') {
		resetColor = "\x1b[39m"
	}
	if r.Mode == Inline {
		r.dirty = true
		_, err := fmt.Fprintf(r.Output, "\r\x1b[2K%s%s\r", ansi.Truncate(text, width-1, ""), resetColor)
		if err == nil {
			r.rows = 1
		}
		return err
	}
	lines := []string{text}
	if r.Wrap && height > 2 {
		lines = strings.SplitN(ansi.Wrap(text, width-1, "│"), "\n", height-1)
		lines = lines[:min(len(lines), height-2)]
	}
	var frame strings.Builder
	top := height - len(lines)
	fmt.Fprintf(&frame, "\x1b7\x1b[1;%dr", top)
	var oldRows int
	if height == r.height {
		oldRows = r.rows
	}
	if height == r.partialHeight {
		oldRows = max(oldRows, r.partialRows)
	}
	for row := height - oldRows + 1; row <= top; row++ {
		fmt.Fprintf(&frame, "\x1b[%d;1H\x1b[2K", row)
	}
	for i, line := range lines {
		fmt.Fprintf(&frame, "\x1b[%d;1H\x1b[2K%s", top+i+1, ansi.Truncate(line, width-1, ""))
	}
	frame.WriteString(resetColor)
	frame.WriteString("\x1b8")
	r.dirty = true
	if _, err := io.WriteString(r.Output, frame.String()); err != nil {
		r.partialRows, r.partialHeight = max(oldRows, len(lines)), height
		return err
	}
	r.partialRows, r.partialHeight = 0, 0
	r.rows, r.height = len(lines), height
	return nil
}

func (r *Renderer) Rows() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rows
}

func (r *Renderer) Reset(height int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reset(height)
}

func (r *Renderer) reset(height int) error {
	if !r.dirty && (r.Mode == Inline || r.Mode == DECSTBM) {
		return nil
	}
	switch r.Mode {
	case Inline:
		_, err := io.WriteString(r.Output, "\r\x1b[2K")
		if err == nil {
			r.rows = 0
			r.dirty = false
		}
		return err
	case DECSTBM:
		var frame strings.Builder
		frame.WriteString("\x1b7\x1b[r")
		var rows int
		if height == r.height {
			rows = r.rows
		}
		if height == r.partialHeight {
			rows = max(rows, r.partialRows)
		}
		for row := max(1, height-rows+1); row <= height; row++ {
			fmt.Fprintf(&frame, "\x1b[%d;1H\x1b[2K", row)
		}
		frame.WriteString("\x1b8")
		_, err := io.WriteString(r.Output, frame.String())
		if err == nil {
			r.rows, r.height = 0, 0
			r.partialRows, r.partialHeight = 0, 0
			r.dirty = false
		}
		return err
	default:
		return fmt.Errorf("renderer: unknown mode %q", r.Mode)
	}
}

type widget struct {
	renderer *Renderer
	id       string
	text     string
}

func (w *widget) Update(text string) error {
	if !utf8.ValidString(text) {
		return errors.New("renderer: widget text must be valid UTF-8")
	}
	r := w.renderer
	visible := text
	if r.AllowSGR && strings.ContainsRune(text, '\x1b') {
		visible = foregroundSGR.ReplaceAllString(text, "")
	}
	if strings.ContainsFunc(visible, unicode.IsControl) {
		return errors.New("renderer: widget text must be a single line without terminal controls")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Contains(r.widgets, w) {
		return errors.New("renderer: widget is closed")
	}
	w.text = text
	return nil
}

func (w *widget) Close() error {
	r := w.renderer
	r.mu.Lock()
	defer r.mu.Unlock()
	if i := slices.Index(r.widgets, w); i >= 0 {
		r.widgets = slices.Delete(r.widgets, i, i+1)
	}
	return nil
}
