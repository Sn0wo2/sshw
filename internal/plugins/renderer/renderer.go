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

	"github.com/veynu/nodus"

	"github.com/Sn0wo2/sshw/internal/config"

	"github.com/Sn0wo2/sshw/internal/terminal"
	"github.com/Sn0wo2/sshw/internal/utils"

	"github.com/charmbracelet/x/ansi"
)

var foregroundSGR = regexp.MustCompile(`\x1b\[(?:39|38;2` + strings.Repeat(`;(?:[0-9]{1,2}|1[0-9]{2}|2[0-4][0-9]|25[0-5])`, 3) + `)m`)

func (p *Renderer) Enable(ctx *nodus.Context) error {
	_, err := ctx.Provide(p)

	return err
}

type Attached struct {
	*nodus.Context
	Active bool
}

type Renderer struct {
	output                     io.Writer
	separator                  string
	allowSGR, wrap             bool
	mu                         sync.Mutex
	widgets                    []*widget
	rows, height               int
	partialRows, partialHeight int
	dirty                      bool
}

func (r *Renderer) Attach(ctx *nodus.Context, output io.Writer, size terminal.Size) (time.Duration, error) {
	if size.Height < 3 || size.Width < 2 {
		_, err := config.Decode(ctx, "renderer", nil, nil)

		return 0, err
	}

	settings := struct {
		AllowSGR, Wrap           bool
		Mode, Refresh, Separator string
	}{Mode: "decstbm", Refresh: "1s", Separator: "  "}
	if on, err := config.Decode(ctx, "renderer", &settings, nil); err != nil || !on {
		return 0, err
	}

	refresh, err := utils.PositiveDuration("plugin renderer: Refresh", settings.Refresh)
	if err != nil {
		return 0, err
	}

	if settings.Mode != "decstbm" {
		return 0, fmt.Errorf("plugin renderer: unsupported Mode %q: interactive OpenSSH requires decstbm", settings.Mode)
	}

	if !utf8.ValidString(settings.Separator) || strings.ContainsFunc(settings.Separator, unicode.IsControl) {
		return 0, errors.New("plugin renderer: invalid footer Separator")
	}

	r.output, r.separator, r.allowSGR, r.wrap = output, settings.Separator, settings.AllowSGR, settings.Wrap

	return refresh, nil
}

func (r *Renderer) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.output.Write(p)
}

func (r *Renderer) Mount(id string) (*widget, error) {
	if id == "" {
		return nil, errors.New("renderer: widget ID cannot be empty")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if slices.ContainsFunc(r.widgets, func(w *widget) bool { return w.id == id }) {
		return nil, fmt.Errorf("renderer: duplicate widget %q", id)
	}

	w := &widget{renderer: r, id: id}
	r.widgets = append(r.widgets, w)

	return w, nil
}

func (r *Renderer) Layout(size terminal.Size) (terminal.Size, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	width, height := size.Width, size.Height
	if height < 3 || width < 2 {
		return size, r.reset(height)
	}

	var footer strings.Builder

	for _, w := range r.widgets {
		if strings.TrimSpace(ansi.Strip(w.text)) == "" {
			continue
		}

		if footer.Len() != 0 {
			footer.WriteString(r.separator)
		}

		footer.WriteString(w.text)
	}

	text := footer.String()
	if text == "" {
		err := r.reset(height)
		size.Height -= r.rows

		return size, err
	}

	lines := []string{text}
	if r.wrap && height > 2 {
		lines = strings.SplitN(ansi.Wrap(text, width-1, "│"), "\n", height-1)
		lines = lines[:min(len(lines), height-2)]
	}

	top := height - len(lines)
	oldRows := r.drawnRows(height)

	var frame strings.Builder
	fmt.Fprintf(&frame, "\x1b7\x1b[1;%dr", top)

	for row := height - oldRows + 1; row <= top; row++ {
		fmt.Fprintf(&frame, "\x1b[%d;1H\x1b[2K", row)
	}

	for i, line := range lines {
		fmt.Fprintf(&frame, "\x1b[%d;1H\x1b[2K%s", top+i+1, ansi.Truncate(line, width-1, ""))
	}

	if strings.ContainsRune(text, '\x1b') {
		frame.WriteString("\x1b[39m")
	}

	frame.WriteString("\x1b8")

	r.dirty = true
	if _, err := io.WriteString(r.output, frame.String()); err != nil {
		r.partialRows, r.partialHeight = max(oldRows, len(lines)), height
		size.Height -= r.rows

		return size, err
	}

	r.partialRows, r.partialHeight = 0, 0
	r.rows, r.height = len(lines), height
	size.Height -= r.rows

	return size, nil
}

func (r *Renderer) Reset(height int) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.reset(height)
}

func (r *Renderer) reset(height int) error {
	if !r.dirty {
		return nil
	}

	var frame strings.Builder
	frame.WriteString("\x1b7\x1b[r")

	for row := max(1, height-r.drawnRows(height)+1); row <= height; row++ {
		fmt.Fprintf(&frame, "\x1b[%d;1H\x1b[2K", row)
	}

	frame.WriteString("\x1b8")

	if _, err := io.WriteString(r.output, frame.String()); err != nil {
		return err
	}

	r.rows, r.height, r.partialRows, r.partialHeight, r.dirty = 0, 0, 0, 0, false

	return nil
}

func (r *Renderer) drawnRows(height int) int {
	rows := 0
	if height == r.height {
		rows = r.rows
	}

	if height == r.partialHeight {
		rows = max(rows, r.partialRows)
	}

	return rows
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
	if r.allowSGR && strings.ContainsRune(text, '\x1b') {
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
