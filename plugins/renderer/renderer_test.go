package renderer_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/plugins/renderer"
)

func TestFooterSmoke(t *testing.T) {
	for _, mode := range []renderer.Mode{renderer.Inline, renderer.DECSTBM} {
		t.Run(string(mode), func(t *testing.T) {
			var out bytes.Buffer
			render := &renderer.Renderer{Mode: mode, Output: &out}
			widget, err := render.Mount(plugin.Footer, "smoke")
			if err != nil {
				t.Fatal(err)
			}
			if err := widget.Update("CPU 42%"); err != nil {
				t.Fatal(err)
			}
			if err := render.DrawFooter(80, 24); err != nil {
				t.Fatal(err)
			}
			if got := out.String(); !strings.Contains(got, "CPU 42%") ||
				strings.Contains(got, "\x1b[1;23r") != (mode == renderer.DECSTBM) ||
				strings.Contains(got, "\x1b[?1049") {
				t.Fatalf("unexpected footer output %q", got)
			}
		})
	}
}
