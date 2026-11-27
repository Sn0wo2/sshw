package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/plugins/renderer"
	"github.com/Sn0wo2/sshw/plugins/stats"
)

func TestPluginDefaultsAndOverrides(t *testing.T) {
	for _, sample := range []struct{ file, body string }{
		{"config.toml", "[Plugins.stats]\nEnabled = true\nCommand = 'echo text ready'\n[Plugins.renderer]\nSeparator = ''\n"},
		{"config.json", `{"Plugins":{"stats":{"Enabled":true,"Command":"echo text ready"},"renderer":{"Separator":""}}}`},
	} {
		t.Run(sample.file, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			dir, err := config.Directory()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, sample.file), []byte(sample.body), 0600); err != nil {
				t.Fatal(err)
			}
			loader := plugin.Loader{stats.Definition(), renderer.Definition()}
			cfg, err := config.Load(loader.Defaults())
			if err != nil {
				t.Fatal(err)
			}
			items, err := loader.Load(cfg.Plugin)
			if err != nil {
				t.Fatal(err)
			}
			if !items[0].Enabled || !items[1].Enabled {
				t.Fatal("stats or its renderer dependency is disabled")
			}
			s := items[0].Instance.(*stats.Stats)
			if err := s.Configure(items[0].Config); err != nil {
				t.Fatal(err)
			}
			r := items[1].Instance.(*renderer.Renderer)
			refresh, err := r.Configure(items[1].Config)
			if err != nil {
				t.Fatal(err)
			}
			if s.Interval <= 0 || s.Timeout <= 0 || s.Command != "echo text ready" ||
				r.Mode != renderer.DECSTBM || refresh <= 0 || r.Separator == nil || *r.Separator != "" {
				t.Fatalf("defaults or overrides not applied: stats=%+v renderer=%+v", s, r)
			}
		})
	}
}
