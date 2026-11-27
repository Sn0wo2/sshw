package plugin_test

import (
	"slices"
	"testing"

	"github.com/Sn0wo2/sshw/pkg/plugin"
)

func TestPluginSwitches(t *testing.T) {
	for _, tc := range []struct {
		name            string
		stats, renderer bool
		want            []string
		wantErr         bool
	}{
		{name: "disabled"},
		{name: "renderer alone", renderer: true, want: []string{"renderer"}},
		{name: "stats and renderer", stats: true, renderer: true, want: []string{"renderer", "stats"}},
		{name: "missing dependency", stats: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := (plugin.Dependencies{
				{ID: "stats", Enabled: tc.stats, Needs: []string{"renderer"}},
				{ID: "renderer", Enabled: tc.renderer},
			}).Order()
			if (err != nil) != tc.wantErr || !slices.Equal(got, tc.want) {
				t.Fatalf("Order() = %v, %v; want %v, error=%t", got, err, tc.want, tc.wantErr)
			}
		})
	}
	t.Run("cycle", func(t *testing.T) {
		_, err := (plugin.Dependencies{
			{ID: "a", Enabled: true, Needs: []string{"b"}},
			{ID: "b", Enabled: true, Needs: []string{"a"}},
		}).Order()
		if err == nil {
			t.Fatal("expected dependency cycle error")
		}
	})
}
