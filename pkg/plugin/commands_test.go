package plugin_test

import (
	"context"
	"testing"

	"github.com/Sn0wo2/sshw/pkg/plugin"
)

func TestRegistryLifetime(t *testing.T) {
	var registry plugin.Registry
	called := false
	handler := func(_ context.Context, args []string) error {
		called = len(args) == 1 && args[0] == "value"
		return nil
	}
	if err := registry.Register("test", "command", handler); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register("test", "command", handler); err == nil {
		t.Fatal("duplicate command accepted")
	}
	if err := registry.Invoke(t.Context(), "test", "command", "value"); err != nil || !called {
		t.Fatalf("command not invoked: %v", err)
	}
	registry.Close()
	if err := registry.Invoke(t.Context(), "test", "command"); err == nil {
		t.Fatal("command still registered after close")
	}
	if err := registry.Register("test", "command", handler); err == nil {
		t.Fatal("closed registry accepted new command")
	}
}
