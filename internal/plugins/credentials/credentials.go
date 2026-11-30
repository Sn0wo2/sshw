package credentials

import (
	"github.com/Sn0wo2/sshw/internal/plugin"

	"github.com/spf13/cobra"
)

func Definition() plugin.Definition {
	return plugin.Definition{Metadata: plugin.Metadata{ID: "credential", Description: "Manage saved credentials", DefaultOn: true}}
}

func Command(set, remove func(string) error) *cobra.Command {
	cmd := &cobra.Command{Use: "credential", Short: "Manage saved credentials"}

	for _, action := range [...]struct {
		name, summary string
		run           func(string) error
	}{
		{"set", "Save or replace a credential", set},
		{"delete", "Delete a saved credential", remove},
	} {
		cmd.AddCommand(&cobra.Command{
			Use: action.name + " NAME", Short: action.summary, Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error { return action.run(args[0]) },
		})
	}

	return cmd
}
