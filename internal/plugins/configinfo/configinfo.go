package configinfo

import (
	"github.com/Sn0wo2/sshw/internal/plugin"

	"github.com/spf13/cobra"
)

func Definition() plugin.Definition {
	return plugin.Definition{Metadata: plugin.Metadata{ID: "config", Description: "Inspect sshw authentication settings", DefaultOn: true}}
}

func Command(explain func([]string) (any, error), output func(*cobra.Command, any) error) *cobra.Command {
	cmd := &cobra.Command{Use: "config", Short: "Inspect sshw authentication settings"}
	cmd.AddCommand(&cobra.Command{
		Use: "explain [OpenSSH options...] HOST", Short: "Print the matching authentication settings as JSON", DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
				return cmd.Help()
			}

			result, err := explain(args)
			if err != nil {
				return err
			}

			return output(cmd, result)
		},
	})

	return cmd
}
