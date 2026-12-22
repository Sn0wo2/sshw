package main

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/veynu/nodus"
	"github.com/veynu/nodus/plugin"
	"github.com/veynu/nodus/service"

	"github.com/Sn0wo2/sshw/cmd/sshw-transformer/internal/transformer"
)

func main() {
	supported := func() string {
		formats := make([]string, 0, len(transformer.Formats))
		for aliases := range transformer.Formats {
			name, _, _ := strings.Cut(aliases, " ")
			formats = append(formats, name)
		}

		slices.Sort(formats)

		return strings.Join(formats, ", ")
	}
	flag.Usage = func() {
		_, _ = fmt.Fprintf(flag.CommandLine.Output(), `Usage: sshw-transformer FROM TO [FILE]
Read from FILE or standard input and write the converted connections to standard output.
Formats: %s
Termius output uses OpenSSH format. Put OpenSSH options inside Host blocks.
Global options and the Include and Match directives are not supported.
Dedicated credential fields are omitted, but directives such as SetEnv may still
contain secrets. Review the output before sharing it.
For Tabby, adjust identity paths relative to the destination user's home directory.
`, supported())
	}

	flag.Parse()

	args := flag.Args()
	if len(args) < 2 || len(args) > 3 {
		flag.Usage()

		os.Exit(2)
	}

	var handle nodus.ErrorHandler = func(_ *nodus.Context, err error) error {
		_, _ = fmt.Fprintln(os.Stderr, "sshw-transformer:", err)
		return err
	}

	ctx := nodus.New(nodus.Options{ErrorHandler: handle})

	err := func() error {
		from, to := strings.ToLower(strings.TrimSpace(args[0])), strings.ToLower(strings.TrimSpace(args[1]))
		manager := plugin.New(ctx)

		for aliases, provider := range transformer.Formats {
			names := strings.Fields(aliases)
			if !slices.Contains(names, from) && !slices.Contains(names, to) {
				continue
			}

			if err := manager.Register(names[0], plugin.Func(func(c *nodus.Context) error {
				_, err := c.Provide(provider, service.Options{Names: names})

				return err
			})); err != nil {
				return err
			}

			if err := manager.Enable(names[0]); err != nil {
				return err
			}
		}

		var formatsInUse [2]transformer.Provider

		for i, name := range [2]string{from, to} {
			var ok bool

			formatsInUse[i], ok = ctx.Get[transformer.Provider](name)
			if !ok || name == "" {
				return fmt.Errorf("unsupported format %q (supported: %s)", args[i], supported())
			}
		}

		input := os.Stdin

		if len(args) == 3 && args[2] != "-" {
			file, err := os.Open(args[2])
			if err != nil {
				return err
			}

			input = file
			if _, err := ctx.Register(file); err != nil {
				_ = file.Close()

				return err
			}
		}

		output, err := transformer.Convert(ctx, formatsInUse[0], formatsInUse[1], input)
		if err != nil {
			return err
		}

		_, err = os.Stdout.Write(output)
		return err
	}()
	if err != nil {
		_ = handle(ctx, err)
	}

	if closeErr := ctx.Close(); err != nil || closeErr != nil {
		os.Exit(1)
	}
}
