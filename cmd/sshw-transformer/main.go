package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Sn0wo2/sshw/internal/transformer"
)

func main() {
	flag.Usage = func() {
		_, _ = fmt.Fprintf(flag.CommandLine.Output(), `Usage: sshw-transformer FROM TO [FILE]
Read from FILE or standard input and write the converted connections to standard output.
Formats: %s
Termius output uses OpenSSH format. Put OpenSSH options inside Host blocks.
Global options and the Include and Match directives are not supported.
Dedicated credential fields are omitted, but directives such as SetEnv may still
contain secrets. Review the output before sharing it.
For Tabby, adjust identity paths relative to the destination user's home directory.
`, strings.Join(transformer.Formats(), ", "))
	}
	flag.Parse()

	args := flag.Args()
	if len(args) < 2 || len(args) > 3 {
		flag.Usage()
		os.Exit(2)
	}

	if err := convert(args); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "sshw-transformer:", err)

		os.Exit(1)
	}
}

func convert(args []string) error {
	source, err := transformer.Lookup(args[0])
	if err != nil {
		return err
	}

	destination, err := transformer.Lookup(args[1])
	if err != nil {
		return err
	}

	input := os.Stdin
	if len(args) == 3 && args[2] != "-" {
		input, err = os.Open(args[2])
		if err != nil {
			return err
		}

		defer func() { _ = input.Close() }()
	}

	output, err := transformer.Convert(source, destination, input)
	if err != nil {
		return err
	}

	_, err = os.Stdout.Write(output)

	return err
}
