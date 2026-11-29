package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Sn0wo2/sshw/cmd/sshw-transformer/transformer"
)

func main() {
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), `Usage: sshw-transformer FROM TO [FILE]
Read FILE or stdin, and write the converted connection list to stdout.
Formats: %s
Termius output uses OpenSSH format. OpenSSH options must be inside static Host
blocks; options before the first Host, Include and Match are rejected.
Dedicated credential fields are omitted, but retained
directives such as SetEnv can contain secrets. Review output before sharing.
For Tabby, adjust home-relative identity paths on the destination before use.
`, strings.Join(transformer.Formats(), ", "))
	}
	flag.Parse()
	args := flag.Args()
	if len(args) < 2 || len(args) > 3 {
		flag.Usage()
		os.Exit(2)
	}
	if err := convert(args); err != nil {
		fmt.Fprintln(os.Stderr, "sshw-transformer:", err)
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
	var input io.Reader = os.Stdin
	if len(args) == 3 && args[2] != "-" {
		file, err := os.Open(args[2])
		if err != nil {
			return err
		}
		defer file.Close()
		input = file
	}
	output, err := transformer.Convert(source, destination, input)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(output)
	return err
}
