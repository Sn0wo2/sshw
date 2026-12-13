package transformer

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strings"
)

var csvColumns = []string{"name", "hostname", "user", "port", "proxyjump", "proxycommand"}

type csvFormat struct{}

func (csvFormat) Parse(input io.Reader) ([]Target, error) {
	stream := bufio.NewReader(input)
	if prefix, _ := stream.Peek(3); string(prefix) == "\ufeff" {
		_, _ = stream.Discard(3)
	}

	reader := csv.NewReader(stream)

	header, err := reader.Read()
	if err != nil {
		return nil, err
	}

	columns := make(map[string]int, len(header))

	for i, column := range header {
		column = strings.ToLower(strings.TrimSpace(column))
		if column == "host" {
			column = "hostname"
		}

		if _, exists := columns[column]; exists {
			return nil, fmt.Errorf("duplicate CSV column %q", column)
		}

		columns[column] = i
	}

	if _, exists := columns["hostname"]; !exists {
		return nil, errors.New("CSV requires a hostname column")
	}

	taken := make(map[string]int)

	var targets []Target

	for row := 2; ; row++ {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			return targets, nil
		}

		if err != nil {
			return nil, err
		}

		field := func(key string) string {
			if i, exists := columns[key]; exists {
				return strings.TrimSpace(record[i])
			}

			return ""
		}

		host := field("hostname")
		if host == "" {
			return nil, fmt.Errorf("CSV record %d has no hostname", row)
		}

		options, err := targetOptions(host, field("user"), field("port"))
		if err != nil {
			return nil, fmt.Errorf("CSV record %d: %w", row, err)
		}

		for _, key := range csvColumns[4:] {
			if value := field(key); value != "" {
				if hasControl(key, value) {
					return nil, fmt.Errorf("CSV record %d has invalid %s", row, key)
				}

				options[key] = []string{value}
			}
		}

		targets = append(targets, Target{Name: uniqueName(taken, field("name"), host), Options: options})
	}
}

func (csvFormat) Marshal(targets []Target) ([]byte, error) {
	var output bytes.Buffer

	writer := csv.NewWriter(&output)
	_ = writer.Write(csvColumns)

	for _, target := range targets {
		if command := first(target.Options, "proxycommand"); command != "" && !strings.EqualFold(command, "none") &&
			strings.EqualFold(first(target.Options, "proxyusefdpass"), "yes") {
			return nil, fmt.Errorf("CSV target %q: cannot export ProxyUseFdpass", target.Name)
		}

		if !representable(target.Name) {
			continue
		}

		record := []string{target.Name, cmp.Or(first(target.Options, "hostname"), target.Name)}
		for _, key := range csvColumns[2:] {
			record = append(record, first(target.Options, key))
		}

		_ = writer.Write(record)
	}

	writer.Flush()

	return output.Bytes(), writer.Error()
}
