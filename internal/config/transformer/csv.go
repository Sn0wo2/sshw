package transformer

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"strings"
	"unicode"
)

var csvColumns = []string{"name", "hostname", "user", "port", "proxyjump", "proxycommand"}

func ParseCSV(input io.Reader) (Targets, error) {
	reader := csv.NewReader(input)
	header, err := reader.Read()
	if err != nil {
		return nil, err
	}
	columns := make(map[string]int, len(header))
	for i, column := range header {
		column = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(column, "\ufeff")))
		if column == "host" {
			column = "hostname"
		}
		if _, exists := columns[column]; exists {
			return nil, fmt.Errorf("duplicate CSV column %q", column)
		}
		columns[column] = i
	}
	if _, exists := columns["hostname"]; !exists {
		return nil, fmt.Errorf("CSV requires a hostname column")
	}
	taken := make(map[string]struct{})
	var targets Targets
	for row := 2; ; row++ {
		record, err := reader.Read()
		if err == io.EOF {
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
				if strings.ContainsFunc(value, unicode.IsControl) {
					return nil, fmt.Errorf("CSV record %d has invalid %s", row, key)
				}
				options[key] = []string{value}
			}
		}
		name := uniqueName(taken, field("name"), host)
		taken[name] = struct{}{}
		targets = append(targets, Target{Name: name, Options: options})
	}
}

func MarshalCSV(targets Targets) ([]byte, error) {
	var output bytes.Buffer
	writer := csv.NewWriter(&output)
	_ = writer.Write(csvColumns)
	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}
		record := []string{target.Name}
		for _, key := range csvColumns[1:] {
			record = append(record, first(target.Options, key))
		}
		if record[1] == "" {
			record[1] = target.Name
		}
		_ = writer.Write(record)
	}
	writer.Flush()
	return output.Bytes(), writer.Error()
}
