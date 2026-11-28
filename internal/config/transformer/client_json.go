package transformer

import (
	"encoding/json"
	"io"
	"strconv"
)

type clientJSON struct {
	source   string
	wrappers []string
}

func (f clientJSON) Parse(input io.Reader) (Targets, error) {
	return parseJSONTargets(input, f.wrappers, f.source)
}

func marshalFinalShell(targets Targets) ([]byte, error) {
	type connection struct {
		Name     string `json:"name"`
		Host     string `json:"host"`
		UserName string `json:"user_name,omitempty"`
		Port     uint64 `json:"port"`
		Type     int    `json:"conection_type"`
	}
	result := make([]connection, 0, len(targets))
	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}
		port := uint64(22)
		if value := first(target.Options, "port"); value != "" {
			var err error
			port, err = strconv.ParseUint(value, 10, 16)
			if err != nil {
				return nil, err
			}
		}
		host := first(target.Options, "hostname")
		if host == "" {
			host = target.Name
		}
		result = append(result, connection{target.Name, host, first(target.Options, "user"), port, 100})
	}
	if len(result) == 1 {
		return json.MarshalIndent(result[0], "", "  ")
	}
	return json.MarshalIndent(result, "", "  ")
}
