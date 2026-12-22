package scp

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/veynu/nodus/key"
)

const programEnv = "SSHW_INTERNAL_SCP"

var Request = key.New[*Program]("scp", "request")

type Program struct {
	SSH   string `json:"ssh,omitempty"`
	Sudo  string `json:"sudo,omitempty"`
	Quiet bool   `json:"quiet,omitempty"`
}

func LoadProgram() (*Program, error) {
	spec, ok := os.LookupEnv(programEnv)
	if !ok {
		return nil, nil //nolint:nilnil // no scp program request is pending.
	}

	_ = os.Unsetenv(programEnv)

	p := &Program{}
	if err := json.Unmarshal([]byte(spec), p); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", programEnv, err)
	}

	return p, nil
}
