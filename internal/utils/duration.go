package utils

import (
	"fmt"
	"time"
)

type Duration struct{}

func (Duration) Positive(name, value string) (time.Duration, error) {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration such as 30s, got %q", name, value)
	}

	return duration, nil
}
