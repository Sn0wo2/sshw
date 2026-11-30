package plugin

import (
	"fmt"
	"time"
)

type Config interface {
	Decode(dst any) error
	Enabled() (enabled, explicit bool, err error)
}

type Widget interface {
	Update(text string) error
	Close() error
}

type Renderer interface {
	Mount(id string) (Widget, error)
}

func DecodeScoped(global, host Config, settings, local any) (bool, error) {
	if enabled, explicit, err := host.Enabled(); err != nil || explicit && !enabled {
		return false, err
	}

	if err := global.Decode(settings); err != nil {
		return false, err
	}

	return true, host.Decode(local)
}

func PositiveDuration(name, value string) (time.Duration, error) {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration such as 30s, got %q", name, value)
	}

	return duration, nil
}
