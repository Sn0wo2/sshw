package plugin

import "context"

type Config interface {
	Decode(dst any) (found bool, err error)
}

type Data interface {
	Read(ctx context.Context, key string) ([]byte, error)
	Write(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
}

type Environment struct {
	Config   Config
	Data     Data
	Commands Commands
}
