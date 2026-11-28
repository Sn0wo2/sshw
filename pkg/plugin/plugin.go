package plugin

type Config interface {
	Decode(dst any) error
	Enabled() (enabled, explicit bool, err error)
}
