package plugin

type Slot string

const Footer Slot = "footer"

type Widget interface {
	Update(text string) error
	Close() error
}

type Renderer interface {
	Mount(slot Slot, id string) (Widget, error)
}
