package plugin

import "fmt"

type Descriptor struct {
	ID      string
	Enabled bool
	Needs   []string
}

type Dependencies []Descriptor

func (d Dependencies) Order() ([]string, error) {
	byID := make(map[string]int, len(d))
	for i, p := range d {
		if _, exists := byID[p.ID]; p.ID == "" || exists {
			return nil, fmt.Errorf("invalid or duplicate plugin ID %q", p.ID)
		}
		byID[p.ID] = i
	}
	return d.order(byID)
}

func (d Dependencies) order(byID map[string]int) ([]string, error) {
	const (
		visiting = iota + 1
		visited
	)
	var order []string
	state := make([]uint8, len(d))
	var visit func(int) error
	visit = func(i int) error {
		p := d[i]
		switch state[i] {
		case visiting:
			return fmt.Errorf("plugin dependency cycle at %q", p.ID)
		case visited:
			return nil
		}
		state[i] = visiting
		for _, id := range p.Needs {
			dependency, ok := byID[id]
			if !ok || !d[dependency].Enabled {
				return fmt.Errorf("plugin %q requires enabled plugin %q", p.ID, id)
			}
			if err := visit(dependency); err != nil {
				return err
			}
		}
		state[i] = visited
		order = append(order, p.ID)
		return nil
	}
	for i, p := range d {
		if p.Enabled {
			if err := visit(i); err != nil {
				return nil, err
			}
		}
	}
	return order, nil
}
