package plugin

import (
	"fmt"
	"maps"
)

type Metadata struct {
	ID          string
	Description string
	Needs       []string
	DefaultOn   bool
}

type Definition struct {
	Metadata Metadata
	Defaults map[string]any
	New      func() any
}

type Loaded struct {
	Metadata Metadata
	Config   Config
	Instance any
	Enabled  bool
}

type Loader []Definition

func (l Loader) Defaults() map[string]map[string]any {
	defaults := make(map[string]map[string]any, len(l))
	for _, def := range l {
		if def.Defaults != nil {
			defaults[def.Metadata.ID] = maps.Clone(def.Defaults)
		}
	}
	return defaults
}

func (l Loader) Load(config func(string) Config) ([]Loaded, error) {
	items := make([]Loaded, len(l))
	indices := make(map[string]int, len(l))
	explicit := make([]bool, len(l))
	for i, def := range l {
		meta := def.Metadata
		if _, exists := indices[meta.ID]; meta.ID == "" || exists {
			return nil, fmt.Errorf("invalid or duplicate plugin ID %q", meta.ID)
		}
		indices[meta.ID] = i
		item := Loaded{Metadata: meta, Enabled: meta.DefaultOn, Config: config(meta.ID)}
		var settings map[string]any
		if _, err := item.Config.Decode(&settings); err != nil {
			return nil, err
		}
		for key, value := range settings {
			if key != "Enabled" && key != "enabled" {
				continue
			}
			enabled, ok := value.(bool)
			if !ok || explicit[i] {
				return nil, fmt.Errorf("plugin %q needs a single boolean Enabled field", meta.ID)
			}
			explicit[i] = true
			item.Enabled = enabled
		}
		items[i] = item
	}
	var enable func(int)
	enable = func(i int) {
		for _, id := range items[i].Metadata.Needs {
			j, ok := indices[id]
			if !ok || explicit[j] || items[j].Enabled {
				continue
			}
			items[j].Enabled = true
			enable(j)
		}
	}
	deps := make(Dependencies, len(items))
	for i := range items {
		if items[i].Enabled {
			enable(i)
		}
	}
	for i, item := range items {
		deps[i] = Descriptor{ID: item.Metadata.ID, Enabled: item.Enabled, Needs: item.Metadata.Needs}
	}
	order, err := deps.order(indices)
	if err != nil {
		return nil, err
	}
	for _, id := range order {
		i := indices[id]
		if l[i].New != nil {
			items[i].Instance = l[i].New()
		}
	}
	return items, nil
}
