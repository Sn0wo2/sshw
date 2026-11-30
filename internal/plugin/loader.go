package plugin

import "fmt"

type Metadata struct {
	ID          string
	Description string
	Needs       []string
	DefaultOn   bool
}

type Definition struct {
	Metadata Metadata
	New      func() any
}

type Loaded struct {
	Metadata Metadata
	Config   Config
	Instance any
	Enabled  bool
}

func Load(config func(id string) Config, definitions ...Definition) (map[string]Loaded, error) {
	items := make(map[string]Loaded, len(definitions))
	explicit := make(map[string]bool, len(definitions))

	for _, definition := range definitions {
		meta := definition.Metadata
		if _, exists := items[meta.ID]; meta.ID == "" || exists {
			return nil, fmt.Errorf("invalid or duplicate plugin ID %q", meta.ID)
		}

		cfg := config(meta.ID)

		enabled, set, err := cfg.Enabled()
		if err != nil {
			return nil, err
		}

		explicit[meta.ID] = set
		items[meta.ID] = Loaded{Metadata: meta, Config: cfg, Enabled: set && enabled || !set && meta.DefaultOn}
	}

	var enable func(string)

	enable = func(id string) {
		for _, need := range items[id].Metadata.Needs {
			if item, ok := items[need]; ok && !explicit[need] && !item.Enabled {
				item.Enabled = true
				items[need] = item

				enable(need)
			}
		}
	}

	for _, definition := range definitions {
		if items[definition.Metadata.ID].Enabled {
			enable(definition.Metadata.ID)
		}
	}

	for _, definition := range definitions {
		item := items[definition.Metadata.ID]
		if !item.Enabled {
			continue
		}

		for _, need := range item.Metadata.Needs {
			if !items[need].Enabled {
				return nil, fmt.Errorf("plugin %q requires enabled plugin %q", item.Metadata.ID, need)
			}
		}

		if definition.New != nil {
			item.Instance = definition.New()
			items[item.Metadata.ID] = item
		}
	}

	return items, nil
}
