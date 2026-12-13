package session

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
	"uuid"
)

type Info struct {
	ID          string `json:"id"`
	Destination string `json:"destination"`
	Mux         string `json:"mux"`
}

func List() ([]Info, error) {
	dir, err := socket.PrivateDir()
	if err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	items := make([]Info, 0)

	for _, entry := range entries {
		name := entry.Name()
		if id, err := uuid.Parse(name); entry.IsDir() || err != nil || id.String() != name {
			continue
		}

		conn, err := net.DialTimeout("unix", filepath.Join(dir, name), 200*time.Millisecond)
		if err != nil {
			continue
		}

		_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))

		var item Info
		if _, err := conn.Write([]byte{requestInfo}); err == nil &&
			json.NewDecoder(io.LimitReader(conn, 8192)).Decode(&item) == nil && item.ID == name {
			items = append(items, item)
		}

		_ = conn.Close()
	}

	return items, nil
}
