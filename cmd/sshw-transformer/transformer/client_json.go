package transformer

import (
	"encoding/json"
	"io"
	"strconv"
)

type electermFormat struct{}
type finalShellFormat struct{}

func (electermFormat) Parse(input io.Reader) (Targets, error) {
	return parseJSONTargets(input, []string{"bookmarks"}, "electerm")
}

func (finalShellFormat) Parse(input io.Reader) (Targets, error) {
	return parseJSONTargets(input, []string{"connections", "conn"}, "finalshell")
}

func (electermFormat) Marshal(targets Targets) ([]byte, error) {
	type bookmark struct {
		ID         string `json:"id"`
		Type       string `json:"type"`
		Title      string `json:"title"`
		Host       string `json:"host"`
		Username   string `json:"username,omitempty"`
		Port       uint64 `json:"port"`
		EnableSSH  bool   `json:"enableSsh"`
		EnableSFTP bool   `json:"enableSftp"`
	}
	bookmarks := make([]bookmark, 0, len(targets))
	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}
		host, user, port, err := target.siteFields()
		if err != nil {
			return nil, err
		}
		bookmarks = append(bookmarks, bookmark{
			ID: target.Name, Type: "ssh", Title: target.Name, Host: host, Username: user, Port: port,
			EnableSSH: true, EnableSFTP: true,
		})
	}
	return json.MarshalIndent(struct {
		Bookmarks      []bookmark `json:"bookmarks"`
		BookmarkGroups []struct{} `json:"bookmarkGroups"`
	}{bookmarks, []struct{}{}}, "", "  ")
}

func (finalShellFormat) Marshal(targets Targets) ([]byte, error) {
	type connection struct {
		Name     string `json:"name"`
		Host     string `json:"host"`
		UserName string `json:"user_name,omitempty"`
		Port     uint64 `json:"port"`
		Type     int    `json:"conection_type"`
	}
	result := make([]connection, 0, len(targets))
	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}
		port := uint64(22)
		if value := first(target.Options, "port"); value != "" {
			var err error
			port, err = strconv.ParseUint(value, 10, 16)
			if err != nil {
				return nil, err
			}
		}
		host := first(target.Options, "hostname")
		if host == "" {
			host = target.Name
		}
		result = append(result, connection{target.Name, host, first(target.Options, "user"), port, 100})
	}
	if len(result) == 1 {
		return json.MarshalIndent(result[0], "", "  ")
	}
	return json.MarshalIndent(result, "", "  ")
}
