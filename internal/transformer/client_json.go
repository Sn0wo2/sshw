package transformer

import (
	"cmp"
	"encoding/json"
	"io"
	"strconv"
)

type (
	electermFormat   struct{}
	finalShellFormat struct{}
)

func (electermFormat) Parse(input io.Reader) ([]Target, error) {
	return parseJSONTargets(input, []string{"bookmarks"}, "electerm")
}

func (electermFormat) Marshal(targets []Target) ([]byte, error) {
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

func (finalShellFormat) Parse(input io.Reader) ([]Target, error) {
	return parseJSONTargets(input, []string{"connections", "conn"}, "finalshell")
}

func (finalShellFormat) Marshal(targets []Target) ([]byte, error) {
	type connection struct {
		Name     string `json:"name"`
		Host     string `json:"host"`
		UserName string `json:"user_name,omitempty"`
		Port     uint64 `json:"port"`
		Type     int    `json:"conection_type"` //nolint:misspell // FinalShell spells the field this way.
	}

	result := make([]connection, 0, len(targets))

	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}

		port, err := strconv.ParseUint(cmp.Or(first(target.Options, "port"), "22"), 10, 16)
		if err != nil {
			return nil, err
		}

		result = append(result, connection{target.Name, cmp.Or(first(target.Options, "hostname"), target.Name), first(target.Options, "user"), port, 100})
	}

	if len(result) == 1 {
		return json.MarshalIndent(result[0], "", "  ")
	}

	return json.MarshalIndent(result, "", "  ")
}
