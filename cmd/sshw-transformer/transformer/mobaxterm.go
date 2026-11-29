package transformer

import (
	"fmt"
	"io"
	"strings"
)

type mobaXtermFormat struct{}

func (mobaXtermFormat) Parse(input io.Reader) (Targets, error) {
	text, err := readSiteText(input)
	if err != nil {
		return nil, err
	}
	unescape := strings.NewReplacer("__PERCENT__", "%", "__PIPE__", "|", "__DIEZE__", "#", "__PTVIRG__", ";", "__DBLQUO__", `"`)
	taken := make(map[string]int)
	var targets Targets
	inBookmarks := false
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		if len(line) >= 2 && line[0] == '[' && line[len(line)-1] == ']' {
			section := strings.ToLower(line[1 : len(line)-1])
			inBookmarks = section == "bookmarks" || strings.HasPrefix(section, "bookmarks_")
			continue
		}
		if !inBookmarks {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		_, value, ok = strings.Cut(value, "#")
		if !ok {
			continue
		}
		_, fields, ok := strings.Cut(value, "#")
		if !ok {
			continue
		}
		fields, _, _ = strings.Cut(fields, "#")
		parts := strings.SplitN(fields, "%", 5)
		if parts[0] != "0" && parts[0] != "7" {
			continue
		}
		if len(parts) < 2 || strings.TrimSpace(parts[1]) == "" {
			return nil, fmt.Errorf("MobaXterm bookmark %q has no hostname", name)
		}
		var port, user string
		host := unescape.Replace(strings.TrimSpace(parts[1]))
		if len(parts) > 2 {
			port = strings.TrimSpace(parts[2])
		}
		if len(parts) > 3 {
			user = unescape.Replace(strings.TrimSpace(parts[3]))
		}
		options, err := targetOptions(host, user, port)
		if err != nil {
			return nil, fmt.Errorf("MobaXterm bookmark %q: %w", name, err)
		}
		name = uniqueName(taken, unescape.Replace(name), host)
		targets = append(targets, Target{Name: name, Options: options})
	}
	return targets, nil
}

func (mobaXtermFormat) Marshal(targets Targets) ([]byte, error) {
	output := []byte("[Bookmarks]\r\nSubRep=\r\nImgNum=42\r\n")
	escape := strings.NewReplacer("%", "__PERCENT__", "|", "__PIPE__", "#", "__DIEZE__", ";", "__PTVIRG__", `"`, "__DBLQUO__")
	for _, target := range targets {
		if !representable(target.Name) {
			continue
		}
		host, user, port, err := target.siteFields()
		if err != nil {
			return nil, err
		}
		if strings.Contains(target.Name, "=") {
			return nil, fmt.Errorf("MobaXterm bookmark %q contains an unsupported delimiter", target.Name)
		}
		for _, marker := range []string{"__PERCENT__", "__PIPE__", "__DIEZE__", "__PTVIRG__", "__DBLQUO__"} {
			if strings.Contains(target.Name, marker) || strings.Contains(host, marker) || strings.Contains(user, marker) {
				return nil, fmt.Errorf("MobaXterm bookmark %q contains reserved marker %s", target.Name, marker)
			}
		}
		output = fmt.Appendf(output, "%s=#109#0%%%s%%%d%%%s", escape.Replace(target.Name), escape.Replace(host), port, escape.Replace(user))
		output = append(output, "%%-1%-1%%%%%0%0%0%%%-1%0%0%0%%1080%%0%0%1%%0%%%%0%-1%-1%0#MobaFont%10%0%0%%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%0%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%0%-1%-1#0##-1\r\n"...)
	}
	return output, nil
}
