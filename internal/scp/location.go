package scp

import (
	"errors"
	"fmt"
	"net/url"
	"runtime"
	"strings"
)

type location struct {
	user, host, port, path string
}

func (l location) remote() bool { return l.host != "" }

func (l location) identity() string { return l.user + "@" + l.host + ":" + l.port }

func parseLocation(operand string) (location, error) {
	if strings.HasPrefix(operand, "scp://") {
		uri, err := url.Parse(operand)
		if err != nil || uri.Hostname() == "" {
			return location{}, fmt.Errorf("invalid scp URI %q", operand)
		}

		return location{user: uri.User.Username(), host: uri.Hostname(), port: uri.Port(), path: strings.TrimPrefix(uri.Path, "/")}, nil
	}

	if runtime.GOOS == "windows" && len(operand) >= 2 && operand[1] == ':' && 'a' <= operand[0]|0x20 && operand[0]|0x20 <= 'z' {
		return location{path: operand}, nil
	}

	bracket := strings.HasPrefix(operand, "[")
	for i := range len(operand) {
		switch c := operand[i]; {
		case c == '@' && strings.HasPrefix(operand[i+1:], "["):
			bracket = true
		case c == ']' && bracket && strings.HasPrefix(operand[i+1:], ":"):
			return remoteLocation(operand[:i+1], operand[i+2:], true)
		case c == ':' && !bracket:
			if i == 0 {
				return location{path: operand}, nil
			}

			return remoteLocation(operand[:i], operand[i+1:], false)
		case c == '/':
			return location{path: operand}, nil
		}
	}

	return location{path: operand}, nil
}

func remoteLocation(authority, path string, bracketed bool) (location, error) {
	at := strings.LastIndexByte(authority, '@')
	l := location{user: authority[:max(at, 0)], host: authority[at+1:], path: path}

	if bracketed {
		l.host = strings.TrimSuffix(strings.TrimPrefix(l.host, "["), "]")
	}

	if l.host == "" {
		return location{}, errors.New("empty host in " + authority + ":" + path)
	}

	return l, nil
}

func remotePath(p string) (string, error) {
	switch {
	case p == "" || p == "~":
		return ".", nil
	case strings.HasPrefix(p, "~/"):
		return "./" + p[2:], nil
	case strings.HasPrefix(p, "~"):
		return "", fmt.Errorf("remote path %q: ~user paths are not supported in transfer mode", p)
	default:
		return p, nil
	}
}
