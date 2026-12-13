//go:build linux || darwin

package utils

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

func (s Socket) PrivateDir() (string, error) {
	uid := os.Geteuid()

	dir := filepath.Join("/tmp", s.UnixPrefix+"-"+strconv.Itoa(uid))
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}

	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}

	if stat, ok := info.Sys().(*syscall.Stat_t); !info.IsDir() || info.Mode().Perm() != 0o700 || !ok || int(stat.Uid) != uid {
		return "", errors.New("session directory must be private and owned by the current user")
	}

	return dir, nil
}
