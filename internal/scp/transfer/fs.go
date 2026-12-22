//go:build !sshw_minimal || sshw_scp

package transfer

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type file interface {
	io.ReadWriteSeeker
	io.Closer
	Chmod(mode fs.FileMode) error
}

type endpoint struct {
	Stat     func(name string) (fs.FileInfo, error)
	OpenFile func(name string, flag int) (file, error)
	Mkdir    func(name string) error
	MkdirAll func(name string) error
	Remove   func(name string) error
	Rename   func(oldname, newname string) error
	Link     func(oldname, newname string) error
	Chmod    func(name string, mode fs.FileMode) error
	Chown    func(name string, uid, gid int) error
	Chtimes  func(name string, atime, mtime time.Time) error

	join     func(...string) string
	base     func(string) string
	label    string
	remote   bool
	readDir  func(name string) ([]fs.FileInfo, error)
	lstat    func(name string) (fs.FileInfo, error)
	readLink func(name string) (string, error)
	resolve  func(name string) (string, error)
}

func (e *endpoint) child(parent, name string) string {
	if parent == "" {
		return name
	}

	if strings.HasSuffix(parent, "/") || !e.remote && os.IsPathSeparator(parent[len(parent)-1]) {
		return parent + name
	}

	if e.remote {
		return parent + "/" + name
	}

	if filepath.VolumeName(parent) == parent && strings.HasSuffix(parent, ":") {
		return parent + name
	}

	return parent + string(os.PathSeparator) + name
}

func (e *endpoint) dir(name string) string {
	separators, volume := "/", ""
	if !e.remote {
		separators, volume = "/"+string(os.PathSeparator), filepath.VolumeName(name)
	}

	if i := strings.LastIndexAny(name[len(volume):], separators); i >= 0 {
		return name[:len(volume)+i+1]
	}

	return volume + "."
}

func (e *endpoint) display(name string) string { return e.label + name }
