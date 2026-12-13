package transfer

import (
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/sftp"
)

type file interface {
	io.ReadWriteSeeker
	io.Closer
	Chmod(mode fs.FileMode) error
}

type fileSystem interface {
	Stat(name string) (fs.FileInfo, error)
	OpenFile(name string, flag int) (file, error)
	Mkdir(name string) error
	MkdirAll(name string) error
	Remove(name string) error
	Rename(oldname, newname string) error
	Link(oldname, newname string) error
	Chmod(name string, mode fs.FileMode) error
	Chown(name string, uid, gid int) error
	Chtimes(name string, atime, mtime time.Time) error
}

type endpoint struct {
	fs       fileSystem
	label    string
	remote   bool
	readDir  func(name string) ([]fs.FileInfo, error)
	lstat    func(name string) (fs.FileInfo, error)
	readLink func(name string) (string, error)
	resolve  func(name string) (string, error)
}

func (e endpoint) join(elem ...string) string {
	if e.remote {
		return path.Join(elem...)
	}

	return filepath.Join(elem...)
}

func (e endpoint) child(parent, name string) string {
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

func (e endpoint) dir(name string) string {
	separators, volume := "/", ""
	if !e.remote {
		separators, volume = "/"+string(os.PathSeparator), filepath.VolumeName(name)
	}

	if i := strings.LastIndexAny(name[len(volume):], separators); i >= 0 {
		return name[:len(volume)+i+1]
	}

	return volume + "."
}

func (e endpoint) base(name string) string {
	if e.remote {
		return path.Base(name)
	}

	return filepath.Base(name)
}

func (e endpoint) display(name string) string { return e.label + name }

type localFS struct{}

func (localFS) Stat(name string) (fs.FileInfo, error) { return os.Stat(name) }

func (localFS) OpenFile(name string, flag int) (file, error) {
	return os.OpenFile(name, flag, 0o600) //nolint:gosec
}

func (localFS) Mkdir(name string) error { return os.Mkdir(name, 0o777) } //nolint:gosec

func (localFS) MkdirAll(name string) error { return os.MkdirAll(name, 0o777) } //nolint:gosec

func (localFS) Remove(name string) error { return os.Remove(name) }

func (localFS) Rename(oldname, newname string) error { return os.Rename(oldname, newname) }

func (localFS) Link(oldname, newname string) error { return os.Link(oldname, newname) }

func (localFS) Chmod(name string, mode fs.FileMode) error { return os.Chmod(name, mode) }

func (localFS) Chown(name string, uid, gid int) error { return os.Chown(name, uid, gid) }

func (localFS) Chtimes(name string, atime, mtime time.Time) error {
	return os.Chtimes(name, atime, mtime)
}

type remoteFS struct{ *sftp.Client }

func (r remoteFS) OpenFile(name string, flag int) (file, error) { return r.Client.OpenFile(name, flag) }

func (r remoteFS) Rename(oldname, newname string) error {
	if _, ok := r.HasExtension("posix-rename@openssh.com"); ok {
		return r.PosixRename(oldname, newname)
	}

	return r.Client.Rename(oldname, newname)
}
