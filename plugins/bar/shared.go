package bar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"time"

	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/gofrs/flock"
)

func (s Bar) RunShared(ctx context.Context, render plugin.Renderer, key string, exec func(context.Context, string) ([]byte, error)) error {
	dir, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	dir = filepath.Join(dir, "sshw", "bar")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(key + "\x00" + s.Interval.String() + "\x00" + s.Timeout.String() + "\x00" + s.Command))
	base := filepath.Join(dir, hex.EncodeToString(sum[:]))
	collector, snapshot := flock.New(base+".collector"), flock.New(base+".lock")
	path := base + ".txt"
	owner := false
	defer collector.Close()
	defer snapshot.Close()
	defer func() {
		if owner {
			if locked, _ := snapshot.TryLock(); locked {
				_ = os.Remove(path)
				_ = snapshot.Unlock()
			}
		}
	}()
	return s.run(ctx, render, func() (string, error) {
		if !owner {
			var err error
			if owner, err = collector.TryLock(); err != nil {
				return "", err
			}
		}
		if owner {
			text := s.sample(ctx, exec)
			if locked, err := snapshot.TryLockContext(ctx, min(s.Interval, 20*time.Millisecond)); err != nil {
				return "", err
			} else if locked {
				_ = os.WriteFile(path, []byte(text), 0600)
				_ = snapshot.Unlock()
			}
			return text, nil
		}
		if locked, err := snapshot.TryLockContext(ctx, min(s.Interval, 20*time.Millisecond)); err != nil || !locked {
			return "", err
		}
		defer snapshot.Unlock()
		info, err := os.Stat(path)
		if err != nil || time.Since(info.ModTime()) > s.Interval+s.Timeout {
			return "", nil
		}
		data, _ := os.ReadFile(path)
		return string(data), nil
	})
}
