package bar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"time"

	"github.com/Sn0wo2/sshw/internal/plugin"

	"github.com/gofrs/flock"
)

func (b *Bar) runShared(ctx context.Context, render plugin.Renderer, key string, exec func(context.Context, string) ([]byte, error)) error {
	dir, err := os.UserCacheDir()
	if err != nil {
		return err
	}

	dir = filepath.Join(dir, "sshw", "bar")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	sum := sha256.Sum256([]byte(key + "\x00" + b.interval.String() + "\x00" + b.timeout.String() + "\x00" + b.command))
	base := filepath.Join(dir, hex.EncodeToString(sum[:]))
	collector, snapshot := flock.New(base+".collector"), flock.New(base+".lock")
	path := base + ".txt"
	wait := min(b.interval, 20*time.Millisecond)
	owner := false

	defer func() {
		if owner {
			if locked, _ := snapshot.TryLock(); locked {
				_ = os.Remove(path)
				_ = snapshot.Unlock()
			}
		}

		_ = snapshot.Close()
		_ = collector.Close()
	}()

	return b.run(ctx, render, func() (string, error) {
		if !owner {
			locked, err := collector.TryLock()
			if err != nil {
				return "", err
			}

			owner = locked
		}

		if owner {
			text := b.sample(ctx, exec)

			locked, err := snapshot.TryLockContext(ctx, wait)
			if err != nil {
				return "", err
			}

			if locked {
				_ = os.WriteFile(path, []byte(text), 0o600)
				_ = snapshot.Unlock()
			}

			return text, nil
		}

		if locked, err := snapshot.TryLockContext(ctx, wait); err != nil || !locked {
			return "", err
		}

		defer func() { _ = snapshot.Unlock() }()

		info, err := os.Stat(path)
		if err == nil && time.Since(info.ModTime()) <= b.interval+b.timeout {
			data, _ := os.ReadFile(path) //nolint:gosec // G304: the snapshot path is derived from the user cache directory.

			return string(data), nil
		}

		return "", nil
	})
}
