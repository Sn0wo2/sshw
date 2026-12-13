package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sn0wo2/caelum"
	"github.com/pkg/sftp"
)

type item struct {
	src, dst string
	info     fs.FileInfo
}

type plan struct {
	dirs            []item
	files           []item
	createdDirs     map[int]struct{}
	preservePending bool
}

type Options struct {
	Mkdir     bool
	Atomic    bool
	Backup    string
	Chmod     *fs.FileMode
	Chown     string
	Validate  string
	Checksum  bool
	Resume    bool
	Parallel  int
	Retry     int
	DryRun    bool
	Recursive bool
	Preserve  bool
	Quiet     bool
}

func (o Options) staging() bool { return o.Atomic || o.Validate != "" }

type Transfer struct {
	Options Options
	Upload  bool
	Label   string
	Sources []string
	Target  string
	Dial    func(ctx context.Context) (*sftp.Client, func() error, error)
	Exec    func(ctx context.Context, command string) error
	Out     io.Writer
	ErrOut  io.Writer
	Live    bool
	wait    func(attempt int) time.Duration
}

type copier struct {
	*Transfer

	src, dst endpoint
	progress *progress

	ownerOnce sync.Once
	uid, gid  int
	ownerErr  error
}

//nolint:maintidx // single-use helpers are inlined into this entry point.
func (t *Transfer) Run(ctx context.Context) (int, error) {
	var (
		p       *plan
		pending []item
		failed  int
	)

	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return 1, err
		}

		canRetry := attempt < t.Options.Retry

		left, planFailures, err := func() ([]item, int, error) {
			client, closeClient, err := t.Dial(ctx)
			if err != nil {
				if p != nil && p.preservePending && (!canRetry || ctx.Err() != nil) {
					err = fmt.Errorf("dial failed; directory metadata was not finalized: %w", err)
				}

				return pending, 0, err
			}

			defer func() { _ = closeClient() }()

			srcEnd := endpoint{fs: localFS{}, lstat: os.Lstat, readLink: os.Readlink, resolve: func(name string) (string, error) {
				resolved, err := filepath.EvalSymlinks(name)
				if err != nil {
					return "", err
				}

				return filepath.Abs(resolved)
			}, readDir: func(name string) ([]fs.FileInfo, error) {
				entries, err := os.ReadDir(name)
				infos := make([]fs.FileInfo, 0, len(entries))

				for _, entry := range entries {
					info, ierr := entry.Info()
					if ierr != nil {
						return nil, ierr
					}

					infos = append(infos, info)
				}

				return infos, err
			}}

			dstEnd := endpoint{fs: remoteFS{client}, label: t.Label, remote: true, readDir: client.ReadDir, lstat: client.Lstat, readLink: client.ReadLink, resolve: func(name string) (string, error) {
				resolved, err := client.RealPath(name)
				if err != nil {
					return "", err
				}

				parent := "/"
				windows := len(resolved) >= 4 && resolved[2:4] == ":/"

				remaining := resolved
				if !windows {
					remaining = name
					if !path.IsAbs(name) {
						cwd, err := client.RealPath(".")
						if err != nil {
							return "", err
						}

						remaining = cwd + "/" + name
					}
				}

				remaining = strings.TrimLeft(remaining, "/")
				links := 0

				for remaining != "" {
					part, rest, _ := strings.Cut(remaining, "/")
					remaining = rest

					candidate := path.Join(parent, part)
					if part == "" || part == "." || part == ".." {
						parent = candidate

						continue
					}

					info, err := client.Lstat(candidate)
					if err != nil {
						return "", err
					}

					if info.Mode()&fs.ModeSymlink == 0 {
						parent = candidate

						continue
					}

					links++
					if links > 255 {
						return "", planError{fmt.Errorf("%s: too many symbolic links", name)}
					}

					target, err := client.ReadLink(candidate)
					if err != nil {
						return "", err
					}

					if windows {
						target = strings.ReplaceAll(target, `\`, "/")
						if len(target) >= 3 && target[1:3] == ":/" {
							target = "/" + target
						}
					}

					if path.IsAbs(target) {
						parent = "/"
						target = strings.TrimLeft(target, "/")
					}

					remaining = target + "/" + remaining
				}

				return parent, nil
			}}

			c := &copier{Transfer: t, src: srcEnd, dst: dstEnd}
			if !t.Upload {
				c.src, c.dst = c.dst, c.src
			}

			failures := 0

			if p == nil {
				planned, errs, err := func() (*plan, []error, error) {
					validComponent := func(name string) bool {
						if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
							return false
						}

						return c.dst.remote || runtime.GOOS != "windows" ||
							filepath.IsLocal(name) && !strings.ContainsAny(name, `\:<>"|?*`) &&
								strings.IndexFunc(name, func(r rune) bool { return r < ' ' }) < 0 &&
								strings.TrimRight(name, " .") == name
					}
					if suffix := c.Options.Backup; suffix != "" && (!validComponent("backup"+suffix) || strings.ContainsRune(suffix, '\\')) {
						return nil, nil, planError{fmt.Errorf("invalid backup suffix %q", suffix)}
					}

					var sources []string

					for _, source := range c.Sources {
						if !c.src.remote || !strings.ContainsAny(source, "*?[") {
							sources = append(sources, source)

							continue
						}

						var glob func(string) ([]string, error)

						glob = func(pattern string) ([]string, error) {
							dir, name := path.Split(pattern)
							switch dir {
							case "":
								dir = "."
							case "/":
							default:
								dir = strings.TrimSuffix(dir, "/")
							}

							dirs := []string{dir}
							if strings.ContainsAny(dir, `\*?[`) {
								if dir == pattern {
									return nil, path.ErrBadPattern
								}

								var err error

								dirs, err = glob(dir)
								if err != nil {
									return nil, err
								}
							}

							var matches []string

							for _, dir := range dirs {
								info, err := c.src.fs.Stat(dir)
								if err != nil {
									if canRetry && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
										return nil, fmt.Errorf("stat %s: %w", c.src.display(dir), err)
									}

									continue
								}

								if !info.IsDir() {
									continue
								}

								entries, err := c.src.readDir(dir)
								if err != nil {
									if canRetry && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
										return nil, fmt.Errorf("read directory %s: %w", c.src.display(dir), err)
									}

									continue
								}

								for _, entry := range entries {
									match, err := path.Match(name, entry.Name())
									if err != nil {
										return nil, err
									}

									if match {
										matches = append(matches, path.Join(dir, entry.Name()))
									}
								}
							}

							return matches, nil
						}

						matches, err := glob(source)
						if err != nil && !errors.Is(err, path.ErrBadPattern) {
							return nil, nil, err
						}

						if err != nil || len(matches) == 0 {
							return nil, nil, planError{fmt.Errorf("%s: no matches", c.src.display(source))}
						}

						sources = append(sources, matches...)
					}

					target := c.Target

					info, err := c.dst.fs.Stat(target)
					if err != nil && !errors.Is(err, fs.ErrNotExist) {
						if canRetry && !errors.Is(err, fs.ErrPermission) {
							return nil, nil, fmt.Errorf("stat %s: %w", c.dst.display(target), err)
						}

						return nil, nil, planError{err}
					}

					exists := err == nil
					targetDir := exists && info.IsDir()
					wantDir := len(sources) > 1 || strings.HasSuffix(target, "/") || !c.dst.remote && strings.HasSuffix(target, string(os.PathSeparator))

					p := &plan{}

					switch {
					case exists && !targetDir && wantDir:
						return nil, nil, planError{fmt.Errorf("%s: not a directory", c.dst.display(target))}
					case !exists && wantDir && !c.Options.Mkdir:
						return nil, nil, planError{fmt.Errorf("%s: no such directory (use --mkdir)", c.dst.display(target))}
					case !exists && wantDir:
						targetDir = true

						p.dirs = append(p.dirs, item{dst: target})
					}

					var errs []error

					for _, source := range sources {
						info, err := c.src.fs.Stat(source)
						if err != nil {
							if canRetry && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
								return nil, nil, fmt.Errorf("stat %s: %w", c.src.display(source), err)
							}

							errs = append(errs, err)

							continue
						}

						dst := target

						if targetDir {
							name := c.src.base(source)
							switch {
							case name == "." && info.IsDir() && c.Options.Recursive:
							case validComponent(name):
								dst = c.dst.child(target, name)
							default:
								errs = append(errs, fmt.Errorf("invalid destination component %q", name))

								continue
							}
						}

						switch {
						case info.IsDir() && c.Options.Recursive:
							identity, err := c.src.resolve(source)
							if err != nil {
								var terminal planError
								if canRetry && c.src.remote && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) && !errors.As(err, &terminal) {
									return nil, nil, fmt.Errorf("resolve %s: %w", c.src.display(source), err)
								}

								errs = append(errs, err)

								continue
							}

							skipped, err := c.walk(p, source, dst, info, identity, make(map[string]struct{}), validComponent, canRetry)
							if err != nil {
								return nil, nil, err
							}

							errs = append(errs, skipped...)
						case info.Mode().IsRegular():
							p.files = append(p.files, item{src: source, dst: dst, info: info})
						default:
							errs = append(errs, fmt.Errorf("%s: not a regular file", c.src.display(source)))
						}
					}

					if len(p.files) > 0 && (c.Options.Parallel > 1 || c.Options.Backup != "" || c.Options.staging() && c.Options.Resume) {
						parents := make(map[string]string)

						var resolveParent func(string) string

						resolveParent = func(name string) string {
							if resolved, found := parents[name]; found {
								return resolved
							}

							resolved, err := c.dst.resolve(name)
							if err != nil {
								resolved = c.dst.join(name)

								trimmed := strings.TrimRight(name, "/")
								if !c.dst.remote && runtime.GOOS == "windows" {
									trimmed = strings.TrimRight(trimmed, "\\/")
								}

								if parent := c.dst.dir(trimmed); trimmed != "" && name != "." && parent != name {
									resolved = c.dst.join(resolveParent(parent), c.dst.base(name))
								}
							}

							parents[name] = resolved

							return resolved
						}

						identityOf := func(name string) string {
							identity := c.dst.join(resolveParent(c.dst.dir(name)), c.dst.base(name))
							if !c.dst.remote && runtime.GOOS == "windows" {
								identity = strings.ToLower(identity)
							}

							return identity
						}
						destinations := make(map[string]string, len(p.files))

						occupied := make(map[string]string, len(p.files)+len(p.dirs))
						for _, d := range p.dirs {
							occupied[identityOf(d.dst)] = d.dst
						}

						for _, f := range p.files {
							occupied[identityOf(f.dst)] = f.dst
						}

						hardLinks := make(map[struct {
							size int64
							time time.Time
						}][]item)

						for _, f := range p.files {
							name := f.dst

							if !c.Options.staging() && c.Options.Backup == "" {
								for range 255 {
									info, err := c.dst.lstat(name)
									if err != nil || info.Mode()&fs.ModeSymlink == 0 {
										break
									}

									if resolved, err := c.dst.resolve(name); err == nil {
										name = resolved

										break
									}

									target, err := c.dst.readLink(name)
									if err != nil {
										break
									}

									absolute := path.IsAbs(target)
									if !c.dst.remote {
										absolute = filepath.IsAbs(target)
									}

									if !absolute {
										target = c.dst.child(resolveParent(c.dst.dir(name)), target)
									}

									name = target
								}
							}

							identity := identityOf(name)

							occupied[identity] = f.dst
							if previous, found := destinations[identity]; found && c.Options.Parallel > 1 {
								return nil, nil, planError{fmt.Errorf("duplicate destination: %s and %s", c.dst.display(previous), c.dst.display(f.dst))}
							}

							if c.Options.Parallel > 1 && !c.dst.remote && !c.Options.staging() && c.Options.Backup == "" {
								if info, err := c.dst.fs.Stat(f.dst); err == nil {
									key := struct {
										size int64
										time time.Time
									}{info.Size(), info.ModTime()}
									for _, previous := range hardLinks[key] {
										if os.SameFile(info, previous.info) {
											return nil, nil, planError{fmt.Errorf("duplicate destination: %s and %s", c.dst.display(previous.dst), c.dst.display(f.dst))}
										}
									}

									hardLinks[key] = append(hardLinks[key], item{dst: f.dst, info: info})
								} else if canRetry && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
									return nil, nil, fmt.Errorf("stat %s: %w", c.dst.display(f.dst), err)
								}
							}

							destinations[identity] = f.dst
						}

						auxiliary := make(map[string]struct{})

						for _, f := range p.files {
							var paths []string
							if c.Options.Backup != "" {
								paths = append(paths, f.dst+c.Options.Backup)
							}

							if c.Options.staging() && c.Options.Resume {
								paths = append(paths, c.dst.child(c.dst.dir(f.dst), "."+c.dst.base(f.dst)+".sshw.part"))
							}

							for _, name := range paths {
								key := identityOf(name)
								if previous, found := occupied[key]; found {
									return nil, nil, planError{fmt.Errorf("auxiliary path %s conflicts with destination %s", c.dst.display(name), c.dst.display(previous))}
								}

								if _, found := auxiliary[key]; found {
									return nil, nil, planError{fmt.Errorf("duplicate auxiliary path: %s", c.dst.display(name))}
								}

								auxiliary[key] = struct{}{}
							}
						}
					}

					return p, errs, nil
				}()
				if err != nil {
					return nil, 0, err
				}

				for _, err := range errs {
					t.warn("skipped", "", err)
				}

				p, pending, failures = planned, planned.files, len(errs)
			}

			if t.Options.DryRun {
				dry := p

				var flags []string
				if c.Options.Mkdir {
					flags = append(flags, "mkdir")
				}

				if c.Options.staging() {
					flags = append(flags, "atomic")
				}

				if c.Options.Backup != "" {
					flags = append(flags, "backup="+c.Options.Backup)
				}

				if c.Options.Chmod != nil {
					flags = append(flags, fmt.Sprintf("chmod=%04o", *c.Options.Chmod))
				}

				if c.Options.Chown != "" {
					flags = append(flags, "chown="+c.Options.Chown)
				}

				if c.Options.Validate != "" {
					flags = append(flags, "validate")
				}

				if c.Options.Checksum {
					flags = append(flags, "checksum")
				}

				if c.Options.Resume {
					flags = append(flags, "resume")
				}

				suffix := ""
				if len(flags) != 0 {
					suffix = " [" + strings.Join(flags, ",") + "]"
				}

				for _, d := range dry.dirs {
					if info, err := c.dst.fs.Stat(d.dst); err != nil || !info.IsDir() {
						if _, err := fmt.Fprintf(c.Out, "mkdir %s\n", c.dst.display(d.dst)); err != nil {
							return nil, failures, err
						}
					}
				}

				for _, f := range dry.files {
					if _, err := fmt.Fprintf(c.Out, "copy %s -> %s (%s)%s\n", c.src.display(f.src), c.dst.display(f.dst),
						formatBytes(f.info.Size()), suffix); err != nil {
						return nil, failures, err
					}
				}

				return nil, failures, nil
			}

			cur := p

			var dirErrs []error

			for i, d := range cur.dirs {
				if ctx.Err() != nil {
					break
				}

				info, err := c.dst.fs.Stat(d.dst)

				if ctx.Err() != nil {
					break
				}

				switch {
				case err == nil && info.IsDir():
					continue
				case err == nil:
					err = errors.New("not a directory")
				case c.Options.Mkdir:
					err = c.dst.fs.MkdirAll(d.dst)
				default:
					err = c.dst.fs.Mkdir(d.dst)
				}

				if err != nil {
					c.warn("mkdir failed", c.dst.display(d.dst), err)
					dirErrs = append(dirErrs, fmt.Errorf("mkdir %s: %w", c.dst.display(d.dst), err))
				} else if d.info != nil && c.Options.Preserve {
					if cur.createdDirs == nil {
						cur.createdDirs = make(map[int]struct{})
					}

					cur.createdDirs[i] = struct{}{}
				}
			}

			var total int64
			for _, f := range pending {
				total += f.info.Size()
			}

			prog := &progress{out: c.ErrOut, live: c.Live, files: len(pending), total: total, start: time.Now(), stop: make(chan struct{})}
			c.progress = prog

			if prog.live {
				prog.wg.Go(func() {
					ticker := time.NewTicker(200 * time.Millisecond)
					defer ticker.Stop()

					for {
						select {
						case <-prog.stop:
							return
						case <-ticker.C:
							prog.mu.Lock()

							done, elapsed := prog.done.Load(), time.Since(prog.start)
							rate := float64(done) / max(elapsed.Seconds(), 0.001)
							percent, eta := 100.0, "--:--"

							if prog.total > 0 {
								percent = float64(done) * 100 / float64(prog.total)
							}

							if rate > 0 && done < prog.total {
								remaining := time.Duration(float64(prog.total-done) / rate * float64(time.Second))
								eta = fmt.Sprintf("%02d:%02d", int(remaining.Minutes()), int(remaining.Seconds())%60)
							}

							_, _ = fmt.Fprintf(prog.out, "\r\x1b[K%d/%d files  %s / %s  %5.1f%%  %s/s  ETA %s",
								prog.completed.Load(), prog.files, formatBytes(done), formatBytes(prog.total), percent, formatBytes(int64(rate)), eta)

							prog.mu.Unlock()
						}
					}
				})
			}

			var (
				mu     sync.Mutex
				failed []item
				fatal  error
				wg     sync.WaitGroup
			)

			slots := make(chan struct{}, max(1, c.Options.Parallel))

		schedule:
			for _, f := range pending {
				select {
				case slots <- struct{}{}:
				case <-ctx.Done():
					break schedule
				}

				mu.Lock()
				stop := fatal != nil
				mu.Unlock()

				if stop || ctx.Err() != nil {
					<-slots

					break
				}

				wg.Go(func() {
					defer func() { <-slots }()

					err := ctx.Err()
					if err == nil {
						err = func() (err error) {
							o, dst := c.Options, c.dst.fs

							if err := ctx.Err(); err != nil {
								return err
							}

							existing, err := dst.Stat(f.dst)
							if err != nil && !errors.Is(err, fs.ErrNotExist) {
								return err
							}

							if existing != nil && existing.IsDir() {
								return errors.New("target is a directory")
							}

							staging, target, seed := o.staging(), f.dst, ""
							if existing != nil && !staging && !existing.Mode().IsRegular() {
								return errors.New("target is not a regular file")
							}

							if staging {
								target = c.dst.child(c.dst.dir(f.dst), "."+c.dst.base(f.dst)+".sshw-"+rand.Text()[:16]+".tmp")
								if o.Resume {
									part := c.dst.child(c.dst.dir(f.dst), "."+c.dst.base(f.dst)+".sshw.part")
									if _, err := c.dst.lstat(part); errors.Is(err, fs.ErrNotExist) {
										target = part
									} else if err != nil {
										return err
									} else {
										seed = part
									}
								}
							}

							backup := ""
							if o.Backup != "" && existing != nil {
								backup = f.dst + o.Backup
							}

							wroteTarget, backedUp := false, false

							if backup != "" && !staging {
								defer func() {
									if err != nil && backedUp {
										if wroteTarget {
											_ = dst.Remove(f.dst)
										}

										if rollbackErr := dst.Rename(backup, f.dst); rollbackErr != nil {
											err = planError{errors.Join(err, fmt.Errorf("rollback %s from %s failed; backup may still contain the original: %w", c.dst.display(f.dst), c.dst.display(backup), rollbackErr))}
										}
									}
								}()
							}

							if err := func() (err error) {
								size, offset := f.info.Size(), int64(0)

								in, err := c.src.fs.OpenFile(f.src, os.O_RDONLY)
								if err != nil {
									return err
								}

								defer func() { _ = in.Close() }()

								local, _ := in.(*os.File)

								checkLocalSize := func() error {
									if local == nil {
										return nil
									}

									info, err := local.Stat()
									if err != nil {
										return err
									}

									if info.Size() != size {
										return fmt.Errorf("source size changed from %d to %d bytes", size, info.Size())
									}

									if existing != nil && os.SameFile(info, existing) {
										return errors.New("source and destination are the same file")
									}

									return nil
								}
								if err := checkLocalSize(); err != nil {
									return err
								}

								if err := ctx.Err(); err != nil {
									return err
								}

								if o.Mkdir {
									if err := dst.MkdirAll(c.dst.dir(f.dst)); err != nil {
										return err
									}
								}

								if err := ctx.Err(); err != nil {
									return err
								}

								if backup != "" && !staging {
									if err := dst.Rename(f.dst, backup); err != nil {
										return fmt.Errorf("backup: %w", err)
									}

									backedUp = true
								}

								var out file

								retainPartial := false

								if staging {
									out, err = dst.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
									if err != nil {
										return err
									}
									defer func() {
										if err != nil && !retainPartial {
											_ = dst.Remove(target)
										}
									}()
									defer func() { err = errors.Join(err, out.Close()) }()

									if err := out.Chmod(0o600); err != nil {
										return err
									}
								}

								if o.Resume {
									name, stat := target, dst.Stat
									if staging {
										name, stat = seed, c.dst.lstat
									}

									if name != "" {
										if info, err := stat(name); err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= size {
											prefix, err := dst.OpenFile(name, os.O_RDONLY)
											if err != nil {
												return err
											}
											defer func() { _ = prefix.Close() }()

											want, got := make([]byte, 64<<10), make([]byte, 64<<10)

											for offset < info.Size() {
												if err := ctx.Err(); err != nil {
													return err
												}

												n := min(int64(len(want)), info.Size()-offset)
												_, srcErr := io.ReadFull(in, want[:n])

												_, dstErr := io.ReadFull(prefix, got[:n])
												if srcErr != nil || dstErr != nil || !bytes.Equal(want[:n], got[:n]) {
													offset = 0

													break
												}

												if staging {
													if written, err := out.Write(want[:n]); err != nil {
														return err
													} else if int64(written) != n {
														return io.ErrShortWrite
													}
												}

												offset += n
											}
										}
									}
								}

								if !staging && offset == size && offset != 0 {
									c.progress.done.Add(offset)

									return checkLocalSize()
								}

								if !staging {
									flags := os.O_WRONLY | os.O_CREATE
									if offset == 0 {
										flags |= os.O_TRUNC
									}

									out, err = dst.OpenFile(target, flags)
									if err != nil {
										return err
									}

									wroteTarget = true

									defer func() { err = errors.Join(err, out.Close()) }()
								}

								c.progress.done.Add(offset)

								retainPartial = staging && o.Resume && seed == ""

								if _, err := out.Seek(offset, io.SeekStart); err != nil {
									return err
								}

								if local != nil {
									n, err := io.Copy(out, &meterReader{SectionReader: io.NewSectionReader(local, offset, size-offset), ctx: ctx, p: c.progress})
									if err != nil {
										return err
									}

									if n != size-offset {
										return fmt.Errorf("source size changed: read %d of %d remaining bytes", n, size-offset)
									}

									return checkLocalSize()
								}

								if _, err := in.Seek(offset, io.SeekStart); err != nil {
									return err
								}

								_, err = io.Copy(&meterWriter{w: out, ctx: ctx, p: c.progress}, in)

								return err
							}(); err != nil {
								return err
							}

							if staging {
								defer func() {
									if err != nil {
										_ = dst.Remove(target)
									}
								}()
							}

							if mismatch, err := c.verify(ctx, f, target); err != nil {
								if mismatch && wroteTarget && backup == "" && ctx.Err() == nil {
									_ = dst.Remove(target)
								}

								return err
							}

							if err := ctx.Err(); err != nil {
								return err
							}

							mode := c.sourcePerm(f.info)
							if existing != nil && !o.Preserve {
								mode = existing.Mode().Perm()
							}

							if o.Chmod != nil {
								mode = *o.Chmod
							}

							if err := dst.Chmod(target, mode); err != nil && (staging || o.Chmod != nil || o.Preserve) {
								return fmt.Errorf("chmod: %w", err)
							}

							switch {
							case o.Chown != "":
								uid, gid, oerr := func() (int, int, error) {
									c.ownerOnce.Do(func() {
										name, group, _ := strings.Cut(c.Options.Chown, ":")
										c.uid, c.gid = -1, -1

										if name != "" {
											c.uid, c.ownerErr = c.lookup(name, "/etc/passwd", func(n string) (string, error) {
												u, err := user.Lookup(n)
												if err != nil {
													return "", err
												}

												return u.Uid, nil
											})
										}

										if group != "" && c.ownerErr == nil {
											c.gid, c.ownerErr = c.lookup(group, "/etc/group", func(n string) (string, error) {
												g, err := user.LookupGroup(n)
												if err != nil {
													return "", err
												}

												return g.Gid, nil
											})
										}
									})

									if c.ownerErr != nil {
										return 0, 0, c.ownerErr
									}

									if c.uid >= 0 && c.gid >= 0 {
										return c.uid, c.gid, nil
									}

									info, err := c.dst.fs.Stat(target)
									if err != nil {
										return 0, 0, err
									}

									uid, gid, ok := fileOwner(info)
									if !ok {
										return 0, 0, errors.New("ownership is not supported on this file system")
									}

									if c.uid >= 0 {
										uid = c.uid
									}

									if c.gid >= 0 {
										gid = c.gid
									}

									return uid, gid, nil
								}()
								if oerr == nil {
									oerr = dst.Chown(target, uid, gid)
								}

								if oerr != nil {
									return fmt.Errorf("chown: %w", oerr)
								}
							case staging && existing != nil:
								if uid, gid, ok := fileOwner(existing); ok {
									if info, err := dst.Stat(target); err == nil {
										if cuid, cgid, ok := fileOwner(info); ok && (cuid != uid || cgid != gid) {
											_ = dst.Chown(target, uid, gid)
										}
									}
								}
							}

							if o.Preserve {
								if err := dst.Chtimes(target, accessTime(f.info), f.info.ModTime()); err != nil {
									return fmt.Errorf("preserve times: %w", err)
								}
							}

							if !staging {
								return nil
							}

							if o.Validate != "" {
								quoted, variable := "'"+strings.ReplaceAll(target, "'", `'\''`)+"'", ""
								if !c.dst.remote && runtime.GOOS == "windows" {
									variable = "SSHW_VALIDATE_" + rand.Text()
									quoted = `"%` + variable + `%"`
								}

								command := o.Validate
								if strings.Contains(command, "%s") {
									command = strings.ReplaceAll(command, "%s", quoted)
								} else {
									command += " " + quoted
								}

								var verr error
								if c.dst.remote {
									verr = c.Exec(ctx, command)
								} else {
									cmd := shellCommand(ctx, command)

									cmd.WaitDelay = 2 * time.Second
									if variable != "" {
										cmd.Env = append(cmd.Environ(), variable+"="+target)
									}

									output, outErr := cmd.CombinedOutput()
									if outErr != nil {
										verr = fmt.Errorf("%w: %s", outErr, strings.TrimSpace(string(output)))
									}
								}

								if verr != nil {
									return fmt.Errorf("validate: %w", verr)
								}

								if o.Checksum {
									if _, err := c.verify(ctx, f, target); err != nil {
										return fmt.Errorf("after validation: %w", err)
									}
								}
							}

							if err := ctx.Err(); err != nil {
								return err
							}

							if backup != "" {
								temporary := c.dst.child(c.dst.dir(f.dst), ".sshw-"+rand.Text()+".bak")
								if err := dst.Link(f.dst, temporary); err != nil {
									return fmt.Errorf("backup: %w", err)
								}
								defer func() { _ = dst.Remove(temporary) }()

								if err := dst.Rename(temporary, backup); err != nil {
									return fmt.Errorf("backup: %w", err)
								}
							}

							if err := ctx.Err(); err != nil {
								return err
							}

							if err := dst.Rename(target, f.dst); err != nil {
								return err
							}

							return nil
						}()
					}

					if err == nil {
						c.progress.completed.Add(1)

						return
					}

					mu.Lock()

					failed = append(failed, f)

					var terminal planError
					if errors.As(err, &terminal) {
						fatal = errors.Join(fatal, terminal)
					}
					mu.Unlock()

					c.progress.clear()
					c.warn("copy failed", c.dst.display(f.dst), err)
				})
			}

			wg.Wait()

			if c.Options.Preserve {
				cur.preservePending = false
				for i, d := range slices.Backward(cur.dirs) {
					if d.info != nil {
						if (len(failed) != 0 || len(dirErrs) != 0) && canRetry && fatal == nil && ctx.Err() == nil {
							cur.preservePending = true

							break
						}

						if err := c.dst.fs.Chtimes(d.dst, accessTime(d.info), d.info.ModTime()); err != nil {
							c.warn("preserve directory times failed", c.dst.display(d.dst), err)
						}

						if _, created := cur.createdDirs[i]; created {
							if err := c.dst.fs.Chmod(d.dst, c.sourcePerm(d.info)); err != nil {
								c.warn("chmod failed", c.dst.display(d.dst), err)
							}

							delete(cur.createdDirs, i)
						}
					}
				}
			}

			close(prog.stop)
			prog.wg.Wait()
			prog.clear()

			elapsed := time.Since(prog.start)
			summary := fmt.Sprintf("%d/%d files, %s in %s (%s/s)", prog.completed.Load(), prog.files, formatBytes(prog.done.Load()),
				elapsed.Round(time.Millisecond), formatBytes(int64(float64(prog.done.Load())/max(elapsed.Seconds(), 0.001))))

			if !c.Options.Quiet {
				_, _ = fmt.Fprintln(c.ErrOut, summary)
			}

			return failed, failures, errors.Join(append(dirErrs, fatal)...)
		}()
		failed += planFailures
		pending = left

		if canceled := ctx.Err(); canceled != nil {
			if !errors.Is(err, canceled) {
				err = errors.Join(err, canceled)
			}

			return 1, err
		}

		var fatal planError
		if err == nil && len(pending) == 0 || errors.As(err, &fatal) || attempt >= t.Options.Retry {
			switch {
			case err != nil:
				return 1, err
			case failed+len(pending) != 0:
				return 1, fmt.Errorf("%d files failed", failed+len(pending))
			default:
				return 0, nil
			}
		}

		delay := time.Duration(attempt+1) * time.Second
		if t.wait != nil {
			delay = t.wait(attempt)
		}

		fields := []caelum.Field{caelum.Int("attempt", attempt+2), caelum.Int("attempts", t.Options.Retry+1)}
		if err != nil {
			fields = append(fields, caelum.Err(err))
		}

		_ = caelum.Warn("retrying transfer", fields...)

		select {
		case <-ctx.Done():
			if p != nil && p.preservePending {
				return 1, fmt.Errorf("directory metadata was not finalized: %w", ctx.Err())
			}

			return 1, ctx.Err()
		case <-time.After(delay):
		}
	}
}

func (t *Transfer) warn(message, file string, err error) {
	fields := []caelum.Field{}
	if file != "" {
		fields = append(fields, caelum.String("file", file))
	}

	if err != nil {
		fields = append(fields, caelum.Err(err))
	}

	_ = caelum.Warn(message, fields...)
}

type planError struct{ error }

func (e planError) Unwrap() error { return e.error }

func (c *copier) walk(p *plan, src, dst string, info fs.FileInfo, identity string, ancestors map[string]struct{}, validComponent func(string) bool, canRetry bool) ([]error, error) {
	if _, seen := ancestors[identity]; seen {
		return []error{fmt.Errorf("%s: directory symlink cycle", c.src.display(src))}, nil
	}

	ancestors[identity] = struct{}{}
	defer delete(ancestors, identity)

	p.dirs = append(p.dirs, item{src: src, dst: dst, info: info})

	entries, err := c.src.readDir(src)
	if err != nil {
		if canRetry && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
			return nil, fmt.Errorf("read directory %s: %w", c.src.display(src), err)
		}

		return []error{err}, nil
	}

	var errs []error

	for _, entry := range entries {
		name := entry.Name()
		if !validComponent(name) || !c.src.remote && c.src.base(name) != name {
			errs = append(errs, fmt.Errorf("invalid directory entry %q", name))

			continue
		}

		child, target := c.src.child(src, name), c.dst.child(dst, name)

		isLink := entry.Mode()&fs.ModeSymlink != 0
		if isLink {
			if entry, err = c.src.fs.Stat(child); err != nil {
				if canRetry && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
					return nil, fmt.Errorf("stat %s: %w", c.src.display(child), err)
				}

				errs = append(errs, err)

				continue
			}
		}

		switch {
		case entry.IsDir():
			childIdentity := c.src.join(identity, c.src.base(child))
			if isLink {
				childIdentity, err = c.src.resolve(child)
				if err != nil {
					var terminal planError
					if canRetry && c.src.remote && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) && !errors.As(err, &terminal) {
						return nil, fmt.Errorf("resolve %s: %w", c.src.display(child), err)
					}

					errs = append(errs, err)

					continue
				}
			}

			skipped, err := c.walk(p, child, target, entry, childIdentity, ancestors, validComponent, canRetry)
			if err != nil {
				return nil, err
			}

			errs = append(errs, skipped...)
		case entry.Mode().IsRegular():
			p.files = append(p.files, item{src: child, dst: target, info: entry})
		default:
			errs = append(errs, fmt.Errorf("%s: not a regular file", c.src.display(child)))
		}
	}

	return errs, nil
}

func (c *copier) verify(ctx context.Context, f item, target string) (mismatch bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}

	info, err := c.dst.fs.Stat(target)
	if err != nil {
		return false, err
	}

	if info.Size() != f.info.Size() {
		return true, fmt.Errorf("size mismatch: wrote %d of %d bytes (source changed?)", info.Size(), f.info.Size())
	}

	if !c.Options.Checksum {
		return false, nil
	}

	want, err := digest(ctx, c.src.fs, f.src)
	if err != nil {
		return false, err
	}

	got, err := digest(ctx, c.dst.fs, target)
	if err != nil {
		return false, err
	}

	if !bytes.Equal(want, got) {
		return true, errors.New("SHA-256 mismatch")
	}

	return false, nil
}

func (c *copier) sourcePerm(info fs.FileInfo) fs.FileMode {
	if !c.src.remote && runtime.GOOS == "windows" {
		return info.Mode().Perm() & 0o755
	}

	return info.Mode().Perm()
}

func (c *copier) lookup(name, database string, local func(string) (string, error)) (int, error) {
	if id, err := strconv.Atoi(name); err == nil && id >= 0 {
		return id, nil
	}

	if !c.dst.remote {
		id, err := local(name)
		if err != nil {
			return 0, err
		}

		return strconv.Atoi(id)
	}

	f, err := c.dst.fs.OpenFile(database, os.O_RDONLY)
	if err != nil {
		return 0, err
	}

	defer func() { _ = f.Close() }()

	const limit = 16 << 20

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return 0, err
	}

	if len(data) > limit {
		return 0, fmt.Errorf("%s exceeds %d bytes", database, limit)
	}

	for line := range strings.Lines(string(data)) {
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) > 2 && fields[0] == name {
			return strconv.Atoi(fields[2])
		}
	}

	return 0, fmt.Errorf("%s: unknown name %q", database, name)
}

func digest(ctx context.Context, fsys fileSystem, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	f, err := fsys.OpenFile(name, os.O_RDONLY)
	if err != nil {
		return nil, err
	}

	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(&meterWriter{w: h, ctx: ctx}, f); err != nil {
		return nil, err
	}

	return h.Sum(nil), nil
}

func fileOwner(info fs.FileInfo) (int, int, bool) {
	if st, ok := info.Sys().(*sftp.FileStat); ok {
		return int(st.UID), int(st.GID), true
	}

	return localOwner(info)
}

func accessTime(info fs.FileInfo) time.Time {
	if st, ok := info.Sys().(*sftp.FileStat); ok {
		return st.AccessTime()
	}

	return info.ModTime()
}

type meterReader struct {
	*io.SectionReader

	ctx context.Context //nolint:containedctx
	p   *progress
}

func (m *meterReader) Read(b []byte) (int, error) {
	if err := m.ctx.Err(); err != nil {
		return 0, err
	}

	n, err := m.SectionReader.Read(b)
	m.p.done.Add(int64(n))

	return n, err
}

type meterWriter struct {
	w   io.Writer
	ctx context.Context //nolint:containedctx
	p   *progress
}

func (m *meterWriter) Write(b []byte) (int, error) {
	if err := m.ctx.Err(); err != nil {
		return 0, err
	}

	n, err := m.w.Write(b)
	if m.p != nil {
		m.p.done.Add(int64(n))
	}

	return n, err
}

type progress struct {
	out       io.Writer
	live      bool
	files     int
	total     int64
	start     time.Time
	done      atomic.Int64
	completed atomic.Int64

	mu   sync.Mutex
	stop chan struct{}
	wg   sync.WaitGroup
}

func (p *progress) clear() {
	if !p.live {
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	_, _ = fmt.Fprint(p.out, "\r\x1b[K")
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}

	value, suffix := float64(n), "KMGTPE"

	i := -1
	for value >= unit && i < len(suffix)-1 {
		value /= unit
		i++
	}

	return fmt.Sprintf("%.1f %ciB", value, suffix[i])
}
