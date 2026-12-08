package scp

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"os/user"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sn0wo2/caelum"
	"github.com/pkg/sftp"
	"golang.org/x/term"
)

type item struct {
	src, dst string
	info     fs.FileInfo
}

type plan struct {
	dirs  []item
	files []item
}

type transfer struct {
	opts    *options
	upload  bool
	label   string
	sources []string
	target  string
	dial    func(ctx context.Context) (*sftp.Client, func() error, error)
	exec    func(ctx context.Context, command string) error
	out     io.Writer
	errOut  io.Writer
	live    bool
	wait    func(attempt int) time.Duration
}

type copier struct {
	*transfer

	src, dst endpoint
	progress *progress

	ownerOnce sync.Once
	uid, gid  int
	ownerErr  error
}

func (o *options) runTransfer(env Environment, override string) (int, error) {
	if len(o.unsupported) != 0 {
		return 1, fmt.Errorf("scp options %s are not supported with sshw transfer options", strings.Join(o.unsupported, " "))
	}

	if len(o.operands) < 2 {
		return 1, errors.New("transfer mode needs SOURCE... TARGET")
	}

	locations := make([]location, len(o.operands))
	for i, operand := range o.operands {
		l, err := parseLocation(operand)
		if err != nil {
			return 1, err
		}

		if l.remote() {
			if l.path, err = remotePath(l.path); err != nil {
				return 1, err
			}
		}

		locations[i] = l
	}

	sources, target := locations[:len(locations)-1], locations[len(locations)-1]

	peer, upload := target, target.remote()
	if !upload {
		peer = sources[0]
	}

	t := &transfer{
		opts: o, upload: upload, out: os.Stdout, errOut: os.Stderr, target: target.path,
		live: !o.quiet && term.IsTerminal(int(os.Stderr.Fd())),
	}

	for _, source := range sources {
		if source.remote() == upload || !upload && source.identity() != peer.identity() {
			return 1, errors.New("transfer mode copies between local paths and a single remote host")
		}

		t.sources = append(t.sources, source.path)
	}

	if !peer.remote() {
		return 1, errors.New("transfer mode needs a remote SOURCE or TARGET")
	}

	executable, err := env.SSHPath(peer.host)
	if err != nil {
		return 1, err
	}

	if override != "" {
		executable = override
	}

	auth, cfg, err := env.Load()
	if err != nil {
		return 1, err
	}

	r := &remote{
		executable: cmp.Or(executable, "ssh"), options: slices.Clone(o.sshOptions), host: peer.host,
		quiet: o.quiet || env.Quiet, auth: auth, cfg: cfg, interrupts: make(chan os.Signal, 2),
	}

	if peer.user != "" {
		r.options = append(r.options, "-l", peer.user)
	}

	if port := cmp.Or(peer.port, o.port); port != "" {
		r.options = append(r.options, "-p", port)
	}

	if o.sudoUser != "" {
		r.sudo = newSudo(o.sudoUser)
	}

	r.sftp = []sftp.ClientOption{sftp.UseConcurrentWrites(!o.resume)}
	if o.buffer != 0 {
		r.sftp = append(r.sftp, sftp.MaxPacketUnchecked(o.buffer))
	}

	if o.requests != 0 {
		r.sftp = append(r.sftp, sftp.MaxConcurrentRequestsPerFile(o.requests))
	}

	t.label, t.dial, t.exec = peer.host+":", r.dial, r.run

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	signal.Notify(r.interrupts, os.Interrupt)
	defer signal.Stop(r.interrupts)

	go func() {
		if _, ok := <-r.interrupts; ok {
			cancel()

			_ = caelum.Warn("interrupted, cleaning up; interrupt again to exit now")

			<-r.interrupts
			os.Exit(130)
		}
	}()

	code, err := t.run(ctx)
	if ctx.Err() != nil {
		return 130, errors.Join(err, ctx.Err())
	}

	return code, err
}

func (t *transfer) run(ctx context.Context) (int, error) {
	var (
		p       *plan
		pending []item
		failed  int
	)

	for attempt := 0; ; attempt++ {
		left, planFailures, err := t.attempt(ctx, &p, pending)
		failed += planFailures
		pending = left

		var fatal planError
		if err == nil && len(pending) == 0 || errors.As(err, &fatal) || ctx.Err() != nil || attempt >= t.opts.retry {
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

		fields := []caelum.Field{caelum.Int("attempt", attempt+2), caelum.Int("attempts", t.opts.retry+1)}
		if err != nil {
			fields = append(fields, caelum.Err(err))
		}

		_ = caelum.Warn("retrying transfer", fields...)

		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
	}
}

func (t *transfer) attempt(ctx context.Context, p **plan, pending []item) ([]item, int, error) {
	client, closeClient, err := t.dial(ctx)
	if err != nil {
		return pending, 0, err
	}

	defer func() { _ = closeClient() }()

	c := &copier{transfer: t, src: localEndpoint(), dst: remoteEndpoint(client, t.label)}
	if !t.upload {
		c.src, c.dst = c.dst, c.src
	}

	failures := 0

	if *p == nil {
		planned, errs, err := c.plan()
		if err != nil {
			return nil, 0, planError{err}
		}

		for _, err := range errs {
			t.warn("skipped", "", err)
		}

		*p, pending, failures = planned, planned.files, len(errs)
	}

	if t.opts.dryRun {
		return nil, failures, c.describe(*p)
	}

	return c.execute(ctx, *p, pending), failures, nil
}

func (t *transfer) warn(message, file string, err error) {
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

func (c *copier) plan() (*plan, []error, error) {
	var sources []string

	for _, source := range c.sources {
		if c.src.glob == nil || !strings.ContainsAny(source, "*?[") {
			sources = append(sources, source)

			continue
		}

		matches, err := c.src.glob(source)
		if err != nil || len(matches) == 0 {
			return nil, nil, fmt.Errorf("%s: no matches", c.src.display(source))
		}

		sources = append(sources, matches...)
	}

	target := c.target

	info, err := c.dst.fs.Stat(target)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}

	exists := err == nil
	targetDir := exists && info.IsDir()
	wantDir := len(sources) > 1 || strings.HasSuffix(target, "/") || !c.dst.remote && strings.HasSuffix(target, string(os.PathSeparator))

	p := &plan{}

	switch {
	case exists && !targetDir && wantDir:
		return nil, nil, fmt.Errorf("%s: not a directory", c.dst.display(target))
	case !exists && wantDir && !c.opts.mkdir:
		return nil, nil, fmt.Errorf("%s: no such directory (use --mkdir)", c.dst.display(target))
	case !exists && wantDir:
		targetDir = true

		p.dirs = append(p.dirs, item{dst: target})
	}

	var errs []error

	for _, source := range sources {
		info, err := c.src.fs.Stat(source)
		if err != nil {
			errs = append(errs, err)

			continue
		}

		dst := target
		if targetDir {
			dst = c.dst.join(target, c.src.base(source))
		}

		switch {
		case info.IsDir() && c.opts.recursive:
			errs = append(errs, c.walk(p, source, dst, info)...)
		case info.Mode().IsRegular():
			p.files = append(p.files, item{src: source, dst: dst, info: info})
		default:
			errs = append(errs, fmt.Errorf("%s: not a regular file", c.src.display(source)))
		}
	}

	return p, errs, nil
}

func (c *copier) walk(p *plan, src, dst string, info fs.FileInfo) []error {
	p.dirs = append(p.dirs, item{src: src, dst: dst, info: info})

	entries, err := c.src.readDir(src)
	if err != nil {
		return []error{err}
	}

	var errs []error

	for _, entry := range entries {
		child, target := c.src.join(src, entry.Name()), c.dst.join(dst, entry.Name())

		if entry.Mode()&fs.ModeSymlink != 0 {
			if entry, err = c.src.fs.Stat(child); err != nil {
				errs = append(errs, err)

				continue
			}
		}

		switch {
		case entry.IsDir() && entry.Mode()&fs.ModeSymlink == 0 && !slices.ContainsFunc(p.dirs, func(d item) bool { return d.src == child }):
			errs = append(errs, c.walk(p, child, target, entry)...)
		case entry.Mode().IsRegular():
			p.files = append(p.files, item{src: child, dst: target, info: entry})
		default:
			errs = append(errs, fmt.Errorf("%s: not a regular file", c.src.display(child)))
		}
	}

	return errs
}

func (c *copier) describe(p *plan) error {
	var flags []string
	if c.opts.mkdir {
		flags = append(flags, "mkdir")
	}

	if c.opts.staging() {
		flags = append(flags, "atomic")
	}

	if c.opts.backup != "" {
		flags = append(flags, "backup="+c.opts.backup)
	}

	if c.opts.chmod != nil {
		flags = append(flags, fmt.Sprintf("chmod=%04o", *c.opts.chmod))
	}

	if c.opts.chown != "" {
		flags = append(flags, "chown="+c.opts.chown)
	}

	if c.opts.validate != "" {
		flags = append(flags, "validate")
	}

	if c.opts.checksum {
		flags = append(flags, "checksum")
	}

	if c.opts.resume {
		flags = append(flags, "resume")
	}

	suffix := ""
	if len(flags) != 0 {
		suffix = " [" + strings.Join(flags, ",") + "]"
	}

	for _, d := range p.dirs {
		if info, err := c.dst.fs.Stat(d.dst); err != nil || !info.IsDir() {
			if _, err := fmt.Fprintf(c.out, "mkdir %s\n", c.dst.display(d.dst)); err != nil {
				return err
			}
		}
	}

	for _, f := range p.files {
		if _, err := fmt.Fprintf(c.out, "copy %s -> %s (%s)%s\n", c.src.display(f.src), c.dst.display(f.dst),
			formatBytes(f.info.Size()), suffix); err != nil {
			return err
		}
	}

	return nil
}

func (c *copier) execute(ctx context.Context, p *plan, pending []item) []item {
	for _, d := range p.dirs {
		if err := c.makeDir(d); err != nil {
			c.warn("mkdir failed", c.dst.display(d.dst), err)
		}
	}

	var total int64
	for _, f := range pending {
		total += f.info.Size()
	}

	c.progress = startProgress(c.errOut, c.live, len(pending), total)

	var (
		mu     sync.Mutex
		failed []item
		wg     sync.WaitGroup
	)

	slots := make(chan struct{}, c.opts.parallel)

	for _, f := range pending {
		slots <- struct{}{}

		wg.Go(func() {
			defer func() { <-slots }()

			err := ctx.Err()
			if err == nil {
				err = c.copyFile(ctx, f)
			}

			if err == nil {
				c.progress.fileDone()

				return
			}

			mu.Lock()

			failed = append(failed, f)
			mu.Unlock()

			c.progress.clear()
			c.warn("copy failed", c.dst.display(f.dst), err)
		})
	}

	wg.Wait()

	if c.opts.preserve {
		for _, d := range slices.Backward(p.dirs) {
			if d.info != nil {
				_ = c.dst.fs.Chtimes(d.dst, accessTime(d.info), d.info.ModTime())
			}
		}
	}

	if summary := c.progress.finish(); !c.opts.quiet {
		_, _ = fmt.Fprintln(c.errOut, summary)
	}

	return failed
}

func (c *copier) makeDir(d item) error {
	info, err := c.dst.fs.Stat(d.dst)

	switch {
	case err == nil && info.IsDir():
		return nil
	case err == nil:
		return errors.New("not a directory")
	case c.opts.mkdir:
		err = c.dst.fs.MkdirAll(d.dst)
	default:
		err = c.dst.fs.Mkdir(d.dst)
	}

	if err == nil && d.info != nil && c.opts.preserve {
		err = c.dst.fs.Chmod(d.dst, c.sourcePerm(d.info))
	}

	return err
}

func (c *copier) copyFile(ctx context.Context, f item) (err error) {
	o, dst := c.opts, c.dst.fs

	if o.mkdir {
		if err := dst.MkdirAll(c.dst.dir(f.dst)); err != nil {
			return err
		}
	}

	existing, err := dst.Stat(f.dst)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	if existing != nil && existing.IsDir() {
		return errors.New("target is a directory")
	}

	staging, target := o.staging(), f.dst
	if staging {
		target = c.dst.join(c.dst.dir(f.dst), "."+c.dst.base(f.dst)+".sshw.part")
		if !o.resume {
			target = c.dst.join(c.dst.dir(f.dst), "."+c.dst.base(f.dst)+".sshw-"+rand.Text()[:8]+".tmp")
		}
	}

	backup, restore := "", func() {}
	if o.backup != "" && existing != nil {
		backup = f.dst + o.backup
	}

	if backup != "" && !staging {
		if err := dst.Rename(f.dst, backup); err != nil {
			return fmt.Errorf("backup: %w", err)
		}

		restore = func() {
			_ = dst.Remove(f.dst)
			_ = dst.Rename(backup, f.dst)
		}
	}

	keep := false

	defer func() {
		switch {
		case err == nil:
		case staging && !keep:
			_ = dst.Remove(target)
		case !staging:
			restore()
		}
	}()

	if keep, err = c.write(ctx, f, target, staging); err != nil {
		return err
	}

	keep = false

	if err := c.verify(f, target); err != nil {
		if !staging && backup == "" {
			_ = dst.Remove(target)
		}

		return err
	}

	if err := c.apply(f, target, existing, staging); err != nil {
		return err
	}

	if !staging {
		return nil
	}

	if o.validate != "" {
		if err := c.validate(ctx, target); err != nil {
			return fmt.Errorf("validate: %w", err)
		}
	}

	if backup != "" {
		if err := dst.Remove(backup); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("backup: %w", err)
		}

		if err := dst.Link(f.dst, backup); err != nil {
			if err := dst.Rename(f.dst, backup); err != nil {
				return fmt.Errorf("backup: %w", err)
			}

			restore = func() { _ = dst.Rename(backup, f.dst) }
		}
	}

	if err := dst.Rename(target, f.dst); err != nil {
		restore()

		return err
	}

	return nil
}

func (c *copier) write(ctx context.Context, f item, target string, staging bool) (bool, error) {
	size, offset := f.info.Size(), int64(0)

	if c.opts.resume {
		if info, err := c.dst.fs.Stat(target); err == nil && info.Mode().IsRegular() && info.Size() <= size {
			offset = info.Size()
		}
	}

	c.progress.add(offset)

	if offset == size && offset != 0 {
		return c.opts.resume, nil
	}

	flags := os.O_WRONLY | os.O_CREATE
	if offset == 0 {
		flags |= os.O_TRUNC
	}

	out, err := c.dst.fs.OpenFile(target, flags)
	if err != nil {
		return false, err
	}

	if staging {
		if err := out.Chmod(0o600); err != nil {
			_ = out.Close()

			return false, err
		}
	}

	in, err := c.src.fs.OpenFile(f.src, os.O_RDONLY)
	if err != nil {
		_ = out.Close()

		return false, err
	}

	err = c.stream(ctx, in, out, offset, size)

	_ = in.Close()

	return c.opts.resume, errors.Join(err, out.Close())
}

func (c *copier) stream(ctx context.Context, in, out file, offset, size int64) error {
	if _, err := out.Seek(offset, io.SeekStart); err != nil {
		return err
	}

	if local, ok := in.(*os.File); ok {
		_, err := io.Copy(out, &meterReader{SectionReader: io.NewSectionReader(local, offset, size-offset), ctx: ctx, p: c.progress})

		return err
	}

	if _, err := in.Seek(offset, io.SeekStart); err != nil {
		return err
	}

	_, err := io.Copy(&meterWriter{w: out, ctx: ctx, p: c.progress}, in)

	return err
}

func (c *copier) verify(f item, target string) error {
	info, err := c.dst.fs.Stat(target)
	if err != nil {
		return err
	}

	if info.Size() != f.info.Size() {
		return fmt.Errorf("size mismatch: wrote %d of %d bytes (source changed?)", info.Size(), f.info.Size())
	}

	if !c.opts.checksum {
		return nil
	}

	want, err := digest(c.src.fs, f.src)
	if err != nil {
		return err
	}

	got, err := digest(c.dst.fs, target)
	if err != nil {
		return err
	}

	if !bytes.Equal(want, got) {
		return errors.New("SHA-256 mismatch")
	}

	return nil
}

func (c *copier) apply(f item, target string, existing fs.FileInfo, staging bool) error {
	o, dst := c.opts, c.dst.fs

	mode := c.sourcePerm(f.info)
	if existing != nil && !o.preserve {
		mode = existing.Mode().Perm()
	}

	if o.chmod != nil {
		mode = *o.chmod
	}

	if err := dst.Chmod(target, mode); err != nil && (staging || o.chmod != nil || o.preserve) {
		return fmt.Errorf("chmod: %w", err)
	}

	switch {
	case o.chown != "":
		uid, gid, err := c.owner(target)
		if err == nil {
			err = dst.Chown(target, uid, gid)
		}

		if err != nil {
			return fmt.Errorf("chown: %w", err)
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

	if o.preserve {
		if err := dst.Chtimes(target, accessTime(f.info), f.info.ModTime()); err != nil {
			return fmt.Errorf("preserve times: %w", err)
		}
	}

	return nil
}

func (c *copier) validate(ctx context.Context, target string) error {
	if c.dst.remote {
		return c.exec(ctx, expand(c.opts.validate, quote(target)))
	}

	output, err := shellCommand(ctx, expand(c.opts.validate, shellQuote(target))).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(output)))
	}

	return nil
}

func (c *copier) sourcePerm(info fs.FileInfo) fs.FileMode {
	if !c.src.remote && runtime.GOOS == "windows" {
		return info.Mode().Perm() & 0o755
	}

	return info.Mode().Perm()
}

func (c *copier) owner(target string) (int, int, error) {
	c.ownerOnce.Do(func() {
		name, group, _ := strings.Cut(c.opts.chown, ":")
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

	data, err := io.ReadAll(io.LimitReader(f, 16<<20))
	if err != nil {
		return 0, err
	}

	for line := range strings.Lines(string(data)) {
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) > 2 && fields[0] == name {
			return strconv.Atoi(fields[2])
		}
	}

	return 0, fmt.Errorf("%s: unknown name %q", database, name)
}

func digest(fsys fileSystem, name string) ([]byte, error) {
	f, err := fsys.OpenFile(name, os.O_RDONLY)
	if err != nil {
		return nil, err
	}

	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}

	return h.Sum(nil), nil
}

func expand(command, path string) string {
	if strings.Contains(command, "%s") {
		return strings.ReplaceAll(command, "%s", path)
	}

	return command + " " + path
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

	ctx context.Context //nolint:containedctx // cancels in-flight copies on interrupt.
	p   *progress
}

func (m *meterReader) Read(b []byte) (int, error) {
	if err := m.ctx.Err(); err != nil {
		return 0, err
	}

	n, err := m.SectionReader.Read(b)
	m.p.add(int64(n))

	return n, err
}

type meterWriter struct {
	w   io.Writer
	ctx context.Context //nolint:containedctx // cancels in-flight copies on interrupt.
	p   *progress
}

func (m *meterWriter) Write(b []byte) (int, error) {
	if err := m.ctx.Err(); err != nil {
		return 0, err
	}

	n, err := m.w.Write(b)
	m.p.add(int64(n))

	return n, err
}
