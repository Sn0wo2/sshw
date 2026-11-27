package session

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Sn0wo2/sshw/internal/session/local"
	"github.com/Sn0wo2/sshw/internal/session/protocol"
	"github.com/Sn0wo2/sshw/pkg/plugin"

	"github.com/gofrs/flock"
)

type daemon struct {
	auth     plugin.Authentication
	mu       sync.Mutex
	sessions map[string]*session
	attached map[*session]bool
	listener net.Listener
	active   int
	stopping bool
}

func Serve(auth plugin.Authentication) error {
	socket, err := local.SocketPath()
	if err != nil {
		return err
	}
	lockPath, err := local.LockPath()
	if err != nil {
		return err
	}
	lock := flock.New(lockPath)
	acquired, err := lock.TryLock()
	if err != nil || !acquired {
		return err
	}
	defer lock.Close()
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	defer os.Remove(socket)
	d := daemon{auth: auth, sessions: make(map[string]*session), attached: make(map[*session]bool), listener: listener}
	startup := time.AfterFunc(10*time.Second, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.stopIfIdle()
	})
	defer startup.Stop()
	var handlers sync.WaitGroup
	for {
		conn, err := listener.Accept()
		if err != nil {
			handlers.Wait()
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		d.mu.Lock()
		if d.stopping {
			d.mu.Unlock()
			_ = conn.Close()
			continue
		}
		d.active++
		d.mu.Unlock()
		handlers.Go(func() {
			defer func() {
				_ = conn.Close()
				d.mu.Lock()
				defer d.mu.Unlock()
				d.active--
				d.stopIfIdle()
			}()
			d.handle(conn)
		})
	}
}

func (d *daemon) stopIfIdle() {
	if d.active == 0 && len(d.sessions) == 0 && !d.stopping {
		d.stopping = true
		_ = d.listener.Close()
	}
}

func (d *daemon) handle(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	var r protocol.Request
	if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), &r) != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	encoder := json.NewEncoder(conn)
	reply := func(output []byte, code int, err error) error {
		res := protocol.Reply{Output: output, Code: code, Done: true}
		if err != nil {
			res.Error = err.Error()
		}
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return encoder.Encode(res)
	}
	if r.Operation == "list" {
		type entry struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		}
		d.mu.Lock()
		entries := make([]entry, 0, len(d.sessions))
		for id, s := range d.sessions {
			status := "running"
			select {
			case <-s.finished:
				status = "finished"
			default:
				if d.attached[s] {
					status = "attached"
				}
			}
			entries = append(entries, entry{id, status})
		}
		d.mu.Unlock()
		sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
		if r.JSON {
			data, err := json.Marshal(entries)
			reply(append(data, '\n'), 0, err)
		} else {
			var output strings.Builder
			for _, item := range entries {
				fmt.Fprintf(&output, "%q\t%s\n", item.ID, item.Status)
			}
			reply([]byte(output.String()), 0, nil)
		}
		return
	}
	if r.ID == "" || len(r.ID) > 512 {
		reply(nil, 1, errors.New("invalid session ID"))
		return
	}
	r.Size.Width = min(32767, max(1, r.Size.Width))
	r.Size.Height = min(32767, max(1, r.Size.Height))
	d.mu.Lock()
	s := d.sessions[r.ID]
	if s == nil && (r.Operation == "open" || r.Operation == "exec") {
		if !filepath.IsAbs(r.Dir) {
			d.mu.Unlock()
			reply(nil, 1, errors.New("session requires an absolute working directory"))
			return
		}
		args := r.Args
		if len(args) == 0 {
			args = []string{"--", r.ID}
		}
		var err error
		s, err = newSession(args, r.Dir, r.Size, r.Quiet, d.auth)
		if err != nil {
			d.mu.Unlock()
			reply(nil, 1, err)
			return
		}
		d.sessions[r.ID] = s
		go func() {
			<-s.finished
			time.AfterFunc(30*time.Second, func() {
				d.mu.Lock()
				defer d.mu.Unlock()
				if d.sessions[r.ID] == s {
					delete(d.sessions, r.ID)
				}
				d.stopIfIdle()
			})
		}()
	}
	if s == nil {
		d.mu.Unlock()
		reply(nil, 1, errors.New("session not found"))
		return
	}
	d.mu.Unlock()
	switch r.Operation {
	case "open":
		reply(nil, 0, nil)
	case "close":
		var err error
		select {
		case <-s.finished:
		default:
			err = s.terminal.Stop()
		}
		if errors.Is(err, os.ErrProcessDone) {
			err = nil
		}
		if err != nil {
			reply(nil, 1, err)
			return
		}
		<-s.finished
		d.mu.Lock()
		if d.sessions[r.ID] == s {
			delete(d.sessions, r.ID)
		}
		d.mu.Unlock()
		reply(nil, 0, nil)
	case "read":
		if !s.control.TryLock() {
			reply(nil, 1, errors.New("session is busy"))
			return
		}
		defer s.control.Unlock()
		p, offset, closed := s.output()
		var code int
		var err error
		if closed {
			code, err = s.status()
		}
		if reply(terminalControls.ReplaceAll(p, nil), code, err) == nil {
			s.commitOutput(offset)
		}
	case "exec":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		go func() {
			_, _ = io.Copy(io.Discard, conn)
			cancel()
		}()
		p, code, err := s.execute(ctx, r.Command)
		reply(p, code, err)
	case "attach":
		if !s.control.TryLock() {
			reply(nil, 1, errors.New("session is busy"))
			return
		}
		defer s.control.Unlock()
		d.mu.Lock()
		d.attached[s] = true
		d.mu.Unlock()
		defer func() {
			d.mu.Lock()
			delete(d.attached, s)
			d.mu.Unlock()
		}()
		_ = s.terminal.Resize(r.Size.Width, r.Size.Height)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for scanner.Scan() {
				var msg protocol.Request
				if json.Unmarshal(scanner.Bytes(), &msg) != nil {
					return
				}
				if len(msg.Input) != 0 && s.input.Send(msg.Input) != nil {
					return
				}
				if msg.Size.Width > 0 && msg.Size.Height > 0 {
					_ = s.terminal.Resize(min(32767, msg.Size.Width), min(32767, msg.Size.Height))
				}
			}
		}()
		for {
			s.mu.Lock()
			changed := s.changed
			s.mu.Unlock()
			p, offset, closed := s.output()
			if len(p) > 0 {
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if encoder.Encode(protocol.Reply{Output: p}) != nil {
					return
				}
				s.commitOutput(offset)
			}
			if closed {
				code, err := s.status()
				reply(nil, code, err)
				return
			}
			select {
			case <-done:
				return
			case <-changed:
			}
		}
	default:
		reply(nil, 1, errors.New("unknown session operation"))
	}
}
