package session

import (
	"bufio"
	"bytes"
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

	"github.com/Sn0wo2/caelum"
	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/logging"
	"github.com/Sn0wo2/sshw/internal/session/local"
	"github.com/Sn0wo2/sshw/internal/session/protocol"
	"github.com/Sn0wo2/sshw/pkg/plugin"

	"github.com/gofrs/flock"
)

type daemon struct {
	auth       plugin.Authentication
	loadConfig func() (config.Config, error)
	mu         sync.Mutex
	sessions   map[string]*session
	attached   map[*session]bool
	listener   net.Listener
	active     int
	stopping   bool
}

func Serve(auth plugin.Authentication, loadConfig func() (config.Config, error)) error {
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
	d := daemon{auth: auth, loadConfig: loadConfig, sessions: make(map[string]*session), attached: make(map[*session]bool), listener: listener}
	logging.Logger.Info("daemon started", caelum.Field{Key: "socket", Value: socket})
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
				logging.Logger.Info("daemon stopped")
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

type responder struct {
	conn    net.Conn
	encoder *json.Encoder
}

func (r responder) send(output []byte, code int, err error) error {
	reply := protocol.Reply{Output: output, Code: code, Done: true}
	if err != nil {
		reply.Error = err.Error()
	}
	_ = r.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return r.encoder.Encode(reply)
}

func (r responder) stream(output []byte) error {
	_ = r.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return r.encoder.Encode(protocol.Reply{Output: output})
}

func (d *daemon) handle(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	var request protocol.Request
	if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), &request) != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	reply := responder{conn: conn, encoder: json.NewEncoder(conn)}
	if request.Operation == "list" {
		d.list(request.JSON, reply)
		return
	}
	if request.ID == "" || len(request.ID) > 512 {
		reply.send(nil, 1, errors.New("invalid session ID"))
		return
	}
	request.Size = request.Size.Clamp()
	s, err := d.session(request)
	if err != nil {
		reply.send(nil, 1, err)
		return
	}
	if request.Operation == "join" {
		defer func() {
			d.mu.Lock()
			s.clients--
			last := s.clients == 0
			if last && d.sessions[request.ID] == s {
				delete(d.sessions, request.ID)
			}
			d.mu.Unlock()
			if last {
				_ = d.close(s, request.ID)
			}
		}()
	}
	d.dispatch(s, request, scanner, reply)
}

func (d *daemon) session(request protocol.Request) (*session, error) {
	shared := request.Operation == "join"
	plain := shared || request.Operation == "open" && request.Plain
	d.mu.Lock()
	s := d.sessions[request.ID]
	if s != nil && shared && s.shared {
		s.clients++
	}
	d.mu.Unlock()
	if s != nil {
		if shared && !s.shared || request.Operation == "attach" && s.shared {
			return nil, errors.New("session uses a different attachment mode")
		}
		if request.Operation == "open" && s.plain != plain {
			logging.Logger.Warn("session shell mode mismatch", caelum.Field{Key: "id", Value: request.ID}, caelum.Field{Key: "plain", Value: s.plain})
			return nil, errors.New("session ID belongs to a session with a different shell mode")
		}
		return s, nil
	}
	if request.Operation != "open" && request.Operation != "exec" && !shared {
		return nil, fmt.Errorf("%s: session %q not found", request.Operation, request.ID)
	}
	if !filepath.IsAbs(request.Dir) {
		return nil, errors.New("session requires an absolute working directory")
	}
	args := request.Args
	if len(args) == 0 {
		args = []string{"--", request.ID}
	}
	cfg, err := d.loadConfig()
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if s := d.sessions[request.ID]; s != nil {
		if shared && !s.shared {
			return nil, errors.New("session uses a different attachment mode")
		}
		if shared {
			s.clients++
		}
		if request.Operation == "open" && s.plain != plain {
			logging.Logger.Warn("session shell mode mismatch", caelum.Field{Key: "id", Value: request.ID}, caelum.Field{Key: "plain", Value: s.plain})
			return nil, errors.New("session ID belongs to a session with a different shell mode")
		}
		return s, nil
	}
	s, err = newSession(args, request.Dir, request.Size, request.Quiet, d.auth, cfg, plain)
	if err != nil {
		return nil, fmt.Errorf("start OpenSSH session %q (plain shell: %t): %w", request.ID, plain, err)
	}
	d.sessions[request.ID] = s
	s.shared = shared
	if shared {
		s.clients = 1
	}
	logging.Logger.Info("session opened", caelum.Field{Key: "id", Value: request.ID}, caelum.Field{Key: "plain", Value: plain})
	go func() {
		<-s.finished
		code, err := s.status()
		if err != nil {
			logging.Logger.Warn("session failed", caelum.Field{Key: "id", Value: request.ID}, caelum.Field{Key: "error", Value: err})
		} else {
			logging.Logger.Info("session finished", caelum.Field{Key: "id", Value: request.ID}, caelum.Field{Key: "code", Value: code})
		}
		remove := func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			if d.sessions[request.ID] == s {
				delete(d.sessions, request.ID)
				logging.Logger.Info("session removed", caelum.Field{Key: "id", Value: request.ID})
			}
			d.stopIfIdle()
		}
		if shared {
			remove()
		} else {
			time.AfterFunc(30*time.Second, remove)
		}
	}()
	return s, nil
}

func (d *daemon) list(jsonOutput bool, reply responder) {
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
			if s.clients > 0 || d.attached[s] {
				status = "attached"
			}
		}
		entries = append(entries, entry{id, status})
	}
	d.mu.Unlock()
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	if jsonOutput {
		data, err := json.Marshal(entries)
		reply.send(append(data, '\n'), 0, err)
		return
	}
	var output strings.Builder
	for _, item := range entries {
		fmt.Fprintf(&output, "%q\t%s\n", item.ID, item.Status)
	}
	reply.send([]byte(output.String()), 0, nil)
}

func (d *daemon) dispatch(s *session, request protocol.Request, scanner *bufio.Scanner, reply responder) {
	switch request.Operation {
	case "open":
		reply.send(nil, 0, nil)
	case "close":
		if err := d.close(s, request.ID); err != nil {
			reply.send(nil, 1, err)
		} else {
			reply.send(nil, 0, nil)
		}
	case "read":
		d.read(s, reply)
	case "exec":
		d.exec(s, request.Command, reply)
	case "attach", "join":
		d.attach(s, request, scanner, reply)
	default:
		reply.send(nil, 1, errors.New("unknown session operation"))
	}
}

func (d *daemon) close(s *session, id string) error {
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
		return err
	}
	<-s.finished
	d.mu.Lock()
	if d.sessions[id] == s {
		delete(d.sessions, id)
	}
	d.mu.Unlock()
	return nil
}

func (d *daemon) read(s *session, reply responder) {
	if !s.control.TryLock() {
		reply.send(nil, 1, errSessionBusy)
		return
	}
	defer s.control.Unlock()
	p, offset, closed := s.output()
	var code int
	var err error
	if closed {
		code, err = s.status()
	}
	if reply.send(cleanOutput(p), code, err) == nil {
		s.commitOutput(offset)
	}
}

func (d *daemon) exec(s *session, command string, reply responder) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, reply.conn)
		cancel()
	}()
	p, code, err := s.execute(ctx, command)
	reply.send(p, code, err)
}

func (d *daemon) attach(s *session, request protocol.Request, scanner *bufio.Scanner, reply responder) {
	if !s.shared {
		if !s.control.TryLock() {
			reply.send(nil, 1, errSessionBusy)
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
	}
	_ = s.terminal.Resize(request.Size.Width, request.Size.Height)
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
				msg.Size = msg.Size.Clamp()
				_ = s.terminal.Resize(msg.Size.Width, msg.Size.Height)
			}
		}
	}()
	defer func() {
		_ = reply.conn.Close()
		<-done
	}()
	var cursor int64
	for {
		s.mu.Lock()
		changed := s.changed
		if !s.shared {
			cursor = s.cursor
		}
		p := bytes.Clone(s.history[max(0, cursor-s.base):])
		cursor = s.base + int64(len(s.history))
		closed := s.closed
		s.mu.Unlock()
		if len(p) > 0 {
			if reply.stream(p) != nil {
				return
			}
			if !s.shared {
				s.commitOutput(cursor)
			}
		}
		if closed {
			code, err := s.status()
			reply.send(nil, code, err)
			return
		}
		select {
		case <-done:
			return
		case <-changed:
		}
	}
}
