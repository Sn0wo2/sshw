package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/Sn0wo2/caelum"
	"github.com/veynu/nodus"

	"github.com/Sn0wo2/sshw/internal/ssh"
	"github.com/Sn0wo2/sshw/internal/terminal"
	"github.com/Sn0wo2/sshw/internal/utils"

	"golang.org/x/term"
)

const (
	requestAttach = iota + 1
	requestRevoke
	requestInfo
)

const droppedOutput = 0xffff

var socket = utils.Socket{UnixPrefix: "sshw", WindowsName: "sshw-sessions"}

type share struct {
	listener net.Listener
	input    io.Writer
	mu       sync.Mutex
	writeMu  sync.Mutex
	peer     net.Conn
	drained  chan struct{}
}

func start(connected ssh.Connected, notice io.Writer) (*share, error) {
	ctx := connected.Context

	m, err := ctx.Require[*ssh.Managed]()
	if err != nil {
		return nil, err
	}

	dir, err := socket.PrivateDir()
	if err != nil {
		return nil, err
	}

	id := uuid.New().String()

	info, err := json.Marshal(Info{ID: id, Destination: connected.Destination, Mux: connected.Mux})
	if err != nil {
		return nil, err
	}

	listener, err := net.Listen("unix", filepath.Join(dir, id))
	if err != nil {
		return nil, err
	}

	if _, err := fmt.Fprintf(notice, "Session: %s  Mux: %s\r\n", id, connected.Mux); err != nil {
		_ = listener.Close()

		return nil, err
	}

	_ = ctx.Emit(ssh.SessionEvent{Kind: ssh.SessionStarted, ID: id})

	s := &share{listener: listener, input: m}

	info = append(info, '\n')

	handle := func(conn net.Conn) {
		defer func() { _ = conn.Close() }()

		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		var request [1]byte
		if _, err := io.ReadFull(conn, request[:]); err != nil {
			return
		}

		if request[0] == requestInfo {
			_, _ = conn.Write(info)

			return
		}

		s.mu.Lock()
		if s.listener == nil {
			s.mu.Unlock()

			return
		}

		if request[0] == requestRevoke {
			s.closeLocked()
			s.mu.Unlock()

			_, _ = conn.Write([]byte{1})

			return
		}

		if request[0] != requestAttach || s.peer != nil {
			s.mu.Unlock()

			return
		}

		drained := make(chan struct{})
		s.peer, s.drained = conn, drained

		s.mu.Unlock()
		defer func() { s.mu.Lock(); s.peer = nil; s.mu.Unlock() }()

		chunks, sub, err := m.SubscribeStdout()
		if err != nil {
			close(drained)

			return
		}

		defer func() { _ = sub.Close() }()

		if _, err := conn.Write([]byte{1}); err != nil {
			close(drained)

			return
		}

		_ = ctx.Emit(ssh.SessionEvent{Kind: ssh.SessionAttached, ID: id})

		_ = conn.SetDeadline(time.Time{})

		go func() {
			defer close(drained)
			defer func() { _ = conn.Close() }()

			var (
				length  [2]byte
				dropped bool
			)

			for p := range chunks {
				if dropped = p == nil || len(p) >= droppedOutput; dropped {
					break
				}

				_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))

				binary.BigEndian.PutUint16(length[:], uint16(len(p))) //nolint:gosec // The frame length is bounded above.

				frame := net.Buffers{length[:], p}
				if _, err := frame.WriteTo(conn); err != nil {
					return
				}
			}

			clear(length[:])

			if dropped {
				binary.BigEndian.PutUint16(length[:], droppedOutput)
			}

			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = conn.Write(length[:])
		}()

		var buf [4096]byte

		for {
			n, err := conn.Read(buf[:])
			if n != 0 {
				if _, err := s.write(buf[:n], conn); err != nil {
					return
				}
			}

			if err != nil {
				return
			}
		}
	}

	context.AfterFunc(ctx, s.close)

	if err := ctx.Go(func(task context.Context) error {
		slots := make(chan struct{}, 16)

		for {
			conn, err := listener.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return nil
				}

				return utils.WarningError{Message: "local session unavailable", Fields: []caelum.Field{caelum.Err(err)}}
			}

			select {
			case slots <- struct{}{}:
				if err := ctx.Go(func(worker context.Context) error {
					defer func() { <-slots }()
					defer context.AfterFunc(worker, func() { _ = conn.Close() })()

					handle(conn)

					return nil
				}); err != nil {
					_ = conn.Close()

					return task.Err()
				}
			default:
				_ = conn.Close()
			}
		}
	}); err != nil {
		s.close()

		return nil, err
	}

	return s, nil
}

func (s *share) Write(p []byte) (int, error) {
	return s.write(p, nil)
}

func (s *share) close() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.closeLocked()
}

func (s *share) finish() {
	s.mu.Lock()
	if s.listener != nil {
		_ = s.listener.Close()
		s.listener = nil
	}

	drained := s.drained
	s.mu.Unlock()

	if drained != nil {
		select {
		case <-drained:
		case <-time.After(time.Second):
		}
	}

	s.close()
}

func (s *share) closeLocked() {
	if s.listener != nil {
		_ = s.listener.Close()
		s.listener = nil
	}

	if s.peer != nil {
		_ = s.peer.Close()
	}
}

func (s *share) write(p []byte, peer net.Conn) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.Lock()
	blocked := peer != s.peer || peer != nil && s.listener == nil
	s.mu.Unlock()

	if blocked {
		return len(p), nil
	}

	return s.input.Write(p)
}

func Revoke(ctx *nodus.Context, id string) error {
	conn, err := request(ctx, id, requestRevoke)
	if err == nil {
		_ = conn.Close()
	}

	return err
}

func Attach(ctx *nodus.Context, id string) error {
	const attachIdle = 3 * time.Second

	conn, err := request(ctx, id, requestAttach)
	if err != nil {
		return err
	}

	defer func() { _ = conn.Close() }()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()

	_ = conn.SetDeadline(time.Time{})

	if err := terminal.Raw(ctx); err != nil {
		return err
	}

	var inputEOF atomic.Bool

	piped := !term.IsTerminal(int(os.Stdin.Fd()))

	go func() {
		var (
			buf      [4096]byte
			previous byte
		)

		for {
			n, err := os.Stdin.Read(buf[:])
			if piped {
				line := buf[:0]
				for _, b := range buf[:n] {
					if b != '\n' {
						line = append(line, b)
					} else if previous != '\r' {
						line = append(line, '\r')
					}

					previous = b
				}

				n = len(line)
			} else if i := bytes.IndexByte(buf[:n], 0x1d); i >= 0 {
				_, _ = conn.Write(buf[:i])

				break
			}

			if n != 0 {
				if _, err := conn.Write(buf[:n]); err != nil {
					break
				}
			}

			if errors.Is(err, io.EOF) {
				inputEOF.Store(true)

				_ = conn.SetReadDeadline(time.Now().Add(attachIdle))

				return
			}

			if err != nil {
				break
			}
		}

		_ = conn.Close()
	}()

	var length [2]byte

	for {
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) ||
				inputEOF.Load() && errors.Is(err, os.ErrDeadlineExceeded) {
				return nil
			}

			return err
		}

		switch n := binary.BigEndian.Uint16(length[:]); n {
		case 0:
			return nil
		case droppedOutput:
			return errors.New("shared terminal output was dropped")
		default:
			if inputEOF.Load() {
				_ = conn.SetReadDeadline(time.Now().Add(attachIdle))
			}

			if _, err := io.CopyN(os.Stdout, conn, int64(n)); err != nil {
				return err
			}
		}
	}
}

func request(ctx *nodus.Context, id string, kind byte) (net.Conn, error) {
	sessionID, err := uuid.Parse(id)
	if err != nil {
		return nil, errors.New("invalid session ID")
	}

	dir, err := socket.PrivateDir()
	if err != nil {
		return nil, err
	}

	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", filepath.Join(dir, sessionID.String()))
	if err != nil {
		return nil, err
	}

	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write([]byte{kind}); err != nil {
		_ = conn.Close()

		return nil, err
	}

	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil || ack[0] != 1 {
		_ = conn.Close()

		return nil, errors.New("session unavailable or terminal already controlled")
	}

	return conn, nil
}
