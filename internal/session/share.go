package session

import (
	"bytes"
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

	"github.com/Sn0wo2/sshw/internal/plugin"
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

func start(m *ssh.Managed, notice io.Writer, destination, mux string, notify func(plugin.SessionEvent)) (*share, error) {
	dir, err := socket.PrivateDir()
	if err != nil {
		return nil, err
	}

	id := uuid.New().String()

	info, err := json.Marshal(Info{ID: id, Destination: destination, Mux: mux})
	if err != nil {
		return nil, err
	}

	listener, err := net.Listen("unix", filepath.Join(dir, id))
	if err != nil {
		return nil, err
	}

	if _, err := fmt.Fprintf(notice, "Session: %s  Mux: %s\r\n", id, mux); err != nil {
		_ = listener.Close()

		return nil, err
	}

	if notify != nil {
		notify(plugin.SessionEvent{Kind: plugin.SessionStarted, ID: id})
	}

	s := &share{listener: listener, input: m.Stdin()}

	info = append(info, '\n')

	forward := func(conn net.Conn, sub *ssh.Subscription, drained chan struct{}) {
		defer func() {
			_ = conn.Close()
			sub.Close()

			s.mu.Lock()
			s.peer = nil
			s.mu.Unlock()
		}()

		if _, err := conn.Write([]byte{1}); err != nil {
			close(drained)

			return
		}

		if notify != nil {
			notify(plugin.SessionEvent{Kind: plugin.SessionAttached, ID: id})
		}

		_ = conn.SetDeadline(time.Time{})

		go func() {
			defer close(drained)
			defer func() { _ = conn.Close() }()

			var (
				length  [2]byte
				dropped bool
			)

			for p := range sub.Chunks() {
				if dropped = len(p) >= droppedOutput; dropped {
					break
				}

				_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))

				binary.BigEndian.PutUint16(length[:], uint16(len(p))) //nolint:gosec // The frame length is bounded above.

				if _, err := conn.Write(length[:]); err != nil {
					return
				}

				if _, err := conn.Write(p); err != nil {
					return
				}
			}

			clear(length[:])

			if dropped || sub.Lagged() {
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

	handle := func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		var request [1]byte
		if _, err := io.ReadFull(conn, request[:]); err != nil {
			_ = conn.Close()

			return
		}

		if request[0] == requestInfo {
			_, _ = conn.Write(info)
			_ = conn.Close()

			return
		}

		s.mu.Lock()

		if s.listener != nil && request[0] == requestAttach && s.peer == nil {
			s.peer = conn
			drained := make(chan struct{})
			s.drained = drained
			sub := m.SubscribeStdout()
			s.mu.Unlock()

			go forward(conn, sub, drained)

			return
		}

		revoke := s.listener != nil && request[0] == requestRevoke
		if revoke {
			s.closeLocked()
		}

		s.mu.Unlock()

		if revoke {
			_, _ = conn.Write([]byte{1})
		}

		_ = conn.Close()
	}

	go func() {
		slots := make(chan struct{}, 16)

		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { <-slots }()

					handle(conn)
				}()
			default:
				_ = conn.Close()
			}
		}
	}()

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
	attached := s.listener != nil && s.peer != nil
	blocked := attached && peer != s.peer || !attached && peer != nil
	s.mu.Unlock()

	if blocked {
		return len(p), nil
	}

	return s.input.Write(p)
}

func Revoke(id string) error {
	conn, err := request(id, requestRevoke)
	if err == nil {
		_ = conn.Close()
	}

	return err
}

func Attach(id string) error {
	const attachIdle = 3 * time.Second

	conn, err := request(id, requestAttach)
	if err != nil {
		return err
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Time{})

	restore, err := terminal.Raw()
	if err != nil {
		return err
	}

	defer restore()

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

func request(id string, kind byte) (net.Conn, error) {
	sessionID, err := uuid.Parse(id)
	if err != nil {
		return nil, errors.New("invalid session ID")
	}

	dir, err := socket.PrivateDir()
	if err != nil {
		return nil, err
	}

	conn, err := net.DialTimeout("unix", filepath.Join(dir, sessionID.String()), 3*time.Second)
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
