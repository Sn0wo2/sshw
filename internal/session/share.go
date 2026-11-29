package session

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/Sn0wo2/sshw/pkg/plugin"
	"github.com/Sn0wo2/sshw/pkg/terminal"
)

const (
	release       = 0x1d
	droppedOutput = 0xffff
)

type Share struct {
	listener net.Listener
	input    io.Writer
	mu       sync.Mutex
	writeMu  sync.Mutex
	peer     net.Conn
	drained  chan struct{}
}

func Start(s plugin.Session, notice io.Writer) (*Share, error) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour)}

	der, err := x509.CreateCertificate(nil, cert, cert, pub, key)
	if err != nil {
		return nil, err
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}

	share := &Share{listener: listener, input: s.Stdin()}
	fingerprint := sha256.Sum256(der)

	var proof [64]byte
	copy(proof[:32], fingerprint[:])
	token := proof[32:]
	rand.Read(token)

	ticket := base64.RawURLEncoding.EncodeToString(proof[:])
	if _, err := fmt.Fprintf(notice, "\r\nPrivate ticket: %s/%s\r\nAgent: sshw attach | End sharing: sshw revoke\r\n", listener.Addr(), ticket); err != nil {
		share.Close()

		return nil, err
	}

	config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13}

	go func() {
		slots := make(chan struct{}, 16)

		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}

			select {
			case slots <- struct{}{}:
			default:
				_ = raw.Close()

				continue
			}

			go func() {
				defer func() { <-slots }()

				_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
				conn := tls.Server(raw, config)

				var request [33]byte
				if _, err := io.ReadFull(conn, request[:]); err != nil || subtle.ConstantTimeCompare(token, request[1:]) != 1 {
					_ = raw.Close()

					return
				}

				share.mu.Lock()
				if share.listener != nil && request[0] == 2 {
					share.closeLocked()
					share.mu.Unlock()

					_, _ = conn.Write([]byte{1})
					_ = raw.Close()

					return
				}

				if share.listener == nil || share.peer != nil || request[0] != 1 {
					share.mu.Unlock()

					_ = raw.Close()

					return
				}

				share.peer = raw
				drained := make(chan struct{})
				share.drained = drained
				sub := s.SubscribeStdout()

				share.mu.Unlock()
				go share.forward(conn, sub, drained)
			}()
		}
	}()

	return share, nil
}

func (s *Share) Write(p []byte) (int, error) {
	return s.write(p, nil)
}

func (s *Share) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.closeLocked()
}

func (s *Share) Finish() {
	s.mu.Lock()
	if s.listener != nil {
		_ = s.listener.Close()
		s.listener = nil
	}

	drained := s.drained
	s.mu.Unlock()

	if drained != nil {
		timer := time.NewTimer(time.Second)
		defer timer.Stop()

		select {
		case <-drained:
		case <-timer.C:
		}
	}

	s.Close()
}

func Attach(ticket []byte, revoke bool, input io.Reader, output io.Writer) error {
	address, encoded, _ := bytes.Cut(bytes.TrimSpace(ticket), []byte("/"))
	addr, err := netip.ParseAddrPort(string(address))

	var proof [64]byte
	if err != nil || addr.Port() == 0 || addr.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) ||
		len(encoded) != base64.RawURLEncoding.EncodedLen(len(proof)) {
		return errors.New("invalid local share ticket")
	}

	if n, err := base64.RawURLEncoding.Decode(proof[:], encoded); err != nil || n != len(proof) {
		return errors.New("invalid local share ticket")
	}

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp4", addr.String(), &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // VerifyConnection pins the ephemeral certificate from the ticket.
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 0 && sha256.Sum256(state.PeerCertificates[0].Raw) == [32]byte(proof[:32]) {
				return nil
			}

			return errors.New("share server does not match ticket")
		},
	})
	if err != nil {
		return err
	}
	defer func() { _ = conn.NetConn().Close() }()

	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	var request [33]byte

	request[0] = 1
	if revoke {
		request[0] = 2
	}

	copy(request[1:], proof[32:])

	if _, err := conn.Write(request[:]); err != nil {
		return err
	}

	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil || ack[0] != 1 {
		return errors.New("share ticket rejected or terminal already controlled")
	}

	if revoke {
		return nil
	}

	_ = conn.SetDeadline(time.Time{})

	restore, err := terminal.RawInput()
	if err != nil {
		return err
	}
	defer restore()
	defer terminal.EnableOutput()()

	if _, err := io.WriteString(output, "Attached. Ctrl+] detaches.\r\n"); err != nil {
		return err
	}

	go func() {
		defer func() { _ = conn.NetConn().Close() }()

		var buf [4096]byte
		for {
			n, err := input.Read(buf[:])
			if i := bytes.IndexByte(buf[:n], release); i >= 0 {
				_, _ = conn.Write(buf[:i])

				return
			}

			if n != 0 {
				if _, err := conn.Write(buf[:n]); err != nil {
					return
				}
			}

			if err != nil {
				return
			}
		}
	}()

	var length [2]byte
	for {
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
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
			if _, err := io.CopyN(output, conn, int64(n)); err != nil {
				return err
			}
		}
	}
}

func (s *Share) closeLocked() {
	if s.listener != nil {
		_ = s.listener.Close()
		s.listener = nil
	}

	if s.peer != nil {
		_ = s.peer.Close()
	}
}

func (s *Share) write(p []byte, peer net.Conn) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.Lock()
	active := s.listener != nil && s.peer != nil
	allowed := active && s.peer == peer
	s.mu.Unlock()

	if peer != nil && !allowed || peer == nil && active {
		return len(p), nil
	}

	return s.input.Write(p)
}

func (s *Share) forward(conn *tls.Conn, sub plugin.Output, drained chan struct{}) {
	raw := conn.NetConn()
	defer func() {
		_ = raw.Close()
		_ = sub.Close()

		s.mu.Lock()
		s.peer = nil
		s.mu.Unlock()
	}()

	if _, err := conn.Write([]byte{1}); err != nil {
		close(drained)

		return
	}

	_ = conn.SetDeadline(time.Time{})

	go func() {
		defer close(drained)
		defer func() { _ = raw.Close() }()

		var length [2]byte

		for p := range sub.Chunks() {
			if len(p) >= droppedOutput {
				binary.BigEndian.PutUint16(length[:], droppedOutput)
				_, _ = conn.Write(length[:])

				return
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

		if sub.Err() != nil {
			binary.BigEndian.PutUint16(length[:], droppedOutput)
		}

		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write(length[:])
	}()

	var buf [4096]byte
	for {
		n, err := conn.Read(buf[:])
		if n != 0 {
			if _, writeErr := s.write(buf[:n], raw); writeErr != nil {
				return
			}
		}

		if err != nil {
			return
		}
	}
}
