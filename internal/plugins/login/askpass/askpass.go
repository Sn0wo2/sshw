package askpass

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Sn0wo2/caelum"
	"golang.org/x/term"
)

const endpointEnv = "SSHW_INTERNAL_ASKPASS"

type request struct {
	Token  string `json:"Token"`
	Prompt string `json:"Prompt"`
}

func Configure(cmd *exec.Cmd, quiet bool, respond func(string) ([]byte, error)) (func(), error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}

	token := rand.Text() + rand.Text()
	cmd.Args = slices.Insert(cmd.Args, 1, "-oKbdInteractiveAuthentication=no")
	cmd.Env = append(cmd.Environ(), "SSH_ASKPASS="+executable, "SSH_ASKPASS_REQUIRE=force",
		endpointEnv+"="+listener.Addr().String()+";"+token)

	go func() {
		var serial sync.Mutex

		slots := make(chan struct{}, 8)

		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			slots <- struct{}{}

			go func() {
				defer func() { <-slots }()

				if err := answer(conn, token, &serial, respond); err != nil && !quiet {
					_ = caelum.Warn("SSH authentication failed", caelum.Err(err))
				}
			}()
		}
	}()

	return func() { _ = listener.Close() }, nil
}

func Handle(args []string) (bool, error) {
	endpoint := os.Getenv(endpointEnv)
	if endpoint == "" {
		return false, nil
	}

	address, token, ok := strings.Cut(endpoint, ";")
	if !ok || len(args) != 1 || os.Getenv("SSH_ASKPASS_PROMPT") == "confirm" {
		return true, errors.New("unhandled SSH authentication prompt")
	}

	if host, _, err := net.SplitHostPort(address); err != nil || host != "127.0.0.1" {
		return true, errors.New("invalid authentication endpoint")
	}

	secret, err := requestSecret(address, token, args[0])
	if err == nil && secret == nil {
		secret, err = promptConsole(args[0])
	}

	if err != nil {
		return true, err
	}

	defer clear(secret)

	if _, err := os.Stdout.Write(secret); err != nil {
		return true, err
	}

	_, err = fmt.Fprintln(os.Stdout)

	return true, err
}

func answer(conn net.Conn, token string, serial *sync.Mutex, respond func(string) ([]byte, error)) error {
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	var req request
	if json.NewDecoder(io.LimitReader(conn, 8192)).Decode(&req) != nil ||
		subtle.ConstantTimeCompare([]byte(req.Token), []byte(token)) != 1 {
		return nil
	}

	serial.Lock()
	secret, err := respond(req.Prompt)
	serial.Unlock()

	defer clear(secret)

	if err != nil {
		return err
	}

	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	return json.NewEncoder(conn).Encode(secret)
}

func requestSecret(address, token, prompt string) ([]byte, error) {
	conn, err := net.DialTimeout("tcp4", address, 2*time.Second) //nolint:gosec // G704: Handle only accepts a loopback endpoint.
	if err != nil {
		return nil, err
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	if err := json.NewEncoder(conn).Encode(request{token, prompt}); err != nil {
		return nil, err
	}

	var secret []byte
	if err := json.NewDecoder(io.LimitReader(conn, 1<<20)).Decode(&secret); err != nil {
		return nil, err
	}

	return secret, nil
}

func promptConsole(prompt string) ([]byte, error) {
	input, err := os.Open(consoleInput)
	if err != nil {
		return nil, err
	}

	defer func() { _ = input.Close() }()

	output, err := os.OpenFile(consoleOutput, os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}

	defer func() { _ = output.Close() }()

	if _, err := fmt.Fprint(output, strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}

		return r
	}, prompt), " "); err != nil {
		return nil, err
	}

	secret, err := term.ReadPassword(int(input.Fd()))
	_, _ = fmt.Fprintln(output)

	if err != nil {
		clear(secret)

		return nil, err
	}

	return secret, nil
}
