package askpass

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Sn0wo2/sshw/internal/config"
	"github.com/Sn0wo2/sshw/internal/utils"
	"github.com/veynu/nodus"

	"github.com/Sn0wo2/caelum"
	"golang.org/x/term"
)

const endpointEnv = "SSHW_INTERNAL_ASKPASS"

type request struct {
	Token  string `json:"Token"`
	Prompt string `json:"Prompt"`
}

type response struct {
	Value []byte  `json:"Value,omitempty"`
	Error *string `json:"Error,omitempty"`
}

func Configure(ctx *nodus.Context, cmd *exec.Cmd, respond func(*nodus.Context, string) ([]byte, error)) (func(), error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}

	ctx = ctx.Fork()
	ctx = ctx.WithErrorHandler(func(c *nodus.Context, err error) error {
		if c.LookupOr(config.Quiet, false) {
			return nil
		}

		return utils.WarningError{Message: "SSH authentication failed", Fields: []caelum.Field{caelum.Err(err)}}
	})
	context.AfterFunc(ctx, func() { _ = listener.Close() })

	token := rand.Text() + rand.Text()
	cmd.Env = append(cmd.Environ(), "SSH_ASKPASS="+executable, "SSH_ASKPASS_REQUIRE=force",
		endpointEnv+"="+listener.Addr().String()+";"+token)

	err = ctx.Go(func(_ context.Context) error {
		var serial sync.Mutex

		slots := make(chan struct{}, 8)

		for {
			conn, err := listener.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}

				return err
			}

			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				_ = conn.Close()

				return nil
			}

			if err := ctx.Go(func(worker context.Context) error {
				defer func() { <-slots }()
				defer context.AfterFunc(worker, func() { _ = conn.Close() })()

				defer func() { _ = conn.Close() }()

				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

				var req request
				if json.NewDecoder(io.LimitReader(conn, 8192)).Decode(&req) != nil ||
					subtle.ConstantTimeCompare([]byte(req.Token), []byte(token)) != 1 {
					return nil
				}

				serial.Lock()
				secret, err := respond(ctx, req.Prompt)
				serial.Unlock()

				defer clear(secret)

				reply := response{Value: secret}

				if err != nil {
					message := err.Error()
					reply = response{Error: &message}
				}

				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

				return json.NewEncoder(conn).Encode(reply)
			}); err != nil {
				_ = conn.Close()

				return ctx.Err()
			}
		}
	})
	if err != nil {
		ctx.Stop(err)

		return nil, err
	}

	return func() { _ = ctx.Close() }, nil
}

func Handle(ctx *nodus.Context) (bool, error) {
	args, _ := ctx.Lookup(config.Args)

	endpoint := os.Getenv(endpointEnv)
	if endpoint == "" {
		return false, nil
	}

	address, token, ok := strings.Cut(endpoint, ";")
	if !ok || len(args) != 1 {
		return true, errors.New("unhandled SSH authentication prompt")
	}

	if host, _, err := net.SplitHostPort(address); err != nil || host != "127.0.0.1" {
		return true, errors.New("invalid authentication endpoint")
	}

	var (
		secret []byte
		err    error
	)

	switch {
	case os.Getenv("SSH_ASKPASS_PROMPT") == "confirm":
		secret, err = Console(args[0])
		if err == nil && string(secret) != "yes" {
			clear(secret)

			return true, errors.New("SSH confirmation declined")
		}
	case strings.HasPrefix(args[0], "The authenticity of host ") &&
		strings.Contains(args[0], "Are you sure you want to continue connecting"):
		secret, err = Console(args[0])
	default:
		secret, err = func() ([]byte, error) {
			conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", address)
			if err != nil {
				return nil, err
			}

			defer func() { _ = conn.Close() }()

			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

			if err := json.NewEncoder(conn).Encode(request{token, args[0]}); err != nil {
				return nil, err
			}

			var reply response
			if err := json.NewDecoder(io.LimitReader(conn, 1<<20)).Decode(&reply); err != nil {
				clear(reply.Value)

				return nil, fmt.Errorf("read SSH askpass response: %w", err)
			}

			if reply.Error != nil {
				clear(reply.Value)

				return nil, errors.New(*reply.Error)
			}

			return reply.Value, nil
		}()
		if err == nil && secret == nil {
			secret, err = Console(args[0])
		}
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

func Console(prompt string) ([]byte, error) {
	input, err := openConsoleInput()
	if err != nil {
		return nil, err
	}

	defer func() { _ = input.Close() }()

	output, err := openConsoleOutput()
	if err != nil {
		return nil, err
	}

	defer func() { _ = output.Close() }()

	if _, err := fmt.Fprint(output, strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' {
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
