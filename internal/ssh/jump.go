package ssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

type loginEndpoint struct {
	host, passwordPrompt string
	keyboardInteractive  bool
}

//nolint:maintidx // ProxyJump resolution is inherently branch-heavy.
func loginEndpoints(ctx context.Context, cmd *exec.Cmd, args Arguments, host string) ([]loginEndpoint, error) {
	var (
		configFile             string
		hasConfigFile, hasHost bool
	)

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}

		if !strings.HasPrefix(arg, "-") || len(arg) == 1 {
			if hasHost {
				break
			}

			hasHost = true

			continue
		}

		for j := 1; j < len(arg); j++ {
			if strings.IndexByte(optionsWithOperand, arg[j]) < 0 {
				continue
			}

			value := arg[j+1:]
			if value == "" && i+1 < len(args) {
				i++
				value = args[i]
			}

			if arg[j] == 'F' {
				configFile, hasConfigFile = value, true
			}

			break
		}
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var endpoints []loginEndpoint

	for {
		query := exec.CommandContext(ctx, cmd.Path, slices.Concat([]string{"-G"}, []string(args))...) //nolint:gosec // G204: queries the selected OpenSSH client.
		query.Dir, query.Env, query.WaitDelay = cmd.Dir, cmd.Env, time.Second

		output, err := query.Output()
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) && len(exit.Stderr) != 0 {
				return nil, fmt.Errorf("resolve OpenSSH configuration for %q: %w: %s", host, err, strings.TrimSpace(string(exit.Stderr)))
			}

			return nil, fmt.Errorf("resolve OpenSSH configuration for %q: %w", host, err)
		}

		var user, hostname, port, chain, proxy, interactive, preferred string

		for line := range strings.SplitSeq(string(output), "\n") {
			key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
			switch key {
			case "user":
				user = value
			case "hostname":
				hostname = value
			case "port":
				port = value
			case "proxyjump":
				chain = value
			case "proxycommand":
				proxy = value
			case "kbdinteractiveauthentication":
				interactive = value
			case "preferredauthentications":
				preferred = value
			}
		}

		if user == "" || hostname == "" {
			return nil, fmt.Errorf("OpenSSH did not report a user and hostname for %q", host)
		}

		if proxy != "" && !strings.EqualFold(proxy, "none") {
			return nil, fmt.Errorf("cannot attribute password prompts through ProxyCommand for %q", host)
		}

		endpoints = append(endpoints, loginEndpoint{
			host:                host,
			passwordPrompt:      user[:min(len(user), 100)] + "@" + hostname[:min(len(hostname), 128)] + "'s password:",
			keyboardInteractive: interactive != "no" && (preferred == "" || slices.Contains(strings.Split(preferred, ","), "keyboard-interactive")),
		})

		if chain == "" || strings.EqualFold(chain, "none") {
			return endpoints, nil
		}

		if len(endpoints) > 32 {
			return nil, errors.New("ProxyJump exceeded 32 hops (possible configuration cycle)")
		}

		var prefix, nextUser, nextHost, nextPort string

		hop := chain
		if i := strings.LastIndexByte(chain, ','); i >= 0 {
			prefix, hop = chain[:i], chain[i+1:]
		}

		if strings.HasPrefix(hop, "ssh://") {
			uri, err := url.Parse(hop)
			if err != nil || uri.Hostname() == "" {
				return nil, fmt.Errorf("invalid ProxyJump hop %q", hop)
			}

			nextUser, nextHost, nextPort = uri.User.Username(), uri.Hostname(), uri.Port()
		} else {
			nextHost = hop
			if i := strings.LastIndexByte(nextHost, '@'); i >= 0 {
				nextUser, nextHost = nextHost[:i], nextHost[i+1:]
			}

			switch {
			case strings.HasPrefix(nextHost, "[") && strings.HasSuffix(nextHost, "]"):
				nextHost = nextHost[1 : len(nextHost)-1]
			case strings.Contains(nextHost, ":"):
				nextHost, nextPort, err = net.SplitHostPort(nextHost)
				if err != nil {
					return nil, fmt.Errorf("invalid ProxyJump hop %q: %w", hop, err)
				}
			}
		}

		if nextHost == "" {
			return nil, fmt.Errorf("invalid ProxyJump hop %q", hop)
		}

		if nextPort != "" {
			if n, err := strconv.ParseUint(nextPort, 10, 16); err != nil || n == 0 {
				return nil, fmt.Errorf("invalid ProxyJump port %q", nextPort)
			}
		}

		args = Arguments{"-W", net.JoinHostPort(hostname, port)}
		if hasConfigFile {
			args = append(args, "-F", configFile)
		}

		if prefix != "" {
			args = append(args, "-J", prefix)
		}

		if nextUser != "" {
			args = append(args, "-l", nextUser)
		}

		if nextPort != "" {
			args = append(args, "-p", nextPort)
		}

		host = nextHost
		args = append(args, "--", host)
	}
}
