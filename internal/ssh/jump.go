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

func loginEndpoints(ctx context.Context, cmd *exec.Cmd, args Arguments, host string) ([]loginEndpoint, error) {
	configFile, hasConfigFile := jumpConfigFile(args)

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

		prefix, nextUser, nextHost, nextPort, err := parseJump(chain)
		if err != nil {
			return nil, err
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

func jumpConfigFile(args Arguments) (string, bool) {
	var (
		file             string
		hasFile, hasHost bool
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
			if !strings.ContainsRune("BbcDEeFIiJLlmOoPpQRSWw", rune(arg[j])) {
				continue
			}

			value := arg[j+1:]
			if value == "" && i+1 < len(args) {
				i++
				value = args[i]
			}

			if arg[j] == 'F' {
				file, hasFile = value, true
			}

			break
		}
	}

	return file, hasFile
}

func parseJump(chain string) (prefix, user, host, port string, err error) {
	hop := chain
	if i := strings.LastIndexByte(chain, ','); i >= 0 {
		prefix, hop = chain[:i], chain[i+1:]
	}

	if strings.HasPrefix(hop, "ssh://") {
		uri, parseErr := url.Parse(hop)
		if parseErr != nil || uri.Hostname() == "" {
			return "", "", "", "", fmt.Errorf("invalid ProxyJump hop %q", hop)
		}

		user, host, port = uri.User.Username(), uri.Hostname(), uri.Port()
	} else {
		host = hop
		if i := strings.LastIndexByte(host, '@'); i >= 0 {
			user, host = host[:i], host[i+1:]
		}

		switch {
		case strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]"):
			host = host[1 : len(host)-1]
		case strings.Contains(host, ":"):
			host, port, err = net.SplitHostPort(host)
			if err != nil {
				return "", "", "", "", fmt.Errorf("invalid ProxyJump hop %q: %w", hop, err)
			}
		}
	}

	if host == "" {
		return "", "", "", "", fmt.Errorf("invalid ProxyJump hop %q", hop)
	}

	if port != "" {
		if n, parseErr := strconv.ParseUint(port, 10, 16); parseErr != nil || n == 0 {
			return "", "", "", "", fmt.Errorf("invalid ProxyJump port %q", port)
		}
	}

	return prefix, user, host, port, nil
}
