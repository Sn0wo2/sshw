package local

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/Sn0wo2/sshw/internal/config"
)

const DaemonFlag = "--internal-session-daemon"

func SocketPath() (string, error) {
	dir, err := sessionDir()
	if err != nil {
		return "", err
	}
	socket := filepath.Join(dir, daemonName+".sock")
	if len(socket) > 103 {
		return "", fmt.Errorf("session socket path exceeds 103 bytes: %s", socket)
	}
	if err := prepareSessionDir(dir); err != nil {
		return "", err
	}
	return socket, nil
}

func LockPath() (string, error) {
	dir, err := config.Directory()
	if err != nil {
		return "", err
	}
	if err := prepareSessionDir(dir); err != nil {
		return "", err
	}
	return filepath.Join(dir, daemonName+".lock"), nil
}

func prepareSessionDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return secureSessionDir(dir)
}

func Connect(start bool) (net.Conn, error) {
	socket, err := SocketPath()
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("unix", socket, 500*time.Millisecond)
	if err == nil || !start {
		return conn, err
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(executable, DaemonFlag)
	detachDaemon(cmd)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() { _ = cmd.Wait() }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = net.DialTimeout("unix", socket, 200*time.Millisecond)
		if err == nil {
			return conn, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return nil, fmt.Errorf("connect session daemon: %w", err)
}
