package scp

import (
	"errors"
	"io"
	"os"
	"testing"

	"github.com/pkg/sftp"
)

func TestMain(m *testing.M) {
	if os.Getenv("SSHW_TEST_SFTP_SERVER") == "1" {
		server, err := sftp.NewServer(struct {
			io.Reader
			io.WriteCloser
		}{os.Stdin, os.Stdout})
		if err == nil {
			err = server.Serve()
		}

		if err != nil && !errors.Is(err, io.EOF) {
			os.Exit(1)
		}

		os.Exit(0)
	}

	os.Exit(m.Run())
}
