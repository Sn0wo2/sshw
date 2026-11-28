package utils

import "bytes"

func SingleLine(p []byte) bool {
	return len(p) != 0 && !bytes.ContainsAny(p, "\x00\r\n")
}
