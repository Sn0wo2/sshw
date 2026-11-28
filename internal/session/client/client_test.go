package client

import "testing"

func TestDetachInput(t *testing.T) {
	ctrlClose := "\x1b[221;27;29;1;8;1_"
	ctrlCloseUp := "\x1b[221;27;29;0;8;1_"
	ctrlDown := "\x1b[17;29;0;1;8;1_"
	enter := "\x1b[13;28;13;1;0;1_\x1b[13;28;13;0;0;1_"
	keyE := "\x1b[69;18;101;1;0;1_\x1b[69;18;101;0;0;1_"

	tests := []struct {
		name   string
		raw    string
		input  string
		detach bool
	}{
		{"plain input without detach", "export FV=1\r", "export FV=1\r", false},
		{"plain detach", "abc\x1d", "abc", true},
		{"bare detach", "\x1d", "", true},
		{"win32 detach", "abc" + ctrlDown + ctrlClose, "abc", true},
		{"bare win32 detach", ctrlDown + ctrlClose, "", true},
		{"detach release does not trigger", ctrlDown + ctrlCloseUp, ctrlDown + ctrlCloseUp, false},
		{"keys without detach stay verbatim", "abc" + keyE + enter, "abc" + keyE + enter, false},
		{"modifier-only sequence stays verbatim", ctrlDown, ctrlDown, false},
		{"escape sequence stays verbatim", "\x1b[A\x1b[B", "\x1b[A\x1b[B", false},
		{"escape before detach is decoded", "\x1b[A" + ctrlClose, "\x1b[A", true},
		{"partial escape stays verbatim", "x\x1b", "x\x1b", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input, detach := detachInput([]byte(test.raw))
			if string(input) != test.input || detach != test.detach {
				t.Fatalf("detachInput(%q) = (%q, %v), want (%q, %v)", test.raw, input, detach, test.input, test.detach)
			}
		})
	}
}
