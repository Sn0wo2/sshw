package scp

import (
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
)

const (
	scpFlags  = "12346ABCOpqRrsTvdft"
	scpValued = "cDFiJlPSXo"
)

const usage = `Usage: sshw scp [sshw options] [scp options] SOURCE... TARGET

Runs OpenSSH scp with sshw as its SSH program (scp -S), so sshw SSH settings,
login credentials, plugins and OpenSSH connection sharing apply to every copy.
All scp options keep their meaning; -S PROGRAM selects the OpenSSH client that
sshw runs.

Remote privileges (scp mode and transfer mode):
  --sudo                 Run the remote side as root through sudo.
  --sudo-user USER       Run the remote side as USER through sudo.
                         Sudo passwords come from prompt plugin rules matching
                         "[sudo] password for USER: " or a console prompt.

Transfer mode (any option below; one remote host, upload or download, SFTP):
  --mkdir                Create missing target directories.
  --atomic               Write to a temporary file and rename it into place.
  --backup[=SUFFIX]      Keep the replaced target as TARGET+SUFFIX (default ~).
  --chmod MODE           Set octal permissions on copied files.
  --chown OWNER[:GROUP]  Set owner and group (names or numeric IDs).
  --validate COMMAND     Check the staged file before committing it; %s is
                         replaced with the quoted staged path (implies staging).
                         Runs remotely for uploads and locally for downloads.
  --checksum             Verify SHA-256 of every copied file.
  --resume               Continue partial transfers.
  --parallel N           Copy N files at the same time (default 1).
  --retry N              Reconnect and retry failed files N times.
  --dry-run              Print the plan without changing anything.
  Supported scp options: -3 -O -R -D -l are rejected; -r -p -q -P -i -F -J -o
  -c -C -4 -6 -A -B -v -X buffer=N,nrequests=N work as in scp.
  Progress is shown on a terminal unless -q is given.`

type options struct {
	sudoUser   string
	mkdir      bool
	atomic     bool
	backup     string
	chmod      *fs.FileMode
	chown      string
	validate   string
	checksum   bool
	resume     bool
	parallel   int
	retry      int
	dryRun     bool
	help       bool
	program    string
	recursive  bool
	preserve   bool
	quiet      bool
	port       string
	sshOptions []string
	buffer     int
	requests   int
	operands   []string

	native      []string
	transfer    bool
	unsupported []string
}

func parse(args []string) (*options, error) {
	o := &options{parallel: 1}

	i := 0
	for ; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			o.native = append(o.native, arg)
			i++

			break
		}

		if strings.HasPrefix(arg, "--") {
			if err := o.long(arg[2:], args, &i); err != nil {
				return nil, err
			}

			continue
		}

		if !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}

		if err := o.short(arg, args, &i); err != nil {
			return nil, err
		}
	}

	o.operands = args[i:]

	return o, nil
}

func (o *options) staging() bool { return o.atomic || o.validate != "" }

func (o *options) nativeArgs(program string) []string {
	return append(append([]string{"-S", program}, o.native...), o.operands...)
}

func (o *options) long(arg string, args []string, i *int) error {
	name, value, inline := strings.Cut(arg, "=")
	takes := name == "sudo-user" || name == "chmod" || name == "chown" || name == "validate" ||
		name == "parallel" || name == "retry"

	if inline && !takes && name != "backup" {
		return fmt.Errorf("option --%s does not take a value", name)
	}

	if takes && !inline {
		if *i+1 >= len(args) {
			return fmt.Errorf("option --%s requires a value", name)
		}

		*i++
		value = args[*i]
	}

	o.transfer = o.transfer || name != "sudo" && name != "sudo-user" && name != "help"

	var err error

	switch name {
	case "sudo":
		if o.sudoUser == "" {
			o.sudoUser = "root"
		}
	case "sudo-user":
		if value == "" || strings.HasPrefix(value, "-") {
			return fmt.Errorf("invalid --sudo-user %q", value)
		}

		o.sudoUser = value
	case "mkdir":
		o.mkdir = true
	case "atomic":
		o.atomic = true
	case "backup":
		if o.backup = "~"; inline {
			o.backup = value
		}

		if o.backup == "" || strings.ContainsAny(o.backup, `/\`) {
			return fmt.Errorf("invalid --backup suffix %q", o.backup)
		}
	case "chmod":
		mode, perr := strconv.ParseUint(value, 8, 32)
		if perr != nil || mode > 0o777 {
			return fmt.Errorf("invalid --chmod %q: use an octal permission mode such as 0644", value)
		}

		perm := fs.FileMode(mode)
		o.chmod = &perm
	case "chown":
		if user, group, _ := strings.Cut(value, ":"); user == "" && group == "" {
			return fmt.Errorf("invalid --chown %q", value)
		}

		o.chown = value
	case "validate":
		if strings.TrimSpace(value) == "" {
			return errors.New("--validate requires a command")
		}

		o.validate = value
	case "checksum":
		o.checksum = true
	case "resume":
		o.resume = true
	case "dry-run":
		o.dryRun = true
	case "parallel":
		o.parallel, err = count("--parallel", value, 1)
	case "retry":
		o.retry, err = count("--retry", value, 0)
	case "help":
		o.help = true
	default:
		return fmt.Errorf("unknown option --%s", name)
	}

	return err
}

func (o *options) short(arg string, args []string, i *int) error {
	cluster := []byte{'-'}

	for j := 1; j < len(arg); j++ {
		c := arg[j]
		if !strings.ContainsRune(scpValued, rune(c)) {
			if !strings.ContainsRune(scpFlags, rune(c)) {
				return fmt.Errorf("unknown scp option -%c", c)
			}

			cluster = append(cluster, c)
			o.flag(c)

			continue
		}

		value := arg[j+1:]
		if value == "" {
			if *i+1 >= len(args) {
				return fmt.Errorf("scp option -%c requires a value", c)
			}

			*i++
			value = args[*i]
		}

		if c == 'S' {
			o.program = value
		} else {
			o.native = append(o.native, "-"+string(c), value)
		}

		if err := o.valued(c, value); err != nil {
			return err
		}

		break
	}

	if len(cluster) > 1 {
		o.native = append(o.native, string(cluster))
	}

	return nil
}

func (o *options) flag(c byte) {
	switch c {
	case '4', '6', 'C', 'v':
		o.sshOptions = append(o.sshOptions, "-"+string(c))
	case 'A':
		o.sshOptions = append(o.sshOptions, "-oForwardAgent=yes")
	case 'B':
		o.sshOptions = append(o.sshOptions, "-oBatchMode=yes")
	case 'q':
		o.quiet = true
		o.sshOptions = append(o.sshOptions, "-q")
	case 'r':
		o.recursive = true
	case 'p':
		o.preserve = true
	case '3', 'O', 'R', 'd', 'f', 't':
		o.unsupported = append(o.unsupported, "-"+string(c))
	}
}

func (o *options) valued(c byte, value string) error {
	switch c {
	case 'c', 'F', 'i', 'J', 'o':
		o.sshOptions = append(o.sshOptions, "-"+string(c), value)
	case 'P':
		o.port = value
	case 'D', 'l':
		o.unsupported = append(o.unsupported, "-"+string(c))
	case 'X':
		key, raw, _ := strings.Cut(value, "=")

		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return fmt.Errorf("invalid -X %q", value)
		}

		switch key {
		case "buffer":
			o.buffer = n
		case "nrequests":
			o.requests = n
		default:
			return fmt.Errorf("unknown -X option %q", key)
		}
	}

	return nil
}

func count(name, value string, minimum int) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil || n < minimum {
		return 0, fmt.Errorf("%s needs an integer of at least %d, got %q", name, minimum, value)
	}

	return n, nil
}
