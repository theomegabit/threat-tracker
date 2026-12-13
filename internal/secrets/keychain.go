package secrets

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// securityTool is the macOS command that reads and writes the Keychain.
const securityTool = "security"

// securityNotFound is the exit status `security` gives for "no such item".
const securityNotFound = 44

// keychainBackend keeps the worker's private key as generic-password items in
// the macOS Keychain: service = secrets.keychain.service_prefix, account = the
// key's name (KeyFile, or KeyFile+nextSuffix while a rotation is staged). The
// same naming is used by scripts/init.sh and scripts/unlock.sh.
//
// A secret never goes on a command line (it would show in the process list):
// reads take it from `security`'s standard output, and writes send the whole
// command to `security -i` on standard input.
type keychainBackend struct {
	service  string
	keychain string // "" means the default search list
}

func newKeychainBackend(service string) (*keychainBackend, error) {
	if runtime.GOOS != "darwin" {
		return nil, errors.New("the macOS Keychain is only available on macOS; choose the encrypted-in-config or plain-files provider here")
	}
	if !config.ValidKeychainName(service) {
		return nil, errors.New("secrets.keychain.service_prefix is not a valid name (letters, digits, dot, dash, underscore; at most 64 characters)")
	}
	if err := requireTestKeychain(); err != nil {
		return nil, err
	}
	return &keychainBackend{service: service, keychain: testKeychainFile()}, nil
}

func (k *keychainBackend) where() string { return "the macOS Keychain (service " + k.service + ")" }

// run runs `security` with args. It returns stdout, and on failure an error that
// carries the exit status and a sanitised first line of stderr, never stdout and
// never value (a write's secret, stripped from anything echoed back).
func (k *keychainBackend) run(stdin, value string, args ...string) (stdout []byte, status int, err error) {
	cmd := exec.Command(securityTool, args...) // #nosec G204 -- fixed tool name; arguments are validated names and a path
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	runErr := cmd.Run()
	if runErr == nil {
		return out.Bytes(), 0, nil
	}
	status = -1
	var exit *exec.ExitError
	if errors.As(runErr, &exit) {
		status = exit.ExitCode()
	}
	line, _, _ := strings.Cut(strings.TrimSpace(errOut.String()), "\n")
	if value != "" {
		line = strings.ReplaceAll(line, value, "[REDACTED]")
	}
	clear(out.Bytes())
	return nil, status, fmt.Errorf("%w: security exited %d: %s", errStoreAccess, status, line)
}

// withKeychain appends the keychain file to a security command when one is set.
func (k *keychainBackend) withKeychain(args []string) []string {
	if k.keychain != "" {
		args = append(args, k.keychain)
	}
	return args
}

// checkName refuses an item name longer than a Keychain item may have here
// (config.MaxKeychainItemLen), before anything is sent to `security`.
func checkName(name string) error {
	if len(name) > config.MaxKeychainItemLen {
		return errCommandTooLong
	}
	return nil
}

func (k *keychainBackend) read(name string) (string, error) {
	if err := checkName(name); err != nil {
		return "", err
	}
	out, status, err := k.run("", "", k.withKeychain([]string{"find-generic-password", "-s", k.service, "-a", name, "-w"})...)
	if status == securityNotFound {
		return "", fmt.Errorf("%s is not in %s: %w", name, k.where(), os.ErrNotExist)
	}
	if err != nil {
		return "", err
	}
	defer clear(out)
	value := strings.TrimRight(string(out), "\r\n")
	if value == "" {
		return "", fmt.Errorf("%s in %s is empty", name, k.where())
	}
	return value, nil
}

func (k *keychainBackend) exists(name string) (bool, error) {
	if err := checkName(name); err != nil {
		return false, err
	}
	_, status, err := k.run("", "", k.withKeychain([]string{"find-generic-password", "-s", k.service, "-a", name})...)
	if status == securityNotFound {
		return false, nil
	}
	return err == nil, err
}

// maxSecurityCommand bounds one `security -i` command line. Apple's reader uses
// fixed 4096-byte buffers and does not discard what does not fit, so a longer
// line would be cut and its remainder read as another command. A command over
// this bound is refused before `security` is started.
const maxSecurityCommand = 3072

// errCommandTooLong is returned for a command that is over maxSecurityCommand.
// It says nothing about the content, so no part of a value can leak through it.
var errCommandTooLong = errors.New("refusing a Keychain command longer than 3072 bytes (a value or a name is too long): `security -i` reads fixed-size lines, so it would be cut into two commands")

// errUnsafeArgument is returned for an argument that cannot be sent to
// `security -i` safely.
var errUnsafeArgument = errors.New("refusing a Keychain argument that holds a control character (newline, carriage return, NUL, ...): `security -i` reads its commands line by line, so it could be taken as another command")

// quote makes s one argument of a `security -i` command line. `security -i`
// splits its input into lines, and each line into words (a double-quoted word
// may hold spaces; backslash escapes the next character), so quotes and
// backslashes are escaped here and any control character (a newline or carriage
// return would start another command; NUL ends a line in C) is refused outright
// before anything is written.
func quote(s string) (string, error) {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", errUnsafeArgument
		}
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`, nil
}

// command builds one `security -i` line: the command word(s) cmd, then pairs of
// a fixed flag and a quoted value (flag, value, flag, value, ...); a last
// unpaired element is a quoted positional value (the keychain file).
func command(cmd string, kv ...string) (string, error) {
	var b strings.Builder
	b.WriteString(cmd)
	for i := 0; i < len(kv); i++ {
		if i+1 < len(kv) {
			b.WriteString(" " + kv[i] + " ")
			i++
		} else {
			b.WriteByte(' ')
		}
		q, err := quote(kv[i])
		if err != nil {
			return "", err
		}
		b.WriteString(q)
	}
	if b.Len() > maxSecurityCommand {
		return "", errCommandTooLong
	}
	return b.String(), nil
}

// write stores value as the item name. update chooses between replacing an
// existing item (-U) and refusing to (the default of add-generic-password).
func (k *keychainBackend) write(name, value string, update bool) error {
	if err := checkName(name); err != nil {
		return err
	}
	cmd := "add-generic-password"
	if update {
		cmd += " -U"
	}
	args := []string{"-s", k.service, "-a", name, "-w", value}
	if k.keychain != "" {
		args = append(args, k.keychain)
	}
	line, err := command(cmd, args...)
	if err != nil {
		return err
	}
	_, status, err := k.run(line+"\n", value, "-i")
	if err != nil && status == 45 { // errSecDuplicateItem
		return fmt.Errorf("%s already exists in %s: %w", name, k.where(), os.ErrExist)
	}
	return err
}

func (k *keychainBackend) create(name string, priv *Key) error {
	data := FormatPrivateKey(priv)
	defer clear(data)
	return k.write(name, strings.TrimRight(string(data), "\n"), false)
}

func (k *keychainBackend) remove(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	args := []string{"-s", k.service, "-a", name}
	if k.keychain != "" {
		args = append(args, k.keychain)
	}
	line, err := command("delete-generic-password", args...)
	if err != nil {
		return err
	}
	_, status, err := k.run(line+"\n", "", "-i")
	if status == securityNotFound {
		return nil
	}
	return err
}

// promote copies the staged key over the current item, then deletes the staged
// one. The copy is one update of one item, so a failure leaves the old key; a
// crash or failed delete after it leaves the same new key in both items, which
// settle recognises (the staged key is the config's) and finishes.
func (k *keychainBackend) promote() (warning, err error) {
	content, err := k.read(KeyFile + nextSuffix)
	if err != nil {
		return nil, fmt.Errorf("promote %s: %w", KeyFile+nextSuffix, err)
	}
	key, err := ParsePrivateKey(content)
	if err != nil {
		return nil, fmt.Errorf("promote %s: %w", KeyFile+nextSuffix, err)
	}
	defer Wipe(key)
	if err := k.write(KeyFile, strings.TrimRight(content, "\n"), true); err != nil {
		return nil, fmt.Errorf("promote %s: %w", KeyFile+nextSuffix, err)
	}
	err = injectedPromoteCleanupFailure()
	if err == nil {
		err = k.remove(KeyFile + nextSuffix)
	}
	if err != nil {
		return fmt.Errorf("the new key is current but the staged copy could not be removed (%w); run `make init` to finish", err), nil
	}
	return nil, nil
}
