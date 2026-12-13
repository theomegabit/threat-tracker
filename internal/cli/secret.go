package cli

import (
	"errors"
	"io"
	"os"
	"strings"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/secrets"
)

// runSecret runs one "secret" subcommand. None of them prints a secret: seal
// prints the sealed value only, and the key commands print counts.
func runSecret(name string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	webStopped := false
	if name == "secret rotate-key" {
		args, webStopped = takeFlag(args, webStoppedFlag)
	}
	path, code, ok := configPath(name, args, stderr)
	if !ok {
		return code
	}
	switch name {
	case "secret seal":
		return runSecretSeal(path, stdin, stdout, stderr)
	case "secret init":
		return runSecretInit(path, stdout, stderr)
	case "secret settle":
		return runSecretSettle(path, stdout, stderr)
	default:
		if !webStopped {
			writef(stderr, "secret rotate-key: refused: a paste in the web UI can race a rotation, so web must be stopped first; run `make rotate-key`, which stops web, rotates and starts it again (only that wrapper passes %s)\n", webStoppedFlag)
			return 2
		}
		return runSecretRotate(path, stdout, stderr)
	}
}

// webStoppedFlag is passed by scripts/rotate-key.sh once it has stopped the web
// service and checked that it is not running. The CLI cannot see containers, so
// without the flag a rotation is refused: the web writer shares no lock with a
// process on the host, and a paste landing during a rotation could be lost or
// leave the key and the config apart.
const webStoppedFlag = "--web-stopped"

// takeFlag removes a boolean flag from args and reports whether it was there.
func takeFlag(args []string, flag string) ([]string, bool) {
	rest := make([]string, 0, len(args))
	found := false
	for _, a := range args {
		if a == flag {
			found = true
			continue
		}
		rest = append(rest, a)
	}
	return rest, found
}

// keysForConfig opens the key store of the provider the config names.
func keysForConfig(path string) (*secrets.Keys, error) {
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- the operator names the config file
	if err != nil {
		return nil, config.ExplainReadError(path, err)
	}
	cfg, issues := config.CheckRaw(raw)
	if cfg == nil || config.HasErrors(issues) {
		return nil, errors.New(path + " is not a valid configuration (run `make config-validate`)")
	}
	return secrets.KeysFor(cfg.Secrets, "")
}

// runSecretSeal reads one value from stdin and prints it sealed to the public
// key in the config. It needs no private key, and the value never appears in an
// argument, an error or a log.
func runSecretSeal(path string, stdin io.Reader, stdout, stderr io.Writer) int {
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- the operator names the config file
	if err != nil {
		writef(stderr, "secret seal: %v\n", config.ExplainReadError(path, err))
		return 2
	}
	cfg, issues := config.CheckRaw(raw)
	if cfg == nil || config.HasErrors(issues) {
		writef(stderr, "secret seal: %s is not a valid configuration (run `make config-validate`)\n", path)
		return 1
	}
	pub, err := secrets.ParsePublicKey(cfg.Secrets.SealingPublicKey)
	if err != nil {
		writef(stderr, "secret seal: the config has no usable secrets.sealing_public_key; run `make init` first\n")
		return 1
	}
	input, err := io.ReadAll(io.LimitReader(stdin, secrets.MaxSealedPlaintext+2))
	if err != nil {
		writef(stderr, "secret seal: could not read standard input\n")
		return 1
	}
	value := []byte(strings.TrimRight(string(input), "\r\n"))
	clear(input)
	defer clear(value)
	if len(value) == 0 {
		writef(stderr, "secret seal: nothing to seal; pipe the value in on standard input\n")
		return 2
	}
	if len(value) > secrets.MaxSealedPlaintext {
		writef(stderr, "secret seal: the value is larger than %d bytes\n", secrets.MaxSealedPlaintext)
		return 2
	}
	sealed, err := secrets.Seal(pub, value)
	if err != nil {
		writef(stderr, "secret seal: sealing failed\n")
		return 1
	}
	writef(stdout, "%s\n", sealed)
	return 0
}

// runSecretInit creates the sealing keypair if the store has none.
func runSecretInit(path string, stdout, stderr io.Writer) int {
	release, err := secrets.Lock(stderr, "secret init")
	if err != nil {
		writef(stderr, "secret init: %v\n", err)
		return 1
	}
	defer release()
	keys, err := keysForConfig(path)
	if err != nil {
		writef(stderr, "secret init: %v\n", err)
		return 1
	}
	created, warning, err := secrets.EnsureKey(keys, path)
	if err != nil {
		writef(stderr, "secret init: %v\n", err)
		return 1
	}
	if warning != nil {
		writef(stderr, "secret init: warning: %v\n", warning)
	}
	if created {
		writef(stdout, "sealing key: created\n")
	} else {
		writef(stdout, "sealing key: kept\n")
	}
	return 0
}

// runSecretSettle finishes or abandons an interrupted key rotation, and creates
// no key. `make init` runs it first.
func runSecretSettle(path string, stdout, stderr io.Writer) int {
	release, err := secrets.Lock(stderr, "secret settle")
	if err != nil {
		writef(stderr, "secret settle: %v\n", err)
		return 1
	}
	defer release()
	keys, err := keysForConfig(path)
	if err != nil {
		writef(stderr, "secret settle: %v\n", err)
		return 1
	}
	if err := secrets.SettleRotation(keys, path); err != nil {
		writef(stderr, "secret settle: %v\n", err)
		return 1
	}
	writef(stdout, "no interrupted rotation left\n")
	return 0
}

// runSecretRotate replaces the sealing keypair and re-seals every sealed value.
// It holds the same lock as `make unlock` and `make init` for the whole rotation.
func runSecretRotate(path string, stdout, stderr io.Writer) int {
	release, err := secrets.Lock(stderr, "secret rotate-key")
	if err != nil {
		writef(stderr, "secret rotate-key: %v\n", err)
		return 1
	}
	defer release()
	keys, err := keysForConfig(path)
	if err != nil {
		writef(stderr, "secret rotate-key: %v\n", err)
		return 1
	}
	n, warning, err := secrets.Rotate(keys, path)
	if err != nil {
		var invalid *config.InvalidError
		if errors.As(err, &invalid) {
			for _, issue := range invalid.Issues {
				printIssue(stderr, path, issue)
			}
		}
		writef(stderr, "secret rotate-key: %v\n", err)
		return 1
	}
	if warning != nil {
		// The rotation is complete; only housekeeping failed.
		writef(stderr, "secret rotate-key: warning: %v\n", warning)
	}
	writef(stdout, "rotated the sealing key; re-sealed %d value(s). Run `make unlock` so the worker loads the new key.\n", n)
	return 0
}
