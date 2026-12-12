package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/theomegabit/threat-tracker/internal/config"
)

const (
	// configEnv overrides the configuration file path.
	configEnv = "TT_CONFIG"
	// defaultConfigPath is the file used when neither --file nor TT_CONFIG is set.
	defaultConfigPath = "config/threattracker.yaml"
	// configFileFlag overrides the configuration file path.
	configFileFlag = "file"
)

// runConfig runs one "config" subcommand (name is the full command path, such
// as "config validate") with the arguments that follow it.
//
// Every subcommand decides validity with config.CheckRaw alone, so the CLI and
// the running app agree on what a valid file is. Exit codes follow the
// contract: 0 success, 1 the file is invalid, 2 a usage error or an unreadable
// file.
func runConfig(name string, args []string, stdout, stderr io.Writer) int {
	path, code, ok := configPath(name, args, stderr)
	if !ok {
		return code
	}

	raw, err := os.ReadFile(path) // #nosec G304 -- the operator names the config file
	if err != nil {
		writef(stderr, "%s: %v\n", name, err)
		return 2
	}

	// CheckRaw is the only source of truth for validity. It reports parse,
	// schema and semantic problems together, sorted, and never echoes a value,
	// so a broken file cannot leak a secret through an error message.
	cfg, issues := config.CheckRaw(raw)

	if name == "config validate" {
		// Warnings are shown but do not make the file invalid.
		for _, issue := range issues {
			printIssue(stdout, path, issue)
		}
		if config.HasErrors(issues) {
			return 1
		}
		return 0
	}

	// show, env and refs need a usable config. An invalid file is exit 1 with
	// the issues on stderr; warnings alone do not block them.
	if cfg == nil || config.HasErrors(issues) {
		for _, issue := range issues {
			printIssue(stderr, path, issue)
		}
		return 1
	}

	switch name {
	case "config show":
		if err := showConfig(cfg, stdout); err != nil {
			writef(stderr, "%s: %v\n", name, err)
			return 1
		}
		return 0
	case "config env":
		printConfigEnv(cfg, stdout)
		return 0
	case "config refs":
		printConfigRefs(cfg, stdout)
		return 0
	}
	// Unreachable: cli.Run only dispatches the four subcommands above.
	return 2
}

// configPath resolves the configuration file: --file, then TT_CONFIG, then
// defaultConfigPath. It also parses (and rejects) the subcommand's arguments.
func configPath(name string, args []string, stderr io.Writer) (path string, code int, ok bool) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		writef(stderr, "usage: threattracker %s [--file PATH]\n", name)
	}
	file := fs.String(configFileFlag, "", "configuration file (default $"+configEnv+" or "+defaultConfigPath+")")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return "", 0, false
		}
		return "", 2, false
	}
	if fs.NArg() > 0 {
		writef(stderr, "threattracker: %s: unexpected argument %q\n", name, fs.Arg(0))
		return "", 2, false
	}

	switch {
	case *file != "":
		return *file, 0, true
	case os.Getenv(configEnv) != "":
		return os.Getenv(configEnv), 0, true
	default:
		return defaultConfigPath, 0, true
	}
}

// printIssue writes one issue as "path:line: severity: message" on one line.
// A path-less issue — one about the file as a whole rather than a setting, such
// as a schema build failure — prints the config file's name in place of the
// empty path.
func printIssue(w io.Writer, file string, issue config.Issue) {
	path := issue.Path
	if path == "" {
		path = filepath.Base(file)
	}
	severity := issue.Severity
	if severity == "" {
		severity = "error"
	}
	message := strings.ReplaceAll(issue.Message, "\n", "; ")
	writef(w, "%s:%d: %s: %s\n", path, issue.Line, severity, message)
}

// showConfig prints the effective configuration as YAML. Every secret field is
// printed through SecretRef.String(), so a reference is shown as itself and a
// plain value that slipped into the file is printed as [REDACTED]: the
// underlying value is never marshalled.
func showConfig(cfg *config.Config, stdout io.Writer) error {
	var doc yaml.Node
	if err := doc.Encode(cfg); err != nil {
		return err
	}
	redactSecrets(&doc, "", secretRefPaths(cfg))

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	writeString(stdout, buf.String())
	return nil
}

// secretRefPaths maps every secret field's YAML path to its reference.
func secretRefPaths(cfg *config.Config) map[string]config.SecretRef {
	refs := make(map[string]config.SecretRef)
	for _, use := range config.Refs(cfg) {
		refs[use.Path] = use.Ref
	}
	return refs
}

// redactSecrets walks an encoded config and replaces every secret scalar with
// its redacting String() form. It uses the same path notation as Refs.
func redactSecrets(n *yaml.Node, path string, secretPaths map[string]config.SecretRef) {
	switch n.Kind {
	case yaml.DocumentNode:
		for _, child := range n.Content {
			redactSecrets(child, path, secretPaths)
		}
	case yaml.MappingNode:
		kept := make([]*yaml.Node, 0, len(n.Content))
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			child := key.Value
			if path != "" {
				child = path + "." + key.Value
			}
			if ref, isSecret := secretPaths[child]; isSecret && value.Kind == yaml.ScalarNode {
				value.Value = ref.String()
			} else if value.Kind == yaml.ScalarNode && value.Tag == "!!null" {
				// A nil pointer block is an absent setting, not a null one.
				// Printing "null" would make the output fail its own schema.
				continue
			} else if key.Value == "trust" && strings.HasPrefix(path, "sources[") &&
				value.Kind == yaml.ScalarNode && value.Value == "0" {
				// trust has no default, so a source that omits it parses as 0,
				// below the schema minimum of 1. Print it as absent so show
				// output stays a valid configuration file.
				continue
			} else {
				redactSecrets(value, child, secretPaths)
			}
			kept = append(kept, key, value)
		}
		n.Content = kept
	case yaml.SequenceNode:
		for i, item := range n.Content {
			redactSecrets(item, fmt.Sprintf("%s[%d]", path, i), secretPaths)
		}
	}
}

// printConfigEnv prints the server address and port as shell assignments, for
// `make up` to build the compose port mapping from.
func printConfigEnv(cfg *config.Config, stdout io.Writer) {
	writef(stdout, "TT_BIND_ADDR=%s\n", shellQuote(cfg.Server.BindAddr))
	writef(stdout, "TT_PORT=%s\n", shellQuote(strconv.Itoa(cfg.Server.Port)))
}

var shellSafeRe = regexp.MustCompile(`^[A-Za-z0-9._:/@%+,=-]+$`)

// shellQuote leaves a plainly safe value bare and single-quotes anything else,
// so sourcing the output always yields the value unchanged.
func shellQuote(s string) string {
	if shellSafeRe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// printConfigRefs prints one "path<TAB>reference" line per secret field.
// SecretRef.String() redacts a plain value, so only references are ever shown.
func printConfigRefs(cfg *config.Config, stdout io.Writer) {
	for _, use := range config.Refs(cfg) {
		writef(stdout, "%s\t%s\n", use.Path, use.Ref.String())
	}
}

// runConfigSet sets one setting to a string value, for example
// "config set secrets.provider file". The edit keeps every other byte of the
// file, and the result must still be a valid configuration or nothing is
// written. The value is an argument, so it is visible in the process list:
// `config set` is for non-secret settings. Validation already refuses a plain
// value in a secret field; use a reference there.
func runConfigSet(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config set", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		writef(stderr, "usage: threattracker config set [--file PATH] PATH VALUE\n")
	}
	file := fs.String(configFileFlag, "", "configuration file (default $"+configEnv+" or "+defaultConfigPath+")")
	if err := fs.Parse(interleaveFlags(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 2 {
		fs.Usage()
		return 2
	}
	key, value := fs.Arg(0), fs.Arg(1)
	path := *file
	if path == "" {
		path = os.Getenv(configEnv)
	}
	if path == "" {
		path = defaultConfigPath
	}

	raw, err := os.ReadFile(path) // #nosec G304 G703 -- the operator names the config file
	if err != nil {
		writef(stderr, "config set: %v\n", err)
		return 2
	}
	edited, err := setPath(raw, key, value)
	if err != nil {
		writef(stderr, "config set: %v\n", err)
		return 2
	}
	if bytes.Equal(edited, raw) {
		writef(stdout, "%s already set\n", key)
		return 0
	}
	w := &config.Writer{Path: path}
	if _, err := w.Save(edited, config.Hash(raw)); err != nil {
		var invalid *config.InvalidError
		if errors.As(err, &invalid) {
			for _, issue := range invalid.Issues {
				printIssue(stderr, path, issue)
			}
			return 1
		}
		writef(stderr, "config set: %v\n", err)
		return 1
	}
	writef(stdout, "set %s\n", key)
	return 0
}

// setPath sets key to value. When a parent mapping is absent it adds the
// shortest missing branch as one nested value, so "secrets.provider" works on
// a file that has no secrets: block yet.
func setPath(raw []byte, key, value string) ([]byte, error) {
	edited, err := config.SetValue(raw, key, value)
	if err == nil {
		return edited, nil
	}
	parts := strings.Split(key, ".")
	for cut := len(parts) - 1; cut >= 1; cut-- {
		var nested any = value
		for i := len(parts) - 1; i >= cut; i-- {
			nested = map[string]any{parts[i]: nested}
		}
		if edited, retry := config.SetValue(raw, strings.Join(parts[:cut], "."), nested); retry == nil {
			return edited, nil
		}
	}
	return nil, err
}

// interleaveFlags moves "--file PATH" in front of the positional arguments so
// the flag may follow them; the flag package stops at the first non-flag.
func interleaveFlags(args []string) []string {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--file" || args[i] == "-file":
			flags = append(flags, args[i])
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		case strings.HasPrefix(args[i], "--file=") || strings.HasPrefix(args[i], "-file="):
			flags = append(flags, args[i])
		default:
			rest = append(rest, args[i])
		}
	}
	return append(flags, rest...)
}
