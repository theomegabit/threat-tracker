// Package cli implements the threattracker command line: subcommand dispatch,
// the embedded web server and the container health check.
package cli

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
)

const (
	// DefaultListen is the address the web server binds when TT_LISTEN is unset.
	DefaultListen = ":8443"
	// listenEnv overrides the web server listen address.
	listenEnv = "TT_LISTEN"
)

const usage = `usage: threattracker <command> [arguments]

commands:
  web                  serve the web UI and API on TT_LISTEN (default ` + DefaultListen + `)
  worker               run the background worker
  migrate              apply database migrations
  migrate status       print the applied and pending schema migrations
  healthcheck          request the local /healthz endpoint and exit 0 on 200
  config validate      validate the configuration file
  config show          print the effective configuration
  config env           print the resolved environment settings
  config refs          list the secret references the configuration uses
  secret seal          seal a value read from stdin (not implemented yet)
  secret rotate-key    rotate the value sealing key (not implemented yet)
  version              print the version

environment:
  TT_LISTEN            listen address for web and healthcheck (default ` + DefaultListen + `)
  TT_DB_HOST           Postgres host for migrate (default postgres)
  TT_DB_PORT           Postgres port for migrate (default 5432)
  TT_DB_NAME           database name for migrate (default threattracker)
  TT_DB_USER           Postgres role for migrate
  TT_DB_PASSWORD_FILE  file holding that role's password
  TT_DB_SSLMODE        libpq sslmode for migrate (default disable: the backend network is internal)
  TT_CONFIG            configuration file for worker (default config/threattracker.yaml)
  TT_WORKER_HEALTH_LISTEN worker health address (default 127.0.0.1:8081)

Run "threattracker <command> -h" for details on a command.
`

// command is one threattracker subcommand: its full command path (one word, or
// "group sub" for two-word commands), the one-line description printed by
// "threattracker <command> -h", and, for a command group, its subcommands.
type command struct {
	name  string
	brief string
	subs  []string
}

// commands lists every command in usage order; a group precedes its members.
var commands = []command{
	{"web", "serve the web UI and API on TT_LISTEN (default " + DefaultListen + ")", nil},
	{"worker", "run the background worker", nil},
	{"migrate", "apply database migrations, or print their status", []string{"status"}},
	{"migrate status", "print the applied and pending schema migrations", nil},
	{"healthcheck", "request the local /healthz endpoint and exit 0 on 200", nil},
	{"config", "inspect and validate the configuration", []string{"validate", "show", "env", "refs"}},
	{"config validate", "validate the configuration file", nil},
	{"config show", "print the effective configuration", nil},
	{"config env", "print the resolved environment settings", nil},
	{"config refs", "list the secret references the configuration uses", nil},
	{"secret", "seal secret values and manage the sealing key", []string{"seal", "rotate-key"}},
	{"secret seal", "seal a value read from stdin (not implemented yet, P1)", nil},
	{"secret rotate-key", "rotate the value sealing key (not implemented yet, P1)", nil},
	{"version", "print the version", nil},
}

// optionalSubs lists the command groups whose subcommand may be left out: the
// bare command then runs its default action (migrate applies the migrations).
var optionalSubs = map[string]bool{"migrate": true}

// lookup returns the command whose full path is name.
func lookup(name string) (command, bool) {
	for _, cmd := range commands {
		if cmd.name == name {
			return cmd, true
		}
	}
	return command{}, false
}

// Run dispatches args and returns the process exit code.
func Run(args []string, version string, stdout, stderr io.Writer) int {
	logger := slog.New(slog.NewJSONHandler(stderr, nil))

	if len(args) == 0 {
		writeString(stderr, usage)
		return 2
	}

	// A top-level help request succeeds; no arguments at all does not.
	if args[0] == "help" || isHelp(args[0]) {
		writeString(stdout, usage)
		return 0
	}

	cmd, known := lookup(args[0])
	if !known {
		writef(stderr, "threattracker: unknown command %q\n\n", args[0])
		writeString(stderr, usage)
		return 2
	}

	rest := args[1:]
	if len(cmd.subs) > 0 {
		if len(rest) == 0 {
			if !optionalSubs[cmd.name] {
				writef(stderr, "threattracker: %s needs a subcommand: %s\n\n", cmd.name, strings.Join(cmd.subs, ", "))
				writeString(stderr, usage)
				return 2
			}
		} else if isHelp(rest[0]) {
			writef(stdout, "%s: %s\n", cmd.name, cmd.brief)
			return 0
		} else {
			sub, found := lookup(cmd.name + " " + rest[0])
			if !found || len(sub.subs) > 0 {
				writef(stderr, "threattracker: unknown %s subcommand %q (want %s)\n\n",
					cmd.name, rest[0], strings.Join(cmd.subs, ", "))
				writeString(stderr, usage)
				return 2
			}
			cmd, rest = sub, rest[1:]
		}
	}

	if len(rest) > 0 && isHelp(rest[0]) {
		writef(stdout, "%s: %s\n", cmd.name, cmd.brief)
		return 0
	}
	if len(rest) > 0 && !strings.HasPrefix(cmd.name, "config ") && cmd.name != "healthcheck" {
		writef(stderr, "threattracker: %s: unexpected argument %q\n\n", cmd.name, rest[0])
		writeString(stderr, usage)
		return 2
	}

	switch cmd.name {
	case "version":
		writef(stdout, "threattracker %s\n", version)
		return 0
	case "web":
		return runWeb(logger)
	case "worker":
		return runWorker(logger)
	case "healthcheck":
		return runHealthcheck(rest, stderr)
	case "config validate", "config show", "config env", "config refs":
		return runConfig(cmd.name, rest, stdout, stderr)
	case "migrate":
		return runMigrate(logger, stdout, false)
	case "migrate status":
		return runMigrate(logger, stdout, true)
	default:
		return notImplemented(stderr, cmd.name)
	}
}

// isHelp reports whether arg is a help flag.
func isHelp(arg string) bool {
	return arg == "-h" || arg == "--help"
}

// notImplemented reports a P0 stub and returns the usage exit code.
func notImplemented(stderr io.Writer, name string) int {
	writef(stderr, "%s: not implemented yet (P1)\n", name)
	return 2
}

// writeString writes s to w and drops the error: a failed write to the
// process's own stdout or stderr cannot be recovered from or reported anywhere,
// so the error is discarded in this one place instead of at every call site.
func writeString(w io.Writer, s string) {
	_, _ = io.WriteString(w, s)
}

// writef formats its arguments into w and drops the write error for the same
// reason as writeString.
func writef(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}
