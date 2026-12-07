// Package db owns the database connection settings and the migration runner
// used by the one-shot "threattracker migrate" job.
package db

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Environment variables that describe the database connection. The password is
// deliberately not one of them: it is read from the file TT_DB_PASSWORD_FILE
// names, so it never appears in the environment of the process or in a log.
const (
	envHost         = "TT_DB_HOST"
	envPort         = "TT_DB_PORT"
	envName         = "TT_DB_NAME"
	envUser         = "TT_DB_USER"
	envPasswordFile = "TT_DB_PASSWORD_FILE" // #nosec G101 -- an environment variable name, not a credential
	envSSLMode      = "TT_DB_SSLMODE"
)

// Defaults for the optional settings. TT_DB_SSLMODE defaults to disable because
// the backend network is internal and the only client reaching Postgres is the
// compose stack itself; operators that move Postgres off that network must set
// TT_DB_SSLMODE=verify-full.
const (
	defaultHost    = "postgres"
	defaultPort    = "5432"
	defaultName    = "threattracker"
	defaultSSLMode = "disable"
)

// applicationName labels the migration job's sessions in pg_stat_activity.
const applicationName = "threattracker-migrate"

// connectTimeout bounds one connection attempt so a wedged database fails the
// job instead of hanging it.
const connectTimeout = 10 * time.Second

// allowedSSLModes are the libpq sslmode values pgx accepts. They are checked
// here so a typo fails with a message that lists the valid choices.
var allowedSSLModes = map[string]bool{
	"disable":     true,
	"allow":       true,
	"prefer":      true,
	"require":     true,
	"verify-ca":   true,
	"verify-full": true,
}

// settings is the fully resolved connection description. Its url method never
// includes the password, so a settings value is safe to log.
type settings struct {
	host     string
	port     string
	name     string
	user     string
	password string
	sslMode  string
}

// Config returns the pgx connection configuration for the migration job. The
// password is read from TT_DB_PASSWORD_FILE and is never part of the DSN or of
// an error message.
func Config() (*pgx.ConnConfig, error) {
	s, err := loadSettings()
	if err != nil {
		return nil, err
	}
	cfg, err := pgx.ParseConfig(s.url())
	if err != nil {
		return nil, fmt.Errorf("invalid database settings: %w", err)
	}
	s.apply(cfg)
	return cfg, nil
}

// PoolConfig returns the pgxpool configuration River migrations run on. It is
// built the same way as Config, so it shares the password handling.
func PoolConfig() (*pgxpool.Config, error) {
	s, err := loadSettings()
	if err != nil {
		return nil, err
	}
	cfg, err := pgxpool.ParseConfig(s.url())
	if err != nil {
		return nil, fmt.Errorf("invalid database settings: %w", err)
	}
	s.apply(cfg.ConnConfig)
	// The one-shot migration job needs a single connection; a small cap keeps
	// it from opening a pool sized for the CPU count.
	cfg.MaxConns = 2
	return cfg, nil
}

// loadSettings resolves every TT_DB_* variable and reads the password file.
func loadSettings() (settings, error) {
	s := settings{
		host:    envOrDefault(envHost, defaultHost),
		port:    envOrDefault(envPort, defaultPort),
		name:    envOrDefault(envName, defaultName),
		user:    os.Getenv(envUser),
		sslMode: envOrDefault(envSSLMode, defaultSSLMode),
	}

	// The password file is checked first so a missing or unsafe secret is
	// reported even when another setting is also wrong.
	password, err := readPasswordFile(os.Getenv(envPasswordFile))
	if err != nil {
		return settings{}, err
	}

	if s.user == "" {
		return settings{}, fmt.Errorf("%s is not set", envUser)
	}
	if port, err := strconv.ParseUint(s.port, 10, 16); err != nil || port == 0 {
		return settings{}, fmt.Errorf("%s: %q is not a port number", envPort, s.port)
	}
	if !allowedSSLModes[s.sslMode] {
		return settings{}, fmt.Errorf("%s: %q is not one of disable, allow, prefer, require, verify-ca, verify-full",
			envSSLMode, s.sslMode)
	}

	s.password = password
	return s, nil
}

// url renders the connection URL without the password. It is used both to
// parse the settings and, if a parse ever fails, in an error that is safe to
// show because it cannot contain the password.
func (s settings) url() string {
	u := url.URL{
		Scheme:   "postgres",
		User:     url.User(s.user),
		Host:     net.JoinHostPort(s.host, s.port),
		Path:     "/" + s.name,
		RawQuery: url.Values{"sslmode": {s.sslMode}}.Encode(),
	}
	return u.String()
}

// apply fills in the fields the secret-free URL cannot carry.
func (s settings) apply(cfg *pgx.ConnConfig) {
	cfg.Password = s.password
	cfg.ConnectTimeout = connectTimeout
	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = make(map[string]string, 1)
	}
	cfg.RuntimeParams["application_name"] = applicationName
}

// readPasswordFile returns the password stored in path. The file must exist,
// must be a regular file, must not be world-readable and must not be empty
// once trailing newlines are removed.
func readPasswordFile(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%s is not set", envPasswordFile)
	}

	// #nosec G304 G703 -- the path is an operator-supplied configuration value
	// (TT_DB_PASSWORD_FILE), not data from an untrusted request.
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", envPasswordFile, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s: %s is not a regular file", envPasswordFile, path)
	}
	if perm := info.Mode().Perm(); perm&0o004 != 0 {
		return "", fmt.Errorf("%s: %s is world-readable (mode %04o); remove the others-read bit",
			envPasswordFile, path, perm)
	}

	// #nosec G304 G703 -- same operator-supplied path as the Stat above.
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", envPasswordFile, err)
	}

	// A trailing newline is an artefact of how secrets are often written to a
	// file; a password never ends with one on purpose.
	password := strings.TrimRight(string(raw), "\r\n")
	if password == "" {
		return "", fmt.Errorf("%s: %s is empty", envPasswordFile, path)
	}
	return password, nil
}

// envOrDefault returns the value of key, or def when key is unset or empty.
func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
