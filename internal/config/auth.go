package config

// Auth is the sign-in policy. The accounts themselves live in the database,
// not in this file.
type Auth struct {
	DefaultMode        string   `yaml:"default_mode" json:"default_mode" jsonschema:"description=Sign-in mode,enum=password+passkey,enum=passkey-only,default=password+passkey"`
	PasswordMinLength  int      `yaml:"password_min_length" json:"password_min_length" jsonschema:"description=Minimum password length,minimum=12,default=12"`
	SessionIdleTimeout Duration `yaml:"session_idle_timeout" json:"session_idle_timeout" jsonschema:"description=Idle session timeout,default=30m"`
	SessionMaxAge      Duration `yaml:"session_max_age" json:"session_max_age" jsonschema:"description=Absolute session maximum age,default=12h"`
	Lockout            Lockout  `yaml:"lockout" json:"lockout" jsonschema:"description=Per-account and per-IP brute-force backoff"`
}

// Lockout is the per-account and per-IP brute-force backoff.
type Lockout struct {
	MaxAttempts int      `yaml:"max_attempts" json:"max_attempts" jsonschema:"description=Allowed failed attempts before lockout,minimum=1,default=5"`
	BaseDelay   Duration `yaml:"base_delay" json:"base_delay" jsonschema:"description=Initial backoff delay doubled each failure,default=30s"`
}
