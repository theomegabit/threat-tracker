package config

// Secrets chooses where secret values live and how the worker seals values.
type Secrets struct {
	Provider         string      `yaml:"provider" json:"provider" jsonschema:"description=Where secret values live,enum=keychain,enum=onepassword,enum=sealed,enum=file,default=keychain"`
	SealingPublicKey string      `yaml:"sealing_public_key" json:"sealing_public_key" jsonschema:"description=Worker X25519 public key used to seal values"`
	OnePassword      OnePassword `yaml:"onepassword" json:"onepassword" jsonschema:"description=1Password provider settings"`
	Keychain         Keychain    `yaml:"keychain" json:"keychain" jsonschema:"description=macOS Keychain provider settings"`
	CacheTTL         Duration    `yaml:"cache_ttl" json:"cache_ttl" jsonschema:"description=Secret cache lifetime,default=5m"`
}

// OnePassword configures the 1Password secrets provider.
type OnePassword struct {
	Vault      string `yaml:"vault" json:"vault" jsonschema:"description=1Password vault name,default=ThreatTracker"`
	AllowWrite bool   `yaml:"allow_write" json:"allow_write" jsonschema:"description=Let the UI save pasted keys as new items"`
}

// Keychain configures the macOS Keychain secrets provider.
type Keychain struct {
	ServicePrefix string `yaml:"service_prefix" json:"service_prefix" jsonschema:"description=Keychain service name; every item the app keeps there uses it,default=threattracker"`
}
