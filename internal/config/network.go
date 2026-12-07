package config

// Network holds the egress allowlist. Private, loopback, link-local and
// metadata addresses are always blocked and cannot be allowed here.
type Network struct {
	EgressAllowlist EgressAllowlist `yaml:"egress_allowlist" json:"egress_allowlist" jsonschema:"description=Egress allowlist (off by default)"`
}

// EgressAllowlist restricts egress, when enabled, to the listed domains plus
// the API domains of any enabled integration.
type EgressAllowlist struct {
	Enabled bool     `yaml:"enabled" json:"enabled" jsonschema:"description=When true only listed domains are allowed"`
	Domains []string `yaml:"domains" json:"domains" jsonschema:"description=Allowed domains"`
}
