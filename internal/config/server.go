package config

// Server configures the HTTPS listener: the address and port published to the
// host, the hostname used as the passkey relying-party ID, and TLS.
type Server struct {
	BindAddr string `yaml:"bind_addr" json:"bind_addr" jsonschema:"description=Host address for the published port,default=127.0.0.1"`
	Port     int    `yaml:"port" json:"port" jsonschema:"description=Published HTTPS port,minimum=1,maximum=65535,default=8443"`
	Hostname string `yaml:"hostname" json:"hostname" jsonschema:"description=Passkey (WebAuthn) relying-party ID,default=localhost"`
	TLS      TLS    `yaml:"tls" json:"tls" jsonschema:"description=TLS mode and certificate files"`
	LogLevel string `yaml:"log_level" json:"log_level" jsonschema:"description=Log verbosity,enum=debug,enum=info,enum=warn,enum=error,default=info"`
}

// TLS chooses between a self-signed certificate and mounted certificate files.
type TLS struct {
	Mode     string `yaml:"mode" json:"mode" jsonschema:"description=Self-signed or mounted certificate files,enum=self-signed,enum=files,default=self-signed"`
	CertFile string `yaml:"cert_file" json:"cert_file" jsonschema:"description=TLS certificate file used when mode is files,default=/certs/tls.crt"`
	KeyFile  string `yaml:"key_file" json:"key_file" jsonschema:"description=TLS key file used when mode is files,default=/certs/tls.key"`
}
