package config

// Source is one feed or API the worker polls. Every source, including the
// built-ins, ships disabled.
type Source struct {
	ID       string         `yaml:"id" json:"id"`
	Name     string         `yaml:"name" json:"name"`
	Type     string         `yaml:"type" json:"type" jsonschema:"enum=feed,enum=cisa-kev,enum=nvd-cve,enum=github-advisories,enum=json-api"`
	URL      string         `yaml:"url" json:"url"`
	Enabled  bool           `yaml:"enabled" json:"enabled"`
	Interval Duration       `yaml:"interval" json:"interval"`
	Tags     []string       `yaml:"tags" json:"tags"`
	Trust    int            `yaml:"trust" json:"trust" jsonschema:"minimum=1,maximum=5"`
	Auth     *SourceAuth    `yaml:"auth" json:"auth"`
	Mapping  *SourceMapping `yaml:"mapping" json:"mapping"`
	Notes    string         `yaml:"notes" json:"notes"`
}

// SourceAuth is an optional HTTP auth header for a source.
type SourceAuth struct {
	Header string    `yaml:"header" json:"header"`
	Value  string    `yaml:"value" json:"value"`
	Secret SecretRef `yaml:"secret" json:"secret"`
}

// SourceMapping maps fields of a json-api response to item fields.
type SourceMapping struct {
	Items     string `yaml:"items" json:"items"`
	Title     string `yaml:"title" json:"title"`
	Link      string `yaml:"link" json:"link"`
	Published string `yaml:"published" json:"published"`
	Body      string `yaml:"body" json:"body"`
}
