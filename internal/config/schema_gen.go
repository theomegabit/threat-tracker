package config

import (
	"bytes"
	"encoding/json"

	"github.com/invopop/jsonschema"
)

//go:generate go run ../../cmd/gen-config-schema > ../../config/threattracker.schema.json

// SchemaID is the canonical $id of the generated JSON Schema.
const SchemaID = "https://github.com/theomegabit/threat-tracker/config/threattracker.schema.json"

// Schema returns the JSON Schema (draft 2020-12) for the configuration file,
// generated from the config types.
func Schema() ([]byte, error) {
	r := &jsonschema.Reflector{
		DoNotReference:             true,
		RequiredFromJSONSchemaTags: true,
	}
	s := r.Reflect(&Config{})
	s.Version = jsonschema.Version
	s.ID = jsonschema.ID(SchemaID)
	compact, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, compact, "", "  "); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
