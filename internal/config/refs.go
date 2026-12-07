package config

import (
	"fmt"
	"reflect"
	"strings"
)

// RefUse records one secret reference and where it lives in the config file.
type RefUse struct {
	Path string    `json:"path"` // YAML path, e.g. "integrations.reddit.client_secret"
	Ref  SecretRef `json:"ref"`  // the reference, e.g. "op://ThreatTracker/Reddit/client_secret"
}

var secretRefType = reflect.TypeOf(SecretRef(""))

// Refs returns every secret reference field in c with its YAML path, in
// document order. Empty references are included so callers can tell "not set"
// apart from a set value.
func Refs(c *Config) []RefUse {
	var out []RefUse
	collectSecretRefs(reflect.ValueOf(c), "", &out)
	return out
}

// collectSecretRefs walks the config value tree and records every SecretRef
// field with its YAML path.
func collectSecretRefs(v reflect.Value, path string, out *[]RefUse) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		collectSecretRefs(v.Elem(), path, out)
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < v.NumField(); i++ {
			f := t.Field(i)
			name := yamlFieldName(f)
			if name == "" {
				continue
			}
			child := name
			if path != "" {
				child = path + "." + name
			}
			collectSecretRefs(v.Field(i), child, out)
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			collectSecretRefs(v.Index(i), fmt.Sprintf("%s[%d]", path, i), out)
		}
	case reflect.String:
		if v.Type() == secretRefType {
			*out = append(*out, RefUse{Path: path, Ref: SecretRef(v.String())})
		}
	}
}

// yamlFieldName returns the YAML key for a struct field, or "" if the field is
// dropped (yaml:"-").
func yamlFieldName(f reflect.StructField) string {
	tag := f.Tag.Get("yaml")
	if tag == "" {
		return strings.ToLower(f.Name)
	}
	if i := strings.IndexByte(tag, ','); i >= 0 {
		tag = tag[:i]
	}
	if tag == "-" {
		return ""
	}
	return tag
}
