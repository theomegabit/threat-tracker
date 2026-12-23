package config

import "strings"

// SetValueCreatingAny is SetValue for a value of any plain type (bool, int,
// string, list of strings) that also works when a parent mapping is absent: it
// adds the shortest missing branch as one nested value, so
// "integrations.x.enabled" works on a file with no integrations: block yet.
// Like SetValueCreating, it leaves the rest of the file as it was.
func SetValueCreatingAny(raw []byte, key string, value any) ([]byte, error) {
	edited, err := SetValue(raw, key, value)
	if err == nil {
		return edited, nil
	}
	parts := strings.Split(key, ".")
	for cut := len(parts) - 1; cut >= 1; cut-- {
		nested := value
		for i := len(parts) - 1; i >= cut; i-- {
			nested = map[string]any{parts[i]: nested}
		}
		if edited, retry := SetValue(raw, strings.Join(parts[:cut], "."), nested); retry == nil {
			return edited, nil
		}
	}
	return nil, err
}

// RawChange is one value to write at a config path.
type RawChange struct {
	Path  string
	Value any
}

// ApplyChanges writes each change to raw in order (SetValueCreatingAny), so the
// rest of the file keeps its comments and order as far as SetValue allows.
func ApplyChanges(raw []byte, changes []RawChange) ([]byte, error) {
	for _, c := range changes {
		var err error
		if raw, err = SetValueCreatingAny(raw, c.Path, c.Value); err != nil {
			return nil, err
		}
	}
	return raw, nil
}
