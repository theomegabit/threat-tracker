package config

import (
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var backtickValueRE = regexp.MustCompile("`[^`]*`")

// CheckRaw parses and validates raw configuration in one operation. A nil
// config always means at least one error is present in issues. Parse errors
// are converted to path-aware, redacted issues so callers do not need to
// interpret yaml.v3 errors themselves.
func CheckRaw(raw []byte) (*Config, []Issue) {
	cfg, parseErr := Parse(raw)
	if parseErr != nil {
		cfg = nil
	}
	validationConfig := cfg
	if validationConfig == nil {
		validationConfig = Default()
	}
	issues := Validate(validationConfig, raw)
	for i := range issues {
		// Semantic range checks normally include the decoded duration. Keep
		// CheckRaw safe to expose as an event payload while preserving format
		// errors at the same path.
		switch {
		case issues[i].Path == "retention.items" && strings.HasPrefix(issues[i].Message, "items must be between"):
			issues[i].Message = "items must be between 7d and 7y"
		case strings.HasPrefix(issues[i].Path, "sources[") && strings.HasSuffix(issues[i].Path, ".interval") && strings.HasPrefix(issues[i].Message, "interval must be between"):
			issues[i].Message = "interval must be between 1m and 7d"
		}
	}

	if parseErr != nil {
		rootIsMapping := yamlRootIsMapping(raw)
		pathIssues := make([]Issue, 0, len(issues))
		for _, issue := range issues {
			if issue.Path != "" && rootIsMapping {
				pathIssues = append(pathIssues, issue)
			}
		}
		issues = pathIssues
		if !HasErrors(issues) {
			line := yamlErrorLine(parseErr)
			path := ""
			if rootIsMapping {
				path = pathAtLine(lineMap(raw), line)
			}
			if strings.Contains(parseErr.Error(), "duration") {
				if durationPath, durationLine, ok := firstDurationFailure(raw); ok {
					path, line = durationPath, durationLine
				}
			}
			issues = append(issues, Issue{
				Path:     path,
				Line:     line,
				Severity: "error",
				Message:  safeParseMessage(parseErr),
			})
		}
	}

	sortIssues(issues)
	if cfg == nil && !HasErrors(issues) {
		// Keep the helper's invariant even for an unusual decoder error that
		// cannot be represented by yaml.v3's usual line-bearing errors.
		message := "configuration could not be parsed"
		if parseErr != nil {
			message = safeParseMessage(parseErr)
		}
		issues = append(issues, Issue{Severity: "error", Message: message})
		sortIssues(issues)
	}
	return cfg, issues
}

func yamlRootIsMapping(raw []byte) bool {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil || len(doc.Content) == 0 {
		return false
	}
	return doc.Content[0].Kind == yaml.MappingNode
}

var durationType = reflect.TypeOf(Duration(0))

// firstDurationFailure locates the Duration field whose YAML decoder failed.
// yaml.v3 does not attach a line to errors returned by UnmarshalYAML, so the
// node tree and Config's field tags provide the missing location.
func firstDurationFailure(raw []byte) (string, int, bool) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil || len(doc.Content) == 0 {
		return "", 0, false
	}
	var walk func(reflect.Type, *yaml.Node, string) (string, int, bool)
	walk = func(t reflect.Type, node *yaml.Node, path string) (string, int, bool) {
		for t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		if t == durationType {
			var d Duration
			if err := d.UnmarshalYAML(node); err != nil {
				return path, node.Line, true
			}
			return "", 0, false
		}
		switch t.Kind() {
		case reflect.Struct:
			if node.Kind != yaml.MappingNode {
				return "", 0, false
			}
			fields := make(map[string]reflect.Type, t.NumField())
			for i := 0; i < t.NumField(); i++ {
				field := t.Field(i)
				name := strings.Split(field.Tag.Get("yaml"), ",")[0]
				if name == "" || name == "-" {
					name = field.Name
				}
				fields[name] = field.Type
			}
			for i := 0; i+1 < len(node.Content); i += 2 {
				key, value := node.Content[i], node.Content[i+1]
				if childType, ok := fields[key.Value]; ok {
					childPath := key.Value
					if path != "" {
						childPath = path + "." + childPath
					}
					if p, line, ok := walk(childType, value, childPath); ok {
						return p, line, true
					}
				}
			}
		case reflect.Slice, reflect.Array:
			if node.Kind == yaml.SequenceNode {
				for i, item := range node.Content {
					childPath := path + "[" + strconv.Itoa(i) + "]"
					if p, line, ok := walk(t.Elem(), item, childPath); ok {
						return p, line, true
					}
				}
			}
		case reflect.Map:
			if node.Kind == yaml.MappingNode {
				for i := 0; i+1 < len(node.Content); i += 2 {
					key, value := node.Content[i], node.Content[i+1]
					childPath := key.Value
					if path != "" {
						childPath = path + "." + childPath
					}
					if p, line, ok := walk(t.Elem(), value, childPath); ok {
						return p, line, true
					}
				}
			}
		}
		return "", 0, false
	}
	return walk(reflect.TypeOf(Config{}), doc.Content[0], "")
}

func safeParseMessage(err error) string {
	message := err.Error()
	message = strings.TrimPrefix(message, "yaml: unmarshal errors:\n")
	message = strings.TrimPrefix(message, "yaml: unmarshal errors: ")
	if strings.Contains(message, "duration") {
		return durationMessage
	}
	// yaml.v3 uses single and double quotes for structural tokens such as
	// ',' and ']'. Only backtick fragments in its decode errors are values.
	message = backtickValueRE.ReplaceAllString(message, "")
	return message
}

// pathAtLine returns the deepest YAML path whose value starts on line. A
// scalar at the root has no path, so the empty string is returned.
func pathAtLine(lines map[string]int, line int) string {
	if line == 0 {
		return ""
	}
	best := ""
	depth := -1
	for path, n := range lines {
		if n != line {
			continue
		}
		candidateDepth := strings.Count(path, ".") + strings.Count(path, "[") + 1
		if candidateDepth > depth || (candidateDepth == depth && path < best) {
			best = path
			depth = candidateDepth
		}
	}
	return best
}

func sortIssues(issues []Issue) {
	sort.SliceStable(issues, func(i, j int) bool {
		a, b := issues[i], issues[j]
		if a.Line == 0 && b.Line != 0 {
			return false
		}
		if b.Line == 0 && a.Line != 0 {
			return true
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Path < b.Path
	})
}
