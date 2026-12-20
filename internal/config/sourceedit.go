package config

import (
	"bytes"
	"errors"
	"strconv"

	"gopkg.in/yaml.v3"
)

// ErrSourceNotFound means no source in the file has the id.
var ErrSourceNotFound = errors.New("config: no source with that id")

// ErrSourceExists means a source with the id is already in the file.
var ErrSourceExists = errors.New("config: a source with that id already exists")

// AddSource appends s to the sources list of raw. The rest of the file keeps
// its comments and order (yaml.v3 re-encodes it, as SetValue does for a
// structure it cannot edit in place).
func AddSource(raw []byte, s Source) ([]byte, error) {
	return editSources(raw, func(seq *yaml.Node) error {
		if sourceIndex(seq, s.ID) >= 0 {
			return ErrSourceExists
		}
		seq.Content = append(seq.Content, sourceNode(s))
		return nil
	})
}

// ReplaceSource replaces the source with the given id by s (whose id may
// differ, which renames it).
func ReplaceSource(raw []byte, id string, s Source) ([]byte, error) {
	return editSources(raw, func(seq *yaml.Node) error {
		i := sourceIndex(seq, id)
		if i < 0 {
			return ErrSourceNotFound
		}
		if s.ID != id && sourceIndex(seq, s.ID) >= 0 {
			return ErrSourceExists
		}
		n := sourceNode(s)
		copyComments(n, seq.Content[i])
		seq.Content[i] = n
		return nil
	})
}

// RemoveSource deletes the source with the given id.
func RemoveSource(raw []byte, id string) ([]byte, error) {
	return editSources(raw, func(seq *yaml.Node) error {
		i := sourceIndex(seq, id)
		if i < 0 {
			return ErrSourceNotFound
		}
		seq.Content = append(seq.Content[:i], seq.Content[i+1:]...)
		return nil
	})
}

// SetSourceEnabled turns the source with the given id on or off. Only that
// one value changes in the file when it is written as a plain scalar.
func SetSourceEnabled(raw []byte, id string, enabled bool) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	seq := sourcesNode(&doc)
	if seq == nil {
		return nil, ErrSourceNotFound
	}
	i := sourceIndex(seq, id)
	if i < 0 {
		return nil, ErrSourceNotFound
	}
	return SetValue(raw, "sources["+strconv.Itoa(i)+"].enabled", enabled)
}

// sourcesNode returns the sources sequence of a parsed document, or nil.
func sourcesNode(doc *yaml.Node) *yaml.Node {
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	root := doc.Content[0]
	i := findKeyIndex(root, "sources")
	if i < 0 || root.Content[i+1].Kind != yaml.SequenceNode {
		return nil
	}
	return root.Content[i+1]
}

func sourceIndex(seq *yaml.Node, id string) int {
	for i, n := range seq.Content {
		if n.Kind != yaml.MappingNode {
			continue
		}
		if k := findKeyIndex(n, "id"); k >= 0 && n.Content[k+1].Value == id {
			return i
		}
	}
	return -1
}

// editSources parses raw, hands the sources sequence (created when missing or
// empty) to fn, and re-encodes the document.
func editSources(raw []byte, fn func(seq *yaml.Node) error) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("config: the file root must be a mapping")
	}
	root := doc.Content[0]
	var seq *yaml.Node
	i := findKeyIndex(root, "sources")
	switch {
	case i < 0:
		seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "sources"}, seq)
	case root.Content[i+1].Kind == yaml.SequenceNode:
		seq = root.Content[i+1]
	case root.Content[i+1].Tag == "!!null":
		seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		copyComments(seq, root.Content[i+1])
		root.Content[i+1] = seq
	default:
		return nil, errors.New("config: sources must be a list")
	}
	if err := fn(seq); err != nil {
		return nil, err
	}
	// An empty flow list ("[]") would print the whole list in flow style.
	if len(seq.Content) > 0 {
		seq.Style = 0
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(detectIndent(root))
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// sourceNode renders s as a mapping with the keys in the documented order,
// leaving out fields that are empty.
func sourceNode(s Source) *yaml.Node {
	m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	add := func(key string, v *yaml.Node) {
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, v)
	}
	str := func(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v} }
	add("id", str(s.ID))
	add("name", str(s.Name))
	add("type", str(s.Type))
	if s.URL != "" {
		add("url", str(s.URL))
	}
	add("enabled", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(s.Enabled)})
	add("interval", str(s.Interval.String()))
	if len(s.Tags) > 0 {
		tags := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
		for _, t := range s.Tags {
			tags.Content = append(tags.Content, str(t))
		}
		add("tags", tags)
	}
	add("trust", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(s.Trust)})
	if a := s.Auth; a != nil {
		am := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, kv := range [][2]string{{"header", a.Header}, {"value", a.Value}, {"secret", string(a.Secret)}} {
			if kv[1] != "" {
				am.Content = append(am.Content, str(kv[0]), str(kv[1]))
			}
		}
		add("auth", am)
	}
	if mp := s.Mapping; mp != nil {
		mm := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, kv := range [][2]string{{"items", mp.Items}, {"title", mp.Title}, {"link", mp.Link}, {"published", mp.Published}, {"body", mp.Body}} {
			if kv[1] != "" {
				mm.Content = append(mm.Content, str(kv[0]), str(kv[1]))
			}
		}
		add("mapping", mm)
	}
	if s.Notes != "" {
		add("notes", str(s.Notes))
	}
	return m
}

// SourceByID returns the source with the given id.
func (c *Config) SourceByID(id string) (Source, bool) {
	for _, s := range c.Sources {
		if s.ID == id {
			return s, true
		}
	}
	return Source{}, false
}
