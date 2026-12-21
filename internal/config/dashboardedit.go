package config

import (
	"bytes"
	"errors"
	"strconv"

	"gopkg.in/yaml.v3"
)

// SetDashboards replaces the dashboards list of raw. The rest of the file
// keeps its comments and order (yaml.v3 re-encodes it, as the source editor
// does); the comment above the dashboards key stays. Widget filters are
// written as flow maps and grid positions as {x, y, w, h}, the way the
// documented example writes them.
func SetDashboards(raw []byte, dashboards []Dashboard) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("config: the file root must be a mapping")
	}
	root := doc.Content[0]
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, d := range dashboards {
		seq.Content = append(seq.Content, dashboardNode(d))
	}
	if len(seq.Content) == 0 {
		seq.Style = yaml.FlowStyle
	}
	if i := findKeyIndex(root, "dashboards"); i < 0 {
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "dashboards"}, seq)
	} else {
		copyComments(seq, root.Content[i+1])
		root.Content[i+1] = seq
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

func strNode(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v} }

func intNode(v int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(v)}
}

func mapNode() *yaml.Node { return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"} }

func addPair(m *yaml.Node, key string, v *yaml.Node) {
	m.Content = append(m.Content, strNode(key), v)
}

func dashboardNode(d Dashboard) *yaml.Node {
	m := mapNode()
	addPair(m, "id", strNode(d.ID))
	addPair(m, "name", strNode(d.Name))
	widgets := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, w := range d.Widgets {
		widgets.Content = append(widgets.Content, widgetNode(w))
	}
	if len(widgets.Content) == 0 {
		widgets.Style = yaml.FlowStyle
	}
	addPair(m, "widgets", widgets)
	return m
}

func widgetNode(w Widget) *yaml.Node {
	m := mapNode()
	addPair(m, "id", strNode(w.ID))
	addPair(m, "type", strNode(w.Type))
	if w.Title != "" {
		addPair(m, "title", strNode(w.Title))
	}
	if len(w.Filters) > 0 {
		var f yaml.Node
		if err := f.Encode(w.Filters); err == nil {
			flowStyle(&f)
			addPair(m, "filters", &f)
		}
	}
	layout := mapNode()
	for _, p := range []struct {
		key string
		pos *GridPos
	}{{"lg", w.Layout.LG}, {"md", w.Layout.MD}, {"sm", w.Layout.SM}} {
		if p.pos == nil {
			continue
		}
		pm := mapNode()
		pm.Style = yaml.FlowStyle
		addPair(pm, "x", intNode(p.pos.X))
		addPair(pm, "y", intNode(p.pos.Y))
		addPair(pm, "w", intNode(p.pos.W))
		addPair(pm, "h", intNode(p.pos.H))
		addPair(layout, p.key, pm)
	}
	if len(layout.Content) > 0 {
		addPair(m, "layout", layout)
	}
	return m
}

// flowStyle marks a node and everything under it as flow style, so a filter
// map is one line.
func flowStyle(n *yaml.Node) {
	if n.Kind == yaml.MappingNode || n.Kind == yaml.SequenceNode {
		n.Style = yaml.FlowStyle
	}
	for _, c := range n.Content {
		flowStyle(c)
	}
}
