package config

// Bounds on what a dashboard may hold. They apply to the file and to the UI
// alike (Validate), so a hand edit cannot make a page the UI refuses to load.
const (
	MaxDashboardTabs    = 24
	MaxDashboardNameLen = 60
	MaxWidgetsPerTab    = 60
	MaxWidgetTitleLen   = 100
	MaxFilterDepth      = 3
	MaxFilterKeys       = 32
	MaxFilterString     = 256
	MaxFilterKeyLen     = 64
	MaxGridX            = 24
	MaxGridY            = 10000
	MaxGridH            = 200
)

// WidgetTypes lists the widget types of design §8.2. It is the enum of
// Widget.Type (the JSON Schema is generated from the struct tag).
var WidgetTypes = []string{"emerging", "top-list", "count", "timeline", "severity", "kev", "watchlist", "cve-tracker", "actors", "techniques", "ioc-summary", "social", "most-discussed", "source-health", "ioc-hits", "llm-usage"}

// Dashboard is one tab of the widget dashboard.
type Dashboard struct {
	ID      string   `yaml:"id" json:"id"`
	Name    string   `yaml:"name" json:"name"`
	Widgets []Widget `yaml:"widgets" json:"widgets"`
}

// Widget is one widget on a dashboard tab.
type Widget struct {
	ID      string         `yaml:"id" json:"id"`
	Type    string         `yaml:"type" json:"type" jsonschema:"enum=emerging,enum=top-list,enum=count,enum=timeline,enum=severity,enum=kev,enum=watchlist,enum=cve-tracker,enum=actors,enum=techniques,enum=ioc-summary,enum=social,enum=most-discussed,enum=source-health,enum=ioc-hits,enum=llm-usage"`
	Title   string         `yaml:"title" json:"title"`
	Filters map[string]any `yaml:"filters" json:"filters"`
	Layout  WidgetLayout   `yaml:"layout" json:"layout"`
}

// WidgetLayout holds the grid position of a widget per screen size.
type WidgetLayout struct {
	LG *GridPos `yaml:"lg" json:"lg"`
	MD *GridPos `yaml:"md" json:"md"`
	SM *GridPos `yaml:"sm" json:"sm"`
}

// GridPos is a grid position: x and y are the origin, w and h the size in
// grid units.
type GridPos struct {
	X int `yaml:"x" json:"x"`
	Y int `yaml:"y" json:"y"`
	W int `yaml:"w" json:"w" jsonschema:"minimum=1"`
	H int `yaml:"h" json:"h" jsonschema:"minimum=1"`
}
