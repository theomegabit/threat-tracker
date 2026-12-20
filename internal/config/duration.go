package config

import (
	"fmt"
	"strconv"
	"time"

	"github.com/invopop/jsonschema"
	"gopkg.in/yaml.v3"
)

// Duration is a time interval written with one unit: s (seconds), m (minutes),
// h (hours), d (days of 24h), w (weeks of 7d) or y (years of 365d). It parses
// strings like "30m" or "7d" and serialises back to the shortest exact
// single-unit form.
type Duration time.Duration

const (
	second Duration = Duration(time.Second)
	minute Duration = Duration(time.Minute)
	hour   Duration = Duration(time.Hour)
	day    Duration = 24 * hour
	week   Duration = 7 * day
	year   Duration = 365 * day
)

// UnmarshalYAML parses a duration scalar such as "15m" or "7d".
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("duration must be a string, got %s", node.ShortTag())
	}
	s := node.Value
	if len(s) < 2 {
		return fmt.Errorf("invalid duration %q", s)
	}
	unit := s[len(s)-1]
	var mul Duration
	switch unit {
	case 's':
		mul = second
	case 'm':
		mul = minute
	case 'h':
		mul = hour
	case 'd':
		mul = day
	case 'w':
		mul = week
	case 'y':
		mul = year
	default:
		return fmt.Errorf("invalid duration %q: unit must be one of s, m, h, d, w, y", s)
	}
	num := s[:len(s)-1]
	for i := 0; i < len(num); i++ {
		if num[i] < '0' || num[i] > '9' {
			return fmt.Errorf("invalid duration %q", s)
		}
	}
	n, err := strconv.ParseInt(num, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid duration %q", s)
	}
	if n > int64((1<<63-1)/time.Duration(mul)) {
		return fmt.Errorf("duration %q overflows", s)
	}
	*d = Duration(time.Duration(n) * time.Duration(mul))
	return nil
}

// MarshalYAML serialises the duration to its shortest exact single-unit form.
func (d Duration) MarshalYAML() (any, error) {
	return d.String(), nil
}

// String returns the shortest exact single-unit form, such as "90m", "3d" or
// "1w". The largest unit that divides the value evenly wins.
func (d Duration) String() string {
	if d == 0 {
		return "0s"
	}
	units := []struct {
		size Duration
		unit string
	}{
		{year, "y"},
		{week, "w"},
		{day, "d"},
		{hour, "h"},
		{minute, "m"},
		{second, "s"},
	}
	for _, u := range units {
		if int64(d)%int64(u.size) == 0 {
			return strconv.FormatInt(int64(d)/int64(u.size), 10) + u.unit
		}
	}
	return strconv.FormatInt(int64(d)/int64(second), 10) + "s"
}

// JSONSchema returns the JSON Schema for a duration: a string matching the
// unit pattern.
func (Duration) JSONSchema() *jsonschema.Schema {
	return &jsonschema.Schema{
		Type:    "string",
		Pattern: `^[0-9]+(s|m|h|d|w|y)$`,
	}
}

// ParseDuration parses a duration written like "15m", "6h" or "7d".
func ParseDuration(s string) (Duration, error) {
	var d Duration
	err := d.UnmarshalYAML(&yaml.Node{Kind: yaml.ScalarNode, Value: s})
	return d, err
}
