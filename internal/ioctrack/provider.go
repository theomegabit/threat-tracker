// Package ioctrack is the worker's half of the IOC Tracker (design §8.6): the
// local cross-reference of tracked indicators with the items the feeds
// collected (no network), and the re-check scheduler that asks the enabled
// lookup providers about the indicators a user chose to share.
//
// What it never does: contact an indicator, resolve its name, or look up an
// indicator that is not shared, archived, or not due. Every request goes out
// through the egress client, one counted request at a time.
package ioctrack

import (
	"context"
	"encoding/json"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// Verdicts a provider reports. They are the common panel's words (design §8.6).
const (
	VerdictMalicious  = "malicious"
	VerdictSuspicious = "suspicious"
	VerdictBenign     = "benign"
	VerdictUnknown    = "unknown"
)

// IOC is the indicator a lookup asks about: its type and its normalized value.
type IOC struct {
	ID    int64
	Type  string
	Value string
}

// Result is a provider's answer in the common panel shape.
type Result struct {
	// Verdict is one of the Verdict constants; anything else is stored as unknown.
	Verdict string
	// Score is the provider's own score, when it has one.
	Score *float64
	// Tags and Related are what the provider says about the indicator (malware
	// families, campaigns, related indicators).
	Tags    []string
	Related []string
	// FirstSeen and LastSeen are the provider's dates, when it has them.
	FirstSeen, LastSeen *time.Time
	// Link is the provider's own page for the indicator.
	Link string
	// Raw is the provider's answer, kept when it is small (at most 64 KiB).
	Raw json.RawMessage
}

// Settings is what the scheduler needs to know about a provider under the
// current configuration.
type Settings struct {
	// Enabled is true when the provider is switched on and has everything it
	// needs. Anything else makes zero calls.
	Enabled bool
	// DailyCap is the most requests a UTC day (0 means none).
	DailyCap int
	// PerMinute is the most requests in any 60 seconds (0 means no such limit).
	PerMinute int
}

// Call is what a Lookup gets.
type Call struct {
	// Cfg is the configuration as it was when the pass started.
	Cfg *config.Config
	// HTTP is the egress client: the only way out. A provider asks its own API
	// and nothing else; the indicator is a parameter of that request, never a
	// destination.
	HTTP sources.Fetcher
	// Secret resolves a secret reference the worker holds.
	Secret func(config.SecretRef) (string, bool)
	// placed holds every key LookupAuth put in a request of this call, so
	// the result can be checked for it (echoed).
	placed []string
}

// LookupProvider is one source of reputation and threat-intel for indicators
// (design §10.1). The scheduler owns when it runs, whether it may, the daily
// cap, the history and the change detection; a provider only answers.
//
// One Lookup makes at most one request, and the scheduler has already counted
// it against the provider's daily cap before calling.
//
// DNS-over-HTTPS (ioc_tracker.dns_over_https) is opt-in and belongs with the
// providers that need a resolved address (passive DNS); the hook is Call: a
// provider that needs it will be given a resolver there. Nothing in this
// package resolves a name.
type LookupProvider interface {
	// ID is the provider's id under ioc_tracker.providers.
	ID() string
	// Types are the indicator types the provider can be asked about.
	Types() []string
	// Settings reads the provider's state from the configuration.
	Settings(cfg *config.Config) Settings
	// Lookup asks the provider about one indicator.
	Lookup(ctx context.Context, c *Call, ioc IOC) (Result, error)
}

// Registered returns the lookup providers of this build.
func Registered() []LookupProvider { return providers() }
