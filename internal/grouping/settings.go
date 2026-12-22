// Package grouping holds what groups items and what ages them out: the title
// clusters and watchlist hits the worker maintains (design §7), the read-only
// query that groups items for the list views, and the nightly retention job
// (design §13). Grouping is applied when a list is queried, so switching the
// mode needs no write.
package grouping

import (
	"fmt"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// Modes are the values of grouping.mode.
const (
	ModeCVETitle = "cve+title"
	ModeActor    = "actor"
	ModeNone     = "none"
)

// ValidMode reports whether mode is one of the three grouping modes.
func ValidMode(mode string) bool {
	return mode == ModeCVETitle || mode == ModeActor || mode == ModeNone
}

// Settings are the grouping settings that decide a title cluster.
type Settings struct {
	Similarity float64
	Window     time.Duration
}

func settingsOf(cfg *config.Config) Settings {
	return Settings{Similarity: cfg.Grouping.TitleSimilarity, Window: time.Duration(cfg.Grouping.Window)}
}

// params is the text the stored epoch stands for: when it changes, the clusters
// of recent items are computed again.
func (s Settings) params() string {
	return fmt.Sprintf("sim=%.4f;window=%ds", s.Similarity, int64(s.Window/time.Second))
}
