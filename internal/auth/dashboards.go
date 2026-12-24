package auth

import (
	"errors"
	"os"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// dashboardAPI is what the dashboard and appearance endpoints need: the config
// file and the writer that saves it (the one the rest of web uses, so the
// watcher records each change as made in the UI and writes a config-versions
// row).
type dashboardAPI struct {
	path   string
	writer *config.Writer
}

// EnableDashboards turns on GET/PUT /api/dashboards and PUT /api/appearance
// (design §8.1, §9.2). Both validate and save through the config writer exactly
// as a hand edit would be checked. Call it before the server starts serving.
func (s *Service) EnableDashboards(path string, writer *config.Writer) {
	s.dashboards = &dashboardAPI{path: path, writer: writer}
}

// dashboardView is what GET /api/dashboards returns. Hash is the version of the
// whole file the answer was read from: a save must send it back as base, and is
// refused (409) when the file has changed since.
type dashboardView struct {
	Dashboards []config.Dashboard `json:"dashboards"`
	Appearance config.Appearance  `json:"appearance"`
	Hash       string             `json:"hash"`
}

type dashboardInput struct {
	Base       string             `json:"base"`
	Dashboards []config.Dashboard `json:"dashboards"`
}

type appearanceInput struct {
	Base  string `json:"base"`
	Theme string `json:"theme"`
}

func (q *request) dashboardCfg() (raw []byte, cfg *config.Config, ok bool) {
	api := q.s.dashboards
	if api == nil {
		jsonError(q.w, 503, "dashboards are unavailable")
		return nil, nil, false
	}
	raw, err := os.ReadFile(api.path) // #nosec G304 G703 -- the operator-named config file
	if err != nil {
		jsonError(q.w, 503, "configuration unavailable")
		return nil, nil, false
	}
	cfg, issues := config.CheckRaw(raw)
	if cfg == nil || config.HasErrors(issues) {
		jsonError(q.w, 409, "configuration is invalid")
		return nil, nil, false
	}
	return raw, cfg, true
}

func (q *request) getDashboards() {
	raw, cfg, ok := q.dashboardCfg()
	if !ok {
		return
	}
	ds := cfg.Dashboards
	if ds == nil {
		ds = []config.Dashboard{}
	}
	for i := range ds {
		if ds[i].Widgets == nil {
			ds[i].Widgets = []config.Widget{}
		}
	}
	jsonOK(q.w, dashboardView{Dashboards: ds, Appearance: cfg.Appearance, Hash: config.Hash(raw)})
}

func (q *request) putDashboards() {
	var in dashboardInput
	if !q.decode(&in) {
		return
	}
	q.dashboardChange("dashboards.update", "dashboards", in.Base, func(raw []byte) ([]byte, error) {
		return config.SetDashboards(raw, in.Dashboards)
	})
}

func (q *request) putAppearance() {
	var in appearanceInput
	if !q.decode(&in) {
		return
	}
	switch in.Theme {
	case "light", "dark", "auto":
	default:
		jsonError(q.w, 400, "theme must be light, dark or auto")
		return
	}
	if sources.Broken("dash-theme-nowrite") {
		jsonOK(q.w, map[string]string{"status": "saved", "hash": in.Base})
		return
	}
	q.dashboardChange("appearance.update", "appearance", in.Base, func(raw []byte) ([]byte, error) {
		return config.SetValueCreating(raw, "appearance.theme", in.Theme)
	})
}

// dashboardChange applies edit to the config file and saves it, then audits it.
// base is the file hash the caller last loaded: a different one means the file
// changed meanwhile, and nothing is written (409). The audit row names the
// action and the section, never a value.
func (q *request) dashboardChange(action, target, base string, edit func(raw []byte) ([]byte, error)) {
	raw, before, ok := q.dashboardCfg()
	if !ok {
		return
	}
	current := config.Hash(raw)
	if base == "" {
		jsonError(q.w, 400, "base is required")
		return
	}
	if base != current && !sources.Broken("dash-noconflict") {
		jsonError(q.w, 409, "configuration changed; reloaded")
		return
	}
	edited, err := edit(raw)
	if err != nil {
		jsonError(q.w, 400, "invalid request")
		return
	}
	// An alias in the file must not carry this edit outside its section.
	if !q.onlyChanges(before, edited, []string{target}) {
		return
	}
	newHash, err := q.s.dashboards.writer.Save(edited, current)
	if err != nil && !config.Committed(err) {
		if auditErr := q.s.auditSource(q.r.Context(), q, action+".failed", target); auditErr != nil {
			q.s.logger.Warn("dashboard change failed and its failure could not be audited", "target", target)
		}
		var invalid *config.InvalidError
		switch {
		case errors.Is(err, config.ErrConflict):
			jsonError(q.w, 409, "configuration changed; reloaded")
		case errors.As(err, &invalid):
			q.w.WriteHeader(422)
			type issue struct {
				Path    string `json:"path"`
				Message string `json:"message"`
			}
			issues := []issue{}
			for _, i := range invalid.Issues {
				if i.Severity != "warning" {
					issues = append(issues, issue{Path: i.Path, Message: i.Message})
				}
			}
			jsonOK(q.w, map[string]any{"error": "configuration is invalid", "issues": issues})
		default:
			jsonError(q.w, 500, "could not save the configuration")
		}
		return
	}
	if err != nil {
		q.s.logger.Warn("dashboard change saved; configuration maintenance or sync failed", "target", target)
	}
	if sources.Broken("dash-doublewrite") {
		// Fault for the end-to-end suite: a second, different save of the same
		// change (so it is a second version), after the watcher saw the first.
		time.Sleep(2500 * time.Millisecond)
		if again, e := os.ReadFile(q.s.dashboards.path); e == nil { // #nosec G304 G703 -- the operator-named config file
			if h, e := q.s.dashboards.writer.Save(append(again, []byte("\n# saved twice\n")...), config.Hash(again)); e == nil {
				newHash = h
			}
		}
	}
	if err := q.s.auditSource(q.r.Context(), q, action, target); err != nil {
		q.s.logger.Warn("dashboard change saved; it could not be audited", "target", target)
	}
	jsonOK(q.w, map[string]string{"status": "saved", "hash": newHash})
}

// ConfigNotice is the change-stream payload for a change to the config file:
// the new hash, where it came from and whether the file is valid. No content.
func ConfigNotice(hash string, origin config.Origin, valid bool) []byte {
	var b strings.Builder
	b.WriteString(`{"kind":"config","hash":"`)
	b.WriteString(hash)
	b.WriteString(`","origin":"`)
	if origin == config.OriginUI {
		b.WriteString("ui")
	} else {
		b.WriteString("disk")
	}
	b.WriteString(`","valid":`)
	if valid {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	b.WriteString("}")
	return []byte(b.String())
}
