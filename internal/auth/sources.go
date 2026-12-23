package auth

import (
	"context"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// sourceAPI is what the source endpoints need: the config file, the writer
// that saves it (the same one the rest of web uses, so the watcher records the
// change as made in the UI). "Poll now" writes a row to tt.poll_requests; web
// has no access to the job queue itself.
type sourceAPI struct {
	path   string
	writer *config.Writer
}

// EnableSources turns on the /api/sources endpoints (design §5.1, §9.2). They
// are what the settings pages of a later card call: they validate and save
// through the config writer exactly as a hand edit would be checked. Call it
// before the server starts serving.
func (s *Service) EnableSources(path string, writer *config.Writer) {
	s.sources = &sourceAPI{path: path, writer: writer}
}

// sourceInput is the JSON the endpoints accept for one source. An unknown
// field is refused. auth.secret must be a secret reference; a plain value is
// refused here and by the config validation.
type sourceInput struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	URL      string   `json:"url"`
	Enabled  bool     `json:"enabled"`
	Interval string   `json:"interval"`
	Tags     []string `json:"tags"`
	Trust    int      `json:"trust"`
	Auth     *struct {
		Header string `json:"header"`
		Value  string `json:"value"`
		Secret string `json:"secret"`
	} `json:"auth"`
	Mapping *config.SourceMapping `json:"mapping"`
	Notes   string                `json:"notes"`
}

// toSource converts the input; ok is false (and the answer sent) when it
// cannot be.
func (q *request) toSource(in sourceInput, existing *config.Source) (config.Source, bool) {
	interval, err := config.ParseDuration(in.Interval)
	if err != nil {
		jsonError(q.w, 400, "interval must be like 15m, 6h or 7d")
		return config.Source{}, false
	}
	s := config.Source{
		ID: in.ID, Name: in.Name, Type: in.Type, URL: in.URL, Enabled: in.Enabled,
		Interval: interval, Tags: in.Tags, Trust: in.Trust, Mapping: in.Mapping, Notes: in.Notes,
	}
	if in.Auth != nil {
		ref := config.SecretRef(in.Auth.Secret)
		// An edit that leaves the credential empty keeps the stored one: the list
		// never returns references, so the page cannot send it back. It stays bound
		// to the origin it was stored for (sources/bind.go).
		if ref == "" && existing != nil && existing.Auth != nil {
			ref = existing.Auth.Secret
		}
		if !ref.Valid() || ref == "" {
			jsonError(q.w, 400, "auth.secret must be a secret reference (op://, keychain://, sealed:v1: or file://), never the secret itself")
			return config.Source{}, false
		}
		s.Auth = &config.SourceAuth{Header: in.Auth.Header, Value: in.Auth.Value, Secret: ref}
	}
	return s, true
}

// sourceView is a source as the list endpoint returns it, with its runtime
// state. The secret is only ever the reference.
type sourceView struct {
	ID       string                `json:"id"`
	Name     string                `json:"name"`
	Type     string                `json:"type"`
	URL      string                `json:"url"`
	Enabled  bool                  `json:"enabled"`
	Interval string                `json:"interval"`
	Tags     []string              `json:"tags"`
	Trust    int                   `json:"trust"`
	Auth     *sourceAuthView       `json:"auth,omitempty"`
	Mapping  *config.SourceMapping `json:"mapping,omitempty"`
	Notes    string                `json:"notes,omitempty"`
	State    *sourceStateView      `json:"state,omitempty"`
}

type sourceAuthView struct {
	Header string `json:"header"`
	Value  string `json:"value,omitempty"`
	// Secret is only whether the credential is set and its kind: never the
	// reference (design §4.7).
	Secret secretState `json:"secret"`
}

type sourceStateView struct {
	Health          string     `json:"health"`
	Failures        int        `json:"consecutive_failures"`
	NextRunAt       *time.Time `json:"next_run_at"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	LastRunStatus   *string    `json:"last_run_status"`
	LastRunError    *string    `json:"last_run_error"`
	LastRunItemsNew *int       `json:"last_run_items_new"`
	LastRunItemsDup *int       `json:"last_run_items_dup"`
}

func (q *request) sourceCfg() (raw []byte, cfg *config.Config, ok bool) {
	api := q.s.sources
	if api == nil {
		jsonError(q.w, 503, "sources are unavailable")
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

func (q *request) listSources() {
	_, cfg, ok := q.sourceCfg()
	if !ok {
		return
	}
	states := map[string]*sourceStateView{}
	rows, err := q.s.pool.Query(q.r.Context(), `SELECT s.source_id, s.health, s.consecutive_failures, s.next_run_at, s.last_success_at,
			r.status, r.error, r.items_new, r.items_dup
		FROM tt.source_state s
		LEFT JOIN LATERAL (SELECT status, error, items_new, items_dup FROM tt.source_runs
			WHERE source_id = s.source_id AND status <> 'running' ORDER BY id DESC LIMIT 1) r ON true`)
	if err != nil {
		jsonError(q.w, 503, "state unavailable")
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		v := &sourceStateView{}
		if err := rows.Scan(&id, &v.Health, &v.Failures, &v.NextRunAt, &v.LastSuccessAt, &v.LastRunStatus, &v.LastRunError, &v.LastRunItemsNew, &v.LastRunItemsDup); err != nil {
			jsonError(q.w, 503, "state unavailable")
			return
		}
		states[id] = v
	}
	if rows.Err() != nil {
		jsonError(q.w, 503, "state unavailable")
		return
	}
	out := make([]sourceView, 0, len(cfg.Sources))
	for _, s := range cfg.Sources {
		v := sourceView{ID: s.ID, Name: s.Name, Type: s.Type, URL: s.URL, Enabled: s.Enabled, Interval: s.Interval.String(),
			Tags: s.Tags, Trust: s.Trust, Mapping: s.Mapping, Notes: s.Notes, State: states[s.ID]}
		if v.Tags == nil {
			v.Tags = []string{}
		}
		if s.Auth != nil {
			v.Auth = &sourceAuthView{Header: s.Auth.Header, Value: s.Auth.Value, Secret: describeSecret(s.Auth.Secret)}
		}
		out = append(out, v)
	}
	// secrets_provider tells the settings page how a pasted key is stored (design §4.7).
	jsonOK(q.w, map[string]any{"sources": out, "secrets_provider": cfg.Secrets.Provider})
}

// sourceChange applies edit to the config file and saves it, then audits it.
// The audit row names the source and the action, never a value.
func (q *request) sourceChange(action, id string, edit func(raw []byte) ([]byte, error)) {
	raw, _, ok := q.sourceCfg()
	if !ok {
		return
	}
	edited, err := edit(raw)
	if err == nil {
		before, _ := config.CheckRaw(raw)
		if after, issues := config.CheckRaw(edited); before != nil && after != nil && !config.HasErrors(issues) && !sameExcept(before, after, []string{"sources"}) {
			jsonError(q.w, 400, "this change would also change other settings through a YAML alias (&anchor/*alias) in the file; remove the alias first")
			return
		}
	}
	switch {
	case errors.Is(err, config.ErrSourceNotFound):
		jsonError(q.w, 404, "no such source")
		return
	case errors.Is(err, config.ErrSourceExists):
		jsonError(q.w, 409, "a source with that id already exists")
		return
	case err != nil:
		jsonError(q.w, 400, "invalid request")
		return
	}
	_, err = q.s.sources.writer.Save(edited, config.Hash(raw))
	if err != nil && !config.Committed(err) {
		if auditErr := q.s.auditSource(q.r.Context(), q, "source."+action+".failed", id); auditErr != nil {
			q.s.logger.Warn("source change failed and its failure could not be audited", "source", id)
		}
		var invalid *config.InvalidError
		switch {
		case errors.Is(err, config.ErrConflict):
			jsonError(q.w, 409, "configuration changed; try again")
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
		q.s.logger.Warn("source change saved; configuration maintenance or sync failed", "source", id)
	}
	if err := q.s.auditSource(q.r.Context(), q, "source."+action, id); err != nil {
		q.s.logger.Warn("source change saved; it could not be audited", "source", id)
	}
	jsonOK(q.w, map[string]string{"status": "saved", "id": id})
}

func (s *Service) auditSource(ctx context.Context, q *request, action, id string) error {
	_, err := s.pool.Exec(ctx, "INSERT INTO tt.audit_log(user_id,action,target,ip) VALUES($1,$2,$3,$4)", q.user.id, action, id, clientIP(q.r))
	return err
}

func (q *request) addSource() {
	var in sourceInput
	if !q.decode(&in) {
		return
	}
	s, ok := q.toSource(in, nil)
	if !ok {
		return
	}
	q.sourceChange("add", s.ID, func(raw []byte) ([]byte, error) { return config.AddSource(raw, s) })
}

func (q *request) updateSource() {
	var in sourceInput
	if !q.decode(&in) {
		return
	}
	id := q.r.PathValue("id")
	var existing *config.Source
	if _, cfg, ok := q.sourceCfg(); ok {
		if src, found := cfg.SourceByID(id); found {
			existing = &src
		}
	} else {
		return
	}
	s, ok := q.toSource(in, existing)
	if !ok {
		return
	}
	q.sourceChange("update", id, func(raw []byte) ([]byte, error) { return config.ReplaceSource(raw, id, s) })
}

func (q *request) enableSource(enabled bool) {
	if !q.empty() {
		return
	}
	id := q.r.PathValue("id")
	action := "disable"
	if enabled {
		action = "enable"
	}
	q.sourceChange(action, id, func(raw []byte) ([]byte, error) { return config.SetSourceEnabled(raw, id, enabled) })
}

func (q *request) deleteSource() {
	id := q.r.PathValue("id")
	q.sourceChange("delete", id, func(raw []byte) ([]byte, error) { return config.RemoveSource(raw, id) })
}

// pollSource queues an immediate run of one source ("Poll now"). It needs a
// signed-in session and the CSRF header, like every change; it does not ask for
// a fresh sign-in. A run already queued or running for the source is reused.
func (q *request) pollSource() {
	if !q.empty() {
		return
	}
	_, cfg, ok := q.sourceCfg()
	if !ok {
		return
	}
	id := q.r.PathValue("id")
	src, found := cfg.SourceByID(id)
	switch {
	case !found:
		jsonError(q.w, 404, "no such source")
		return
	case !src.Enabled:
		jsonError(q.w, 409, "the source is disabled")
		return
	case q.s.pool == nil:
		jsonError(q.w, 503, "polling is unavailable")
		return
	}
	// One pending request per source (the primary key). The worker picks it up
	// within a second. ON CONFLICT without a target needs only INSERT: naming the
	// column would also require SELECT on it.
	tag, err := q.s.pool.Exec(q.r.Context(), "INSERT INTO tt.poll_requests (source_id) VALUES ($1) ON CONFLICT DO NOTHING", id)
	if err != nil {
		q.s.logger.Warn("could not queue a poll", "source", id, "err", err)
		jsonError(q.w, 503, "could not queue the run")
		return
	}
	if err := q.s.auditSource(q.r.Context(), q, "source.poll", id); err != nil {
		q.s.logger.Warn("poll queued; it could not be audited", "source", id)
	}
	status := "queued"
	if tag.RowsAffected() == 0 {
		status = "already_queued"
	}
	q.w.WriteHeader(http.StatusAccepted)
	jsonOK(q.w, map[string]string{"status": status})
}
