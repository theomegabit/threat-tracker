package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// The secrets wizard (design §4.7, §8.5) and the locked banner.
//
// web holds no secret, so it cannot test the secrets provider itself: it asks
// the worker (tt.secrets_test_requests) and shows what the worker recorded in
// tt.worker_status — counts and the YAML paths of unresolved references, never
// a reference or a value. The same row carries the worker's heartbeat: a locked
// worker has no database password, so a heartbeat older than StaleWorker means
// "locked after a restart, or not running", and the banner says to run
// `make unlock`.

// StaleWorker is how old the worker's heartbeat may be before web reports it
// as locked (the worker refreshes it every 5 seconds).
const StaleWorker = 20 * time.Second

// secretsTestGap spaces secrets test requests.
const secretsTestGap = 5 * time.Second

// setupSecretsDone is the audit action that marks the wizard's secrets step as
// done; until it exists the step shows after first-run setup.
const setupSecretsDone = "setup.secrets.done"

// secretsProviderSection is secrets.provider: where secret values live. It
// needs a restart (design §9.2), and switching it is a privileged act, so like
// the session policy it needs a fresh re-authentication. It has its own route:
// the generic settings API refuses the secrets section.
var secretsProviderSection = &settingSection{
	ID: "secrets",
	Fields: []settingField{
		{Key: "provider", Path: "secrets.provider", Label: "Where secret values live", Kind: kindEnum, Options: []string{"keychain", "onepassword", "sealed", "file"},
			Help: "References already in the file keep pointing where they point; switching changes where new values go."},
	},
	read:    func(c *config.Config) map[string]any { return map[string]any{"provider": c.Secrets.Provider} },
	restart: []string{"secrets.provider"},
}

type workerState struct {
	// State is ok, locked (marked locked, or no heartbeat for StaleWorker) or
	// unknown (the worker has never reported).
	State string `json:"state"`
	// Since is the age of the last heartbeat in whole seconds.
	Since *int64 `json:"heartbeat_age_s"`
}

type secretsTest struct {
	At     *time.Time      `json:"at"`
	OK     *bool           `json:"ok"`
	Detail json.RawMessage `json:"detail"`
}

func (q *request) readWorker() (workerState, secretsTest, error) {
	st := workerState{State: "unknown"}
	var test secretsTest
	if q.s.pool == nil {
		return st, test, errors.New("no database")
	}
	var locked bool
	var age float64
	var detail []byte
	err := q.s.pool.QueryRow(q.r.Context(), `SELECT locked, extract(epoch FROM now() - heartbeat_at), secrets_test_at, secrets_test_ok, secrets_test_detail
		FROM tt.worker_status WHERE only_row`).Scan(&locked, &age, &test.At, &test.OK, &detail)
	if errors.Is(err, pgx.ErrNoRows) {
		return st, test, nil
	}
	if err != nil {
		return st, test, err
	}
	secs := int64(age)
	st.Since = &secs
	st.State = "ok"
	stale := time.Duration(age*float64(time.Second)) > StaleWorker
	if sources.Broken("sw-nostale") {
		stale = false // fault for the end-to-end suite: a stopped worker looks unlocked
	}
	if locked || stale {
		st.State = "locked"
	}
	if len(detail) > 0 {
		test.Detail = detail
	}
	return st, test, nil
}

// getWorkerStatus answers the banner: is the worker locked (or not running)?
// It is polled, so it is a passive read like the widgets.
func (q *request) getWorkerStatus() {
	st, _, err := q.readWorker()
	if err != nil {
		jsonError(q.w, 503, "worker status unavailable")
		return
	}
	jsonOK(q.w, st)
}

// getSecretsWizard answers the Secrets page and the wizard: the provider, the
// worker state and the last test, and whether the wizard step is still to do.
func (q *request) getSecretsWizard() {
	raw, cfg, ok := q.settingsCfg()
	if !ok {
		return
	}
	st, test, err := q.readWorker()
	if err != nil {
		jsonError(q.w, 503, "worker status unavailable")
		return
	}
	// The step belongs to first-run setup: it is due once the first account
	// finished setup (auth.setup, logged with its first passkey) and until
	// Continue (setup.secrets.done).
	var pending bool
	if err := q.s.pool.QueryRow(q.r.Context(), `SELECT EXISTS (SELECT 1 FROM tt.audit_log WHERE action = 'auth.setup')
		AND NOT EXISTS (SELECT 1 FROM tt.audit_log WHERE action = $1)`, setupSecretsDone).Scan(&pending); err != nil {
		jsonError(q.w, 503, "could not read the setup state")
		return
	}
	jsonOK(q.w, map[string]any{
		"provider": cfg.Secrets.Provider, "options": secretsProviderSection.Fields[0].Options,
		"provider_needs_restart": true, "hash": config.Hash(raw),
		"worker": st, "last_test": test, "wizard_pending": pending,
	})
}

// requestSecretsTest asks the worker to check every secret reference in the
// config against what it holds. The answer lands in tt.worker_status.
func (q *request) requestSecretsTest() {
	if q.s.pool == nil {
		jsonError(q.w, 503, "tests are unavailable")
		return
	}
	q.s.mu.Lock()
	wait := secretsTestGap - time.Since(q.s.lastSecretsTest)
	if wait > 0 {
		q.s.mu.Unlock()
		q.w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		jsonError(q.w, 429, "a test was just started; wait a few seconds")
		return
	}
	q.s.lastSecretsTest = time.Now()
	q.s.mu.Unlock()
	_, test, _ := q.readWorker()
	// One possible row; ON CONFLICT without a target needs only INSERT.
	tag, err := q.s.pool.Exec(q.r.Context(), `INSERT INTO tt.secrets_test_requests (only_row) VALUES (true) ON CONFLICT DO NOTHING`)
	if err != nil {
		q.s.logger.Warn("could not queue a secrets test", "err", err)
		jsonError(q.w, 503, "could not queue the test")
		return
	}
	if err := q.s.auditSource(q.r.Context(), q, "secrets.test", "provider"); err != nil {
		q.s.logger.Warn("secrets test queued; it could not be audited")
	}
	status := "queued"
	if tag.RowsAffected() == 0 {
		status = "already_queued"
	}
	q.w.WriteHeader(http.StatusAccepted)
	jsonOK(q.w, map[string]any{"status": status, "baseline": test.At})
}

func (q *request) getSecretsProvider() { q.getSection(secretsProviderSection) }

// putSecretsProvider changes secrets.provider (fresh re-authentication).
func (q *request) putSecretsProvider() {
	var in settingsInput
	if !q.decode(&in) {
		return
	}
	// sw-nofresh is a fault for the end-to-end suite: no fresh re-authentication.
	if !sources.Broken("sw-nofresh") && !q.fresh() {
		return
	}
	q.putSection(secretsProviderSection, in)
}

// finishSecretsWizard marks the wizard's secrets step as done.
func (q *request) finishSecretsWizard() {
	if q.s.pool == nil {
		jsonError(q.w, 503, "setup state unavailable")
		return
	}
	if err := q.s.auditSource(q.r.Context(), q, setupSecretsDone, "secrets"); err != nil {
		jsonError(q.w, 503, "could not save the setup state")
		return
	}
	jsonOK(q.w, map[string]bool{"wizard_pending": false})
}
