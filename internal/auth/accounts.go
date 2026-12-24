package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var usernamePattern = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)

func (s *Service) routes() {
	s.route("GET /api/session", "public", func(q *request) { q.sessionInfo() })
	s.route("POST /api/setup", "public", (*request).setupAccount)
	s.route("POST /api/signin", "public", (*request).signin)
	s.route("POST /api/signin/passkey", "public", (*request).signinDiscoverable)
	s.route("POST /api/signin/finish", "public", (*request).finishSignin)
	s.route("POST /api/signout", "session", (*request).signout)
	s.route("POST /api/reauth", "full", (*request).reauthPassword)
	s.route("POST /api/reauth/passkey/start", "full", (*request).startReauth)
	s.route("POST /api/reauth/passkey/finish", "full", (*request).finishReauth)
	s.route("GET /api/home", "full", func(q *request) { jsonOK(q.w, map[string]string{"message": "ThreatTracker dashboard arrives in P4."}) })
	s.route("GET /api/passkeys", "full", (*request).listPasskeys)
	s.route("POST /api/passkeys/start", "session", (*request).startRegistration)
	s.route("POST /api/passkeys/finish", "session", (*request).finishRegistration)
	s.route("PATCH /api/passkeys/{id}", "full", (*request).renamePasskey)
	s.route("DELETE /api/passkeys/{id}", "full", (*request).removePasskey)
	s.route("PUT /api/password", "full", (*request).changePassword)
	s.route("PUT /api/mode", "full", (*request).changeMode)
	s.route("POST /api/secrets/seal", "full", (*request).sealSecret)
	s.route("GET /api/secrets/keychain", "full", (*request).keychainInstructions)
	s.route("POST /api/secrets/keychain", "full", (*request).keychainReference)
	s.route("GET /api/sources", "full", (*request).listSources)
	s.route("POST /api/sources", "full", (*request).addSource)
	s.route("PUT /api/sources/{id}", "full", (*request).updateSource)
	s.route("DELETE /api/sources/{id}", "full", (*request).deleteSource)
	s.route("POST /api/sources/{id}/enable", "full", func(q *request) { q.enableSource(true) })
	s.route("POST /api/sources/{id}/disable", "full", func(q *request) { q.enableSource(false) })
	s.route("POST /api/sources/{id}/poll", "full", (*request).pollSource)
	s.route("GET /api/dashboards", "full", (*request).getDashboards)
	s.route("PUT /api/dashboards", "full", (*request).putDashboards)
	s.route("PUT /api/appearance", "full", (*request).putAppearance)
	s.route("GET /api/integrations", "full", (*request).listIntegrations)
	s.route("PUT /api/integrations/{id}", "full", (*request).putIntegration)
	s.route("POST /api/integrations/{id}/test", "full", (*request).testIntegration)
	// LLM settings (design §11): their own API; see llm.go.
	s.route("GET /api/llm", "full", (*request).getLLM)
	s.route("PUT /api/llm", "full", (*request).putLLM)
	s.route("POST /api/llm/{id}/test", "full", (*request).testLLM)
	s.route("GET /api/settings/audit", "full", (*request).getAuditPage)
	s.route("GET /api/settings/config", "full", (*request).getConfigFile)
	s.route("GET /api/settings/config/download", "full", (*request).downloadConfigFile)
	// Session policy and secrets status: their own routes (the generic section
	// API refuses "auth" and "secrets"); see settings_secure.go.
	s.route("GET /api/settings/session-policy", "full", (*request).getAuthPolicy)
	s.route("PUT /api/settings/session-policy", "full", (*request).putAuthPolicy)
	s.route("GET /api/settings/secrets-status", "full", (*request).getSecretsStatus)
	// The secrets wizard, the secrets provider and the locked banner; see
	// secrets_wizard.go.
	s.route("GET /api/settings/secrets-provider", "full", (*request).getSecretsProvider)
	s.route("PUT /api/settings/secrets-provider", "full", (*request).putSecretsProvider)
	s.route("GET /api/secrets/wizard", "full", (*request).getSecretsWizard)
	s.route("POST /api/secrets/wizard/done", "full", (*request).finishSecretsWizard)
	s.route("POST /api/secrets/test", "full", (*request).requestSecretsTest)
	s.route("GET /api/worker/status", "full", (*request).getWorkerStatus)
	s.route("GET /api/settings/{section}", "full", (*request).getSettings)
	s.route("PUT /api/settings/{section}", "full", (*request).putSettings)
	s.route("GET /api/items", "full", (*request).listItems)
	// Item detail (design §8.4): one contiguous block.
	s.route("GET /api/items/{id}", "full", (*request).getItem)
	s.route("PUT /api/items/{id}/marks", "full", (*request).putItemMarks)
	s.route("GET /api/items/{id}/iocs.csv", "full", (*request).itemIOCsCSV)
	s.route("GET /api/items/{id}/iocs.stix.json", "full", (*request).itemIOCsSTIX)
	// IOC Tracker (design §8.6): submit, cross-reference, re-check requests, hits.
	s.route("GET /api/ioc-tracker", "full", (*request).iocSummary)
	s.route("GET /api/ioc-tracker/settings", "full", (*request).getIOCSettings)
	s.route("PUT /api/ioc-tracker/settings", "full", (*request).putIOCSettings)
	s.route("GET /api/ioc-tracker/providers", "full", (*request).listIOCProviders)
	s.route("PUT /api/ioc-tracker/providers/{id}", "full", (*request).putIOCProvider)
	s.route("POST /api/ioc-tracker/providers/{id}/test", "full", (*request).testIOCProvider)
	s.route("POST /api/ioc-tracker/preview", "full", (*request).iocPreview)
	s.route("GET /api/ioc-tracker/iocs", "full", (*request).iocList)
	s.route("POST /api/ioc-tracker/iocs", "full", (*request).iocSubmit)
	s.route("POST /api/ioc-tracker/iocs/bulk", "full", (*request).iocSubmitBulk)
	s.route("POST /api/ioc-tracker/iocs/bulk-action", "full", (*request).iocBulkAction)
	s.route("GET /api/ioc-tracker/iocs/{id}", "full", (*request).iocGet)
	s.route("PATCH /api/ioc-tracker/iocs/{id}", "full", (*request).iocEdit)
	s.route("DELETE /api/ioc-tracker/iocs/{id}", "full", (*request).iocDelete)
	s.route("POST /api/ioc-tracker/import", "full", (*request).iocImport)
	s.route("GET /api/ioc-tracker/export.csv", "full", (*request).iocExportCSV)
	s.route("GET /api/ioc-tracker/export.stix.json", "full", (*request).iocExportSTIX)
	s.route("GET /api/ioc-tracker/hits", "full", (*request).iocHits)
	s.route("POST /api/ioc-tracker/hits/seen", "full", (*request).iocHitsSeen)
	s.widgetRoutes()
}
func (q *request) setupAccount() {
	var input struct {
		Token    string `json:"token"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !q.decode(&input) {
		return
	}
	input.Username = strings.ToLower(strings.TrimSpace(input.Username))
	digest := sha256.Sum256([]byte(input.Token))
	q.s.stateMu.Lock()
	expiry, expected, resetThrough := q.s.setupExpiry, q.s.setupHash, q.s.setupResetThrough
	q.s.stateMu.Unlock()
	if time.Now().After(expiry) || subtle.ConstantTimeCompare(digest[:], expected[:]) != 1 {
		jsonError(q.w, 403, "setup refused")
		return
	}
	if !usernamePattern.MatchString(input.Username) || (q.s.policy.DefaultMode == "password+passkey" && !q.s.validPassword(input.Password)) || (q.s.policy.DefaultMode == "passkey-only" && input.Password != "") {
		jsonError(q.w, 400, "invalid account or password")
		return
	}
	var hash any
	if input.Password != "" {
		var ready bool
		hash, ready = q.hash(input.Password)
		if !ready {
			return
		}
	}
	var issued *issuedSession
	var uid int64
	if !q.transaction(func(tx pgx.Tx) error {
		// A transaction-scoped advisory lock serializes setup across web processes;
		// the INSERT re-checks the invariant after the lock has been acquired.
		if _, err := tx.Exec(q.r.Context(), "SELECT pg_advisory_xact_lock(824713091)"); err != nil {
			return err
		}
		// Registration takes the same user row lock. Wait for it before
		// deciding whether setup is still recoverable, so a completed first
		// credential can never be deleted by a racing setup reset.
		if _, err := tx.Exec(q.r.Context(), "SELECT id FROM tt.users ORDER BY id FOR UPDATE"); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(q.r.Context(), "SELECT EXISTS(SELECT 1 FROM tt.webauthn_credentials)").Scan(&exists); err != nil {
			return err
		}
		if exists {
			return errors.New("setup completed")
		}
		// Only users present when this token was generated may be replaced.
		// A racing request must never delete an account just created by its peer.
		removed, err := tx.Exec(q.r.Context(), "DELETE FROM tt.users WHERE id<=$1", resetThrough)
		if err != nil {
			return err
		}
		if removed.RowsAffected() > 0 {
			if err := audit(q.r.Context(), tx, q.r, 0, "auth.setup.reset", ""); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(q.r.Context(), "INSERT INTO tt.users(username,password_hash,auth_mode) SELECT $1,$2,$3 WHERE NOT EXISTS(SELECT 1 FROM tt.users) RETURNING id", input.Username, hash, q.s.policy.DefaultMode).Scan(&uid); err != nil {
			return err
		}
		issued, err = q.issue(tx, uid, true, time.Now())
		if err != nil {
			return err
		}
		return audit(q.r.Context(), tx, q.r, uid, "auth.setup.started", "")
	}) {
		return
	}
	q.s.stateMu.Lock()
	q.s.setup = false
	q.s.setupHash = [32]byte{}
	q.s.setupExpiry = time.Time{}
	q.s.stateMu.Unlock()
	q.user = &user{id: uid, username: input.Username, mode: q.s.policy.DefaultMode}
	q.activate(issued)
	q.sessionInfo()
}
func (q *request) signin() {
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !q.decode(&input) {
		return
	}
	// Erase a previous password authorization before evaluating another attempt.
	if q.pre != nil {
		q.pre.ceremony = nil
		q.pre.userID = 0
	}
	input.Username = strings.ToLower(strings.TrimSpace(input.Username))
	name := input.Username
	if !usernamePattern.MatchString(input.Username) || len(input.Password) > 256 {
		jsonError(q.w, 400, "invalid request")
		return
	}
	u, err := q.s.getUser(q.r.Context(), "username=$1", input.Username)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		jsonError(q.w, 503, "authentication unavailable")
		return
	}
	var uid int64
	if u != nil {
		uid = u.id
	}
	if q.locked(name, uid) {
		return
	}
	hash := q.s.dummy
	if u != nil && u.mode == "password+passkey" {
		hash = u.password
	}
	valid, ready := q.verify(input.Password, hash)
	if !ready {
		return
	}
	if u == nil {
		q.failed(name, "unknown_user", 0)
		return
	}
	if u.mode != "password+passkey" || !valid {
		q.failed(name, "bad_password", u.id)
		return
	}
	if q.session != nil {
		jsonError(q.w, 400, "already signed in")
		return
	}
	if !q.ensurePre() {
		return
	}
	if len(u.credentials) == 0 {
		if u.mode != "password+passkey" {
			q.failed(name, "webauthn_failed", u.id)
			return
		}
		var issued *issuedSession
		if !q.transaction(func(tx pgx.Tx) error {
			var e error
			issued, e = q.issue(tx, u.id, true, time.Now())
			if e != nil {
				return e
			}
			return audit(q.r.Context(), tx, q.r, u.id, "auth.signin.success", "enrolment")
		}) {
			return
		}
		q.user = u
		q.activate(issued)
		q.sessionInfo()
		return
	}
	options, data, err := q.s.wa.BeginLogin(u)
	if err != nil {
		jsonError(q.w, 400, "authentication failed")
		return
	}
	q.pre.ceremony = data
	q.pre.userID = u.id
	q.pre.mode = u.mode
	q.pre.passwordHash = u.password
	q.storePre()
	jsonOK(q.w, options)
}
func (q *request) signout() {
	if !q.empty() {
		return
	}
	if !q.transaction(func(tx pgx.Tx) error {
		if _, err := tx.Exec(q.r.Context(), "DELETE FROM tt.sessions WHERE id_hash=$1", q.key[:]); err != nil {
			return err
		}
		return audit(q.r.Context(), tx, q.r, q.user.id, "auth.signout", "")
	}) {
		return
	}
	q.s.mu.Lock()
	delete(q.s.sessions, q.key)
	q.s.sessionOrder.remove(q.key)
	q.s.mu.Unlock()
	setCookie(q.w, sessionCookie, "", -1)
	q.session = nil
	q.user = nil
	q.sessionInfo()
}
func (q *request) reauthPassword() {
	var input struct {
		Password string `json:"password"`
	}
	if !q.decode(&input) {
		return
	}
	if len(input.Password) > 256 {
		jsonError(q.w, 400, "invalid request")
		return
	}
	account := strings.ToLower(q.user.username)
	if q.locked(account, q.user.id) {
		return
	}
	valid, ready := q.verify(input.Password, q.user.password)
	if !ready {
		return
	}
	if q.user.mode != "password+passkey" || !valid {
		q.failed(account, "bad_password", q.user.id)
		return
	}
	q.resetFailure(account)
	q.refreshReauth()
}
func (q *request) changePassword() {
	var input struct {
		Password string `json:"password"`
	}
	if !q.decode(&input) || !q.fresh() {
		return
	}
	if !q.s.validPassword(input.Password) {
		jsonError(q.w, 400, "password does not meet policy")
		return
	}
	hash, ready := q.hash(input.Password)
	if !ready {
		return
	}
	if !q.transaction(func(tx pgx.Tx) error {
		if _, err := tx.Exec(q.r.Context(), "UPDATE tt.users SET password_hash=$1 WHERE id=$2", hash, q.user.id); err != nil {
			return err
		}
		if _, err := tx.Exec(q.r.Context(), "DELETE FROM tt.sessions WHERE user_id=$1 AND id_hash<>$2", q.user.id, q.key[:]); err != nil {
			return err
		}
		return audit(q.r.Context(), tx, q.r, q.user.id, "auth.password.change", "")
	}) {
		return
	}
	q.sessionInfo()
}
func (q *request) changeMode() {
	var input struct {
		Mode string `json:"mode"`
	}
	if !q.decode(&input) || !q.fresh() {
		return
	}
	if (input.Mode != "password+passkey" && input.Mode != "passkey-only") || len(q.user.credentials) == 0 || (input.Mode == "password+passkey" && q.user.password == "") {
		jsonError(q.w, 400, "mode requirements not met")
		return
	}
	var issued *issuedSession
	if !q.transaction(func(tx pgx.Tx) error {
		if _, err := tx.Exec(q.r.Context(), "SELECT id FROM tt.users WHERE id=$1 FOR UPDATE", q.user.id); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(q.r.Context(), "SELECT count(*) FROM tt.webauthn_credentials WHERE user_id=$1", q.user.id).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return errors.New("passkey required")
		}
		if _, err := tx.Exec(q.r.Context(), "UPDATE tt.users SET auth_mode=$1 WHERE id=$2", input.Mode, q.user.id); err != nil {
			return err
		}
		if _, err := tx.Exec(q.r.Context(), "DELETE FROM tt.sessions WHERE user_id=$1 AND id_hash<>$2", q.user.id, q.key[:]); err != nil {
			return err
		}
		var err error
		issued, err = q.issue(tx, q.user.id, false, q.session.reauth)
		if err != nil {
			return err
		}
		return audit(q.r.Context(), tx, q.r, q.user.id, "auth.mode.change", "")
	}) {
		return
	}
	q.user.mode = input.Mode
	q.activate(issued)
	q.sessionInfo()
}

func (q *request) signinDiscoverable() {
	if !q.empty() {
		return
	}
	if q.locked("", 0) {
		return
	}
	options, data, err := q.s.wa.BeginDiscoverableLogin()
	if err != nil {
		jsonError(q.w, 400, "authentication failed")
		return
	}
	if !q.ensurePre() {
		return
	}
	q.pre.ceremony, q.pre.userID, q.pre.mode, q.pre.passwordHash = data, 0, "passkey-only", ""
	q.storePre()
	jsonOK(q.w, options)
}
