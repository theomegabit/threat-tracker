package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"
)

func validName(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) > 0 && utf8.RuneCountInString(s) <= 100 && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}
func (q *request) startRegistration() {
	var input struct {
		Name string `json:"name"`
	}
	if !q.decode(&input) {
		return
	}
	if !q.session.enrolment && !q.fresh() {
		return
	}
	if !validName(input.Name) || len(q.user.credentials) >= 20 {
		jsonError(q.w, 400, "invalid passkey name or limit reached")
		return
	}
	options, data, err := q.s.wa.BeginRegistration(q.user, webauthn.WithExclusions(credentialDescriptors(q.user.credentials)))
	if err != nil {
		jsonError(q.w, 400, "registration refused")
		return
	}
	q.session.ceremony = data
	q.session.purpose = "register"
	q.session.name = input.Name
	jsonOK(q.w, options)
}
func credentialDescriptors(creds []webauthn.Credential) []protocol.CredentialDescriptor {
	out := make([]protocol.CredentialDescriptor, 0, len(creds))
	for _, c := range creds {
		out = append(out, c.Descriptor())
	}
	return out
}
func (q *request) finishRegistration() {
	var raw protocol.CredentialCreationResponse
	if !q.decode(&raw) {
		return
	}
	data := q.session.ceremony
	q.session.ceremony = nil
	if data == nil || q.session.purpose != "register" {
		jsonError(q.w, 403, "registration refused")
		return
	}
	if !q.session.enrolment && !q.fresh() {
		return
	}
	parsed, err := raw.Parse()
	if err != nil {
		jsonError(q.w, 400, "registration refused")
		return
	}
	cred, err := q.s.wa.CreateCredential(q.user, *data, parsed)
	if err != nil {
		jsonError(q.w, 400, "registration refused")
		return
	}
	record, err := json.Marshal(cred)
	if err != nil {
		jsonError(q.w, 400, "registration refused")
		return
	}
	transports := make([]string, 0, len(cred.Transport))
	for _, v := range cred.Transport {
		switch v {
		case "usb", "nfc", "ble", "internal", "hybrid", "smart-card":
			transports = append(transports, string(v))
		default:
			jsonError(q.w, 400, "registration refused")
			return
		}
	}
	var issued *issuedSession
	enrolling := q.session.enrolment
	firstCredential := false
	if !q.transaction(func(tx pgx.Tx) error {
		if _, e := tx.Exec(q.r.Context(), "SELECT id FROM tt.users WHERE id=$1 FOR UPDATE", q.user.id); e != nil {
			return e
		}
		var count int
		if e := tx.QueryRow(q.r.Context(), "SELECT count(*) FROM tt.webauthn_credentials WHERE user_id=$1", q.user.id).Scan(&count); e != nil {
			return e
		}
		firstCredential = count == 0
		if enrolling && count != 0 {
			return errors.New("enrolment already completed")
		}
		if count >= 20 {
			return errors.New("credential limit")
		}
		_, e := tx.Exec(q.r.Context(), `INSERT INTO tt.webauthn_credentials(user_id,credential_id,public_key,sign_count,transports,name,record) VALUES($1,$2,$3,$4,$5,$6,$7)`, q.user.id, cred.ID, cred.PublicKey, cred.Authenticator.SignCount, transports, q.session.name, record)
		if e != nil {
			return e
		}
		if e = audit(q.r.Context(), tx, q.r, q.user.id, "auth.passkey.add", ""); e != nil {
			return e
		}
		if enrolling {
			// auth.setup means enrolment is complete, rather than an account merely
			// being reserved. Only the first credential can complete setup.
			var setupLogged bool
			if e = tx.QueryRow(q.r.Context(), "SELECT EXISTS(SELECT 1 FROM tt.audit_log WHERE user_id=$1 AND action='auth.setup')", q.user.id).Scan(&setupLogged); e != nil {
				return e
			}
			if count == 0 && !setupLogged {
				if e = audit(q.r.Context(), tx, q.r, q.user.id, "auth.setup", ""); e != nil {
					return e
				}
			}
			if _, e = tx.Exec(q.r.Context(), "DELETE FROM tt.sessions WHERE user_id=$1 AND id_hash<>$2", q.user.id, q.key[:]); e != nil {
				return e
			}
			issued, e = q.issue(tx, q.user.id, false, time.Now())
		}
		return e
	}) {
		return
	}
	if firstCredential {
		q.s.stateMu.Lock()
		q.s.setup = false
		q.s.setupHash = [32]byte{}
		q.s.setupExpiry = time.Time{}
		q.s.stateMu.Unlock()
	}
	if enrolling {
		q.activate(issued)
	}
	q.sessionInfo()
}
func (q *request) finishSignin() {
	var raw protocol.CredentialAssertionResponse
	if !q.decode(&raw) {
		return
	}
	if q.pre == nil || q.pre.ceremony == nil {
		if q.locked("", 0) {
			return
		}
		q.failed("", "webauthn_failed", 0)
		return
	}
	data := q.pre.ceremony
	q.pre.ceremony = nil
	var u *user
	// A password-authorized ceremony already identifies its account, including
	// malformed assertions. Anonymous ceremonies use only the connection IP.
	if q.pre.mode != "passkey-only" {
		var err error
		u, err = q.s.getUser(q.r.Context(), "id=$1", q.pre.userID)
		if err != nil {
			q.failed("", "webauthn_failed", 0)
			return
		}
	}
	account := ""
	var uid int64
	if u != nil {
		account, uid = u.username, u.id
	}
	// A valid passkey bypasses account lockout; the sender's IP never does.
	if q.locked("", uid) {
		return
	}
	parsed, err := raw.Parse()
	if err != nil {
		q.failed(account, "webauthn_failed", uid)
		return
	}
	var cred *webauthn.Credential
	successDetail := q.passkeySuccessDetail(account)
	if q.pre.mode == "passkey-only" {
		cred, err = q.s.wa.ValidateDiscoverableLogin(func(_ []byte, handle []byte) (webauthn.User, error) {
			id, e := strconv.ParseInt(string(handle), 10, 64)
			if e != nil {
				return nil, e
			}
			u, e = q.s.getUser(q.r.Context(), "id=$1", id)
			if e != nil {
				return nil, e
			}
			account, uid = u.username, u.id
			successDetail = q.passkeySuccessDetail(account)
			if u.mode != "passkey-only" {
				return nil, errors.New("invalid mode")
			}
			return u, nil
		}, *data, parsed)
	} else {
		if q.pre.mode != u.mode || q.pre.passwordHash != u.password {
			err = errors.New("credentials changed")
		} else {
			cred, err = q.s.wa.ValidateLogin(u, *data, parsed)
		}
	}
	if err != nil || u == nil {
		q.failed(account, "webauthn_failed", uid)
		return
	}
	if cred.Authenticator.CloneWarning {
		if !q.audit("auth.passkey.clone_warning", "", u.id) {
			return
		}
		q.failed(account, "webauthn_failed", u.id)
		return
	}
	var issued *issuedSession
	stale := false
	if !q.transaction(func(tx pgx.Tx) error {
		var e error
		stale, e = updateCredential(q, tx, u, cred)
		if e != nil {
			return e
		}
		issued, e = q.issue(tx, u.id, false, time.Now())
		if e != nil {
			return e
		}
		return audit(q.r.Context(), tx, q.r, u.id, "auth.signin.success", successDetail)
	}) {
		if stale {
			q.auditOnly("auth.passkey.clone_warning", "", u.id)
		}
		return
	}
	q.resetFailure(account)
	q.user = u
	q.activate(issued)
	q.sessionInfo()
}

// updateCredential uses a compare-and-swap against the DB counter so an
// assertion validated concurrently by another web process cannot regress it.
func updateCredential(q *request, tx pgx.Tx, u *user, cred *webauthn.Credential) (bool, error) {
	var old uint32
	for _, c := range u.credentials {
		if bytes.Equal(c.ID, cred.ID) {
			old = c.Authenticator.SignCount
			break
		}
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return false, err
	}
	tag, err := tx.Exec(q.r.Context(), "UPDATE tt.webauthn_credentials SET sign_count=$1,record=$2 WHERE credential_id=$3 AND user_id=$4 AND sign_count=$5", cred.Authenticator.SignCount, raw, cred.ID, u.id, old)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() != 1 {
		return true, errors.New("credential changed")
	}
	return false, nil
}
func (q *request) startReauth() {
	if !q.empty() {
		return
	}
	if q.user.mode != "passkey-only" {
		jsonError(q.w, 400, "password re-authentication required")
		return
	}
	if q.locked("", q.user.id) {
		return
	}
	options, data, err := q.s.wa.BeginLogin(q.user)
	if err != nil {
		jsonError(q.w, 400, "authentication failed")
		return
	}
	q.session.ceremony = data
	q.session.purpose = "reauth"
	jsonOK(q.w, options)
}
func (q *request) finishReauth() {
	var raw protocol.CredentialAssertionResponse
	if !q.decode(&raw) {
		return
	}
	data := q.session.ceremony
	q.session.ceremony = nil
	account := strings.ToLower(q.user.username)
	if q.locked("", q.user.id) {
		return
	}
	if data == nil || q.session.purpose != "reauth" || q.user.mode != "passkey-only" {
		q.failed(account, "webauthn_failed", q.user.id)
		return
	}
	successDetail := q.passkeySuccessDetail(account)
	parsed, err := raw.Parse()
	if err != nil {
		q.failed(account, "webauthn_failed", q.user.id)
		return
	}
	cred, err := q.s.wa.ValidateLogin(q.user, *data, parsed)
	if err != nil {
		q.failed(account, "webauthn_failed", q.user.id)
		return
	}
	if cred.Authenticator.CloneWarning {
		if q.audit("auth.passkey.clone_warning", "", q.user.id) {
			q.failed(account, "webauthn_failed", q.user.id)
		}
		return
	}
	stale := false
	if !q.transaction(func(tx pgx.Tx) error {
		var e error
		stale, e = updateCredential(q, tx, q.user, cred)
		if e != nil {
			return e
		}
		if _, e = tx.Exec(q.r.Context(), "UPDATE tt.sessions SET reauth_at=now() WHERE id_hash=$1", q.key[:]); e != nil {
			return e
		}
		return audit(q.r.Context(), tx, q.r, q.user.id, "auth.signin.success", successDetail)
	}) {
		if stale {
			q.auditOnly("auth.passkey.clone_warning", "", q.user.id)
		}
		return
	}
	q.resetFailure(account)
	q.session.reauth = time.Now()
	q.sessionInfo()
}
func (q *request) listPasskeys() {
	rows, err := q.s.pool.Query(q.r.Context(), "SELECT id,COALESCE(name,'Passkey') FROM tt.webauthn_credentials WHERE user_id=$1 ORDER BY id", q.user.id)
	if err != nil {
		jsonError(q.w, 503, "account unavailable")
		return
	}
	defer rows.Close()
	type passkey struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	result := make([]passkey, 0)
	for rows.Next() {
		var p passkey
		if err = rows.Scan(&p.ID, &p.Name); err != nil {
			jsonError(q.w, 503, "account unavailable")
			return
		}
		result = append(result, p)
	}
	if rows.Err() != nil {
		jsonError(q.w, 503, "account unavailable")
		return
	}
	jsonOK(q.w, result)
}
func (q *request) passkeyID() (int64, bool) {
	id, err := strconv.ParseInt(q.r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		jsonError(q.w, 400, "invalid passkey")
		return 0, false
	}
	return id, true
}
func (q *request) renamePasskey() {
	var input struct {
		Name string `json:"name"`
	}
	if !q.decode(&input) || !q.fresh() {
		return
	}
	id, ok := q.passkeyID()
	if !ok {
		return
	}
	if !validName(input.Name) {
		jsonError(q.w, 400, "invalid passkey name")
		return
	}
	if !q.transaction(func(tx pgx.Tx) error {
		tag, err := tx.Exec(q.r.Context(), "UPDATE tt.webauthn_credentials SET name=$1 WHERE id=$2 AND user_id=$3", input.Name, id, q.user.id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errors.New("unknown credential")
		}
		return audit(q.r.Context(), tx, q.r, q.user.id, "auth.passkey.rename", "")
	}) {
		return
	}
	jsonOK(q.w, map[string]bool{"ok": true})
}
func (q *request) removePasskey() {
	if !q.empty() || !q.fresh() {
		return
	}
	id, ok := q.passkeyID()
	if !ok {
		return
	}
	if !q.transaction(func(tx pgx.Tx) error {
		var mode string
		if err := tx.QueryRow(q.r.Context(), "SELECT auth_mode FROM tt.users WHERE id=$1 FOR UPDATE", q.user.id).Scan(&mode); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(q.r.Context(), "SELECT count(*) FROM tt.webauthn_credentials WHERE user_id=$1", q.user.id).Scan(&count); err != nil {
			return err
		}
		if count <= 1 {
			return errors.New("last passkey")
		}
		tag, err := tx.Exec(q.r.Context(), "DELETE FROM tt.webauthn_credentials WHERE id=$1 AND user_id=$2", id, q.user.id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errors.New("unknown credential")
		}
		return audit(q.r.Context(), tx, q.r, q.user.id, "auth.passkey.remove", "")
	}) {
		return
	}
	jsonOK(q.w, map[string]bool{"ok": true})
}
