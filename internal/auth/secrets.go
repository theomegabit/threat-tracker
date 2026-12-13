package auth

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/secrets"
)

// configSealer is what the paste endpoint needs: the config file and the writer
// that saves it. The sealing public key comes from the file itself, so a key
// rotation is picked up at once. web never holds the private key.
type configSealer struct {
	path   string
	writer *config.Writer
}

// EnableSecretSealing turns on POST /api/secrets/seal. writer must be the
// writer the rest of web saves config through (its hooks tell the watcher the
// change came from the UI). Call it before the server starts serving.
func (s *Service) EnableSecretSealing(path string, writer *config.Writer) {
	s.sealer = &configSealer{path: path, writer: writer}
}

// sealSecret seals a pasted value to the worker's public key and stores the
// ciphertext in the config (design §4.7, "What happens when you paste an API
// key into the UI"). It needs a signed-in session, the CSRF header and a fresh
// re-authentication. Nothing secret comes back: the answer is "set", and the
// audit row names the field, never the value.
func (q *request) sealSecret() {
	var input struct {
		Path  string `json:"path"`
		Value string `json:"value"`
	}
	if !q.decode(&input) || !q.fresh() {
		return
	}
	sealer := q.s.sealer
	if sealer == nil {
		jsonError(q.w, 503, "secret sealing is unavailable")
		return
	}
	value := strings.TrimRight(input.Value, "\r\n")
	if value == "" || len(input.Path) > 256 {
		jsonError(q.w, 400, "invalid request")
		return
	}
	if len(value) > secrets.MaxSealedPlaintext {
		jsonError(q.w, 413, "value too large")
		return
	}
	raw, err := os.ReadFile(sealer.path) // #nosec G304 G703 -- the operator-named config file
	if err != nil {
		jsonError(q.w, 503, "configuration unavailable")
		return
	}
	cfg, issues := config.CheckRaw(raw)
	if cfg == nil || config.HasErrors(issues) {
		jsonError(q.w, 409, "configuration is invalid")
		return
	}
	known := false
	for _, use := range config.Refs(cfg) {
		known = known || use.Path == input.Path
	}
	if !known {
		jsonError(q.w, 400, "not a secret field")
		return
	}
	pub, err := secrets.ParsePublicKey(cfg.Secrets.SealingPublicKey)
	if err != nil {
		jsonError(q.w, 409, "no sealing key is configured; run make init")
		return
	}
	sealed, err := secrets.Seal(pub, []byte(value))
	if err != nil {
		jsonError(q.w, 400, "invalid request")
		return
	}
	edited, err := config.SetValue(raw, input.Path, sealed)
	if err != nil {
		jsonError(q.w, 400, "invalid request")
		return
	}
	// Saving the file and committing a database row cannot be one atomic step,
	// so the intent is recorded first (audit_log is append-only): a committed
	// "requested" row exists before the config is touched, and the outcome rows
	// follow. A crash anywhere after the first row leaves the attempt on record.
	ctx := q.r.Context()
	if err := q.auditSecret(ctx, "secret.set.requested", input.Path); err != nil {
		jsonError(q.w, 503, "audit log unavailable")
		return
	}
	_, err = sealer.writer.Save(edited, config.Hash(raw))
	if err != nil && !config.Committed(err) {
		if auditErr := q.auditSecret(ctx, "secret.set.failed", input.Path); auditErr != nil {
			q.s.logger.Warn("secret change failed and its failure could not be audited", "path", input.Path)
		}
		var invalid *config.InvalidError
		switch {
		case errors.Is(err, config.ErrConflict):
			jsonError(q.w, 409, "configuration changed; try again")
		case errors.As(err, &invalid):
			jsonError(q.w, 409, "configuration is invalid")
		default:
			jsonError(q.w, 500, "could not save the configuration")
		}
		return
	}
	if err != nil {
		// The new value is saved; only housekeeping or a directory sync failed.
		q.s.logger.Warn("secret saved; configuration maintenance or sync failed", "path", input.Path)
	}
	if err := q.auditSecret(ctx, "secret.set", input.Path); err != nil {
		// The change stands and the "requested" row already proves the attempt.
		q.s.logger.Warn("secret saved; its completion could not be audited", "path", input.Path)
	}
	jsonOK(q.w, map[string]string{"status": "set"})
}

// auditSecret appends one row naming the field, never the value, in its own
// transaction (a single statement), so it is committed when this returns nil.
func (q *request) auditSecret(ctx context.Context, action, path string) error {
	_, err := q.s.pool.Exec(ctx, "INSERT INTO tt.audit_log(user_id,action,target,detail_json,ip) VALUES($1,$2,$3,$4,$5)",
		q.user.id, action, path, []byte(`{"method":"sealed"}`), clientIP(q.r))
	return err
}
