// Package worker runs the minimum worker process required by the Compose
// topology: config validation, a database liveness loop, and a loopback-only
// health endpoint.
package worker

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/db"
	"github.com/theomegabit/threat-tracker/internal/grouping"
	"github.com/theomegabit/threat-tracker/internal/secrets"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

const (
	configEnv       = "TT_CONFIG"
	healthListenEnv = "TT_WORKER_HEALTH_LISTEN"
	defaultConfig   = "config/threattracker.yaml"
	defaultListen   = "127.0.0.1:8081"
	pingEvery       = 15 * time.Second

	// sealingKeyEnv names the file holding the worker's sealing private key.
	sealingKeyEnv = "TT_SEALING_KEY_FILE" // #nosec G101 -- an environment variable name, not a credential
)

// Run serves health locally while retrying database connections and pings
// until shutdown. Config problems are logged but do not stop the worker.
//
// The worker starts "locked" when its secret files are absent: the health
// endpoint says so and a goroutine waits for `make unlock` to deliver them. It
// then loads them into memory once and carries on without them.
func Run(ctx context.Context, logger *slog.Logger, version string) error {
	cfg := loadConfig(logger)
	files := secretFiles(cfg)
	var locked atomic.Bool
	locked.Store(len(secrets.Missing(files...)) > 0)
	addr := os.Getenv(healthListenEnv)
	if addr == "" {
		addr = defaultListen
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !isLoopback(host) {
		return fmt.Errorf("%s must be a loopback host and port", healthListenEnv)
	}

	var healthy atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if locked.Load() {
			http.Error(w, "locked", http.StatusServiceUnavailable)
			return
		}
		if !healthy.Load() {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	server := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	workerCtx, cancelWorker := context.WithCancel(ctx)
	defer cancelWorker()
	serverErr := make(chan error, 1)
	go func() {
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			serverErr <- err
		}
	}()

	vault := &sealedVault{logger: logger, locked: &locked, files: files}
	watcher := config.NewWatcher(configPath(), 0, logger)
	watcher.OnChange = func(ev config.Event) {
		if ev.Config != nil {
			vault.configChanged(workerCtx, ev.Config)
		}
	}
	_ = watcher.Load()
	watcherDone := make(chan struct{})
	go func() { defer close(watcherDone); _ = watcher.Run(workerCtx) }()

	dbDone := make(chan struct{})
	go func() {
		defer close(dbDone)
		wasLocked, err := secrets.WaitUnlocked(workerCtx, logger, "worker", files...)
		if err != nil {
			return
		}
		if err := db.LoadPassword(); err != nil {
			logger.Error("worker database password unavailable", "err", err)
		}
		current, _ := watcher.Current()
		if current == nil {
			current = cfg
		}
		loaded := vault.load(current)
		secrets.Consume(files...)
		secrets.Consume(secretFiles(current)...)
		locked.Store(false)
		// A change that landed while locked was ignored; apply the latest.
		if latest, _ := watcher.Current(); latest != nil && (latest != current || vault.hasNewKeychain(latest)) {
			vault.configChanged(workerCtx, latest)
		}
		logger.Info("worker secrets loaded", "file_refs", loaded, "was_locked", wasLocked)
		pingDatabase(workerCtx, logger, &healthy, unlockAudit(len(files), wasLocked), func(ctx context.Context, pool *pgxpool.Pool) {
			// Grouping (title clusters, watchlist hits) and retention run on
			// the same pool, whether or not the sources can start.
			scale, tick := sources.E2ETiming()
			groups := grouping.New(pool, logger, func() *config.Config {
				cfg, _ := watcher.Current()
				return cfg
			}, scale)
			groupTick := 15 * time.Second
			if tick > 0 {
				groupTick = tick * 5
			}
			groupingDone := make(chan struct{})
			go func() { defer close(groupingDone); groups.Run(ctx, groupTick) }()
			defer func() { <-groupingDone }()
			// The heartbeat and secrets test for web (the locked banner and the
			// secrets wizard).
			statusDone := make(chan struct{})
			go func() {
				defer close(statusDone)
				runStatus(ctx, logger, pool, &locked, func() *config.Config {
					cfg, _ := watcher.Current()
					return cfg
				}, func(ref config.SecretRef) bool {
					_, ok := vault.secret(ref)
					return ok
				})
			}()
			defer func() { <-statusDone }()
			runSources(ctx, logger, version, pool, watcher, vault, groups)
		})
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case err := <-serverErr:
		runErr = fmt.Errorf("worker health server: %w", err)
	}
	cancelWorker()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		_ = server.Close()
		return fmt.Errorf("worker health server shutdown: %w", err)
	}
	<-dbDone
	<-watcherDone
	return runErr
}

// secretFiles lists every file the worker needs before it can run: its
// database password, its sealing key and each file:// reference in the
// configuration.
func secretFiles(cfg *config.Config) []string {
	files := secrets.FilePaths(cfg)
	if p := os.Getenv(sealingKeyEnv); p != "" {
		files = append([]string{p}, files...)
	}
	if p := db.PasswordFilePath(); p != "" {
		files = append([]string{p}, files...)
	}
	return files
}

func configPath() string {
	if path := os.Getenv(configEnv); path != "" {
		return path
	}
	return defaultConfig
}

// sealedVault holds what the worker resolved from the configuration: file://
// values (read once, when unlocked) and sealed:v1: values (opened with the
// sealing key, again whenever the config changes). Plaintext lives only in
// memory and is never logged; a value that cannot be opened is named by its
// config path alone.
type sealedVault struct {
	logger *slog.Logger
	locked *atomic.Bool
	files  []string

	mu        sync.Mutex
	store     secrets.Store
	priv      *secrets.Key
	relocking bool
	// keychain is every keychain:// reference a load has already tried. The
	// worker cannot reach the Keychain, so a reference outside this set is a new
	// one that only `make unlock` can bring in.
	keychain map[config.SecretRef]bool
}

// load reads the sealing key and the file:// values and opens every sealed
// value. It returns how many file:// values it loaded.
func (v *sealedVault) load(cfg *config.Config) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	loaded, failed := v.loadRefs(cfg)
	for _, ref := range failed {
		v.logger.Warn("worker could not read a file secret reference", "ref", ref)
	}
	secrets.Wipe(v.priv)
	v.priv = loadSealingKey(v.logger)
	v.resolveLocked(cfg)
	return loaded
}

// loadRefs reads the file:// and keychain:// values unlock delivered, and notes
// which keychain:// references it has now tried. The caller holds v.mu.
func (v *sealedVault) loadRefs(cfg *config.Config) (loaded int, failed []config.SecretRef) {
	loaded, failed = v.store.Load(secrets.References(cfg))
	unreadable := map[config.SecretRef]bool{}
	for _, ref := range failed {
		unreadable[ref] = true
	}
	v.keychain = map[config.SecretRef]bool{}
	for _, use := range keychainUses(cfg) {
		v.keychain[use.Ref] = !unreadable[use.Ref]
	}
	return loaded, failed
}

// keychainUses lists the usable keychain:// references in cfg.
func keychainUses(cfg *config.Config) []config.RefUse {
	var out []config.RefUse
	for _, use := range config.Refs(cfg) {
		if _, ok, err := secrets.KeychainPath(use.Ref); ok && err == nil {
			out = append(out, use)
		}
	}
	return out
}

// hasNewKeychain reports whether cfg names a keychain:// reference not yet loaded.
func (v *sealedVault) hasNewKeychain(cfg *config.Config) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.newKeychainPaths(cfg)) > 0
}

// newKeychainPaths returns the config paths of keychain:// references this
// worker has not loaded yet.
func (v *sealedVault) newKeychainPaths(cfg *config.Config) []string {
	var out []string
	for _, use := range keychainUses(cfg) {
		if !v.keychain[use.Ref] {
			out = append(out, use.Path)
		}
	}
	return out
}

// configChanged re-resolves the sealed values after the config changed. When the
// config now names a different sealing public key (rotate-key ran), the key in
// memory is stale: the worker goes back to "locked" and waits for `make unlock`
// to deliver the new key, keeping the values it already has meanwhile.
func (v *sealedVault) configChanged(ctx context.Context, cfg *config.Config) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.locked.Load() || v.relocking {
		return
	}
	if v.priv != nil {
		if want, err := secrets.ParsePublicKey(cfg.Secrets.SealingPublicKey); err == nil {
			if have, derr := secrets.PublicFrom(v.priv); derr == nil && !secrets.SamePublic(want, have) {
				v.relocking = true
				v.locked.Store(true)
				v.logger.Warn("worker is locked: the sealing key changed; run `make unlock` on the host")
				go v.reload(ctx)
				return
			}
		}
	}
	if added := v.newKeychainPaths(cfg); len(added) > 0 {
		// The worker cannot read the Keychain: it is on the host. unlock hands
		// files only to a locked service, so go back to locked (keeping the
		// values already held) and say once what to run.
		v.relocking = true
		v.files = secretFiles(cfg)
		v.locked.Store(true)
		v.logger.Warn("worker is locked: the config has new keychain references the worker cannot read; run `make unlock` on the host", "paths", added)
		go v.reload(ctx)
		return
	}
	v.resolveLocked(cfg)
}

// reload waits for the files unlock delivers again, then loads the new key. The
// configuration it resolves is read from disk now, under the lock that also
// keeps configChanged out: changes made while the worker was locked were ignored
// by configChanged, and the snapshot that made the worker lock may be several
// edits old. The delivered key must be the one the current config names; if it
// is not (an old key delivered, or the config changed again) the worker stays
// locked, drops what was delivered, and waits for the next unlock.
func (v *sealedVault) reload(ctx context.Context) {
	for {
		v.mu.Lock()
		files := v.files
		v.mu.Unlock()
		if _, err := secrets.WaitUnlocked(ctx, v.logger, "worker", files...); err != nil {
			return
		}
		v.mu.Lock()
		cfg := loadConfig(v.logger)
		priv := loadSealingKey(v.logger)
		if cfg == nil || priv == nil || !keyMatchesConfig(priv, cfg) {
			secrets.Wipe(priv)
			secrets.Consume(v.files...)
			v.mu.Unlock()
			v.logger.Error("worker stays locked: the delivered sealing key does not match secrets.sealing_public_key in the current config; run `make unlock` again")
			continue
		}
		// The config may have changed again while this waited: every file it
		// names must have been delivered, or the next unlock has to bring them.
		if want := secretFiles(cfg); len(secrets.Missing(want...)) > 0 {
			secrets.Wipe(priv)
			secrets.Consume(want...)
			v.files = want
			v.mu.Unlock()
			v.logger.Error("worker stays locked: the delivered files do not cover every secret reference in the current config; run `make unlock` again")
			continue
		}
		secrets.Wipe(v.priv)
		v.priv = priv
		_, failed := v.loadRefs(cfg)
		for _, ref := range failed {
			v.logger.Warn("worker could not read a file secret reference", "ref", ref)
		}
		v.resolveLocked(cfg)
		secrets.Consume(secretFiles(cfg)...)
		secrets.Consume(v.files...)
		v.relocking = false
		v.locked.Store(false)
		v.mu.Unlock()
		v.logger.Info("worker secrets loaded", "was_locked", true, "reason", "sealing key changed")
		return
	}
}

// keyMatchesConfig reports whether priv is the private half of the sealing
// public key the config names.
func keyMatchesConfig(priv *secrets.Key, cfg *config.Config) bool {
	want, err := secrets.ParsePublicKey(cfg.Secrets.SealingPublicKey)
	if err != nil {
		return false
	}
	have, err := secrets.PublicFrom(priv)
	return err == nil && secrets.SamePublic(want, have)
}

// resolveLocked opens every sealed value in cfg with the key held in memory.
func (v *sealedVault) resolveLocked(cfg *config.Config) {
	uses := config.Refs(cfg)
	opened, failed := v.store.ResolveSealed(uses, v.priv)
	for _, path := range failed {
		v.logger.Warn("worker could not open a sealed value", "path", path)
	}
	if opened > 0 || len(failed) > 0 {
		v.logger.Info("worker sealed values resolved", "opened", opened, "failed", len(failed))
	}
	logSealedDigests(v.logger, &v.store, uses)
}

// loadSealingKey reads the worker's private key from the file unlock delivered.
// It returns nil, and says why without naming any content, when there is none.
// The string the file is read into cannot be wiped from Go, so a copy of the key
// stays in memory until the runtime reuses it; the decoded Key is wiped when the
// worker replaces it.
func loadSealingKey(logger *slog.Logger) *secrets.Key {
	p := os.Getenv(sealingKeyEnv)
	if p == "" {
		return nil
	}
	content, err := secrets.Read(p)
	if err == nil {
		var key *secrets.Key
		if key, err = secrets.ParsePrivateKey(content); err == nil {
			return key
		}
	}
	logger.Error("worker sealing key unavailable", "err", err)
	return nil
}

// unlockAudit returns the insert that records the unlock event in
// tt.audit_log. It names how many secret files were loaded, never their
// content. tt_worker may INSERT but not SELECT, so no RETURNING is used.
func unlockAudit(files int, wasLocked bool) func(context.Context, *pgxpool.Pool) error {
	detail := fmt.Sprintf(`{"service":"worker","secret_files":%d,"was_locked":%t}`, files, wasLocked)
	return func(ctx context.Context, pool *pgxpool.Pool) error {
		_, err := pool.Exec(ctx,
			"INSERT INTO tt.audit_log(action, target, detail_json) VALUES ('unlock', 'worker', $1::jsonb)", detail)
		return err
	}
}

func loadConfig(logger *slog.Logger) *config.Config {
	path := os.Getenv(configEnv)
	if path == "" {
		path = defaultConfig
	}
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- operator-provided config path
	if err != nil {
		logger.Error("worker config unavailable", "path", path, "err", config.ExplainReadError(path, err))
		return nil
	}
	cfg, issues := config.CheckRaw(raw)
	if config.HasErrors(issues) {
		logger.Error("worker config invalid", "path", path, "issues", len(issues))
		return nil
	}
	logger.Info("worker config valid", "path", path)
	return cfg
}

// pingDatabase keeps the pool alive and health current. onConnected runs after
// the first successful ping until it succeeds once; it records the unlock event.
func pingDatabase(ctx context.Context, logger *slog.Logger, healthy *atomic.Bool, onConnected func(context.Context, *pgxpool.Pool) error, sourcesRun func(context.Context, *pgxpool.Pool)) {
	delay := time.Second
	var pool *pgxpool.Pool
	lastSetupError := ""
	for ctx.Err() == nil {
		poolCfg, err := db.PoolConfig()
		if err == nil {
			// The scheduler's queue runs several sources at once.
			poolCfg.MaxConns = 12
			pool, err = pgxpool.NewWithConfig(ctx, poolCfg)
		}
		if err == nil {
			break
		}
		message := err.Error()
		if message != lastSetupError {
			logger.Error("worker database setup", "err", err)
			lastSetupError = message
		}
		if !waitForRetry(ctx, delay) {
			return
		}
		if delay < 30*time.Second {
			delay *= 2
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
		}
	}
	if pool == nil {
		return
	}
	defer pool.Close()

	// The scheduler uses the same pool and stops with ctx; the pool is closed
	// only after it has.
	sourcesDone := make(chan struct{})
	defer func() { <-sourcesDone }()
	go func() {
		defer close(sourcesDone)
		if sourcesRun != nil {
			sourcesRun(ctx, pool)
		}
	}()

	connected := false
	everConnected := false
	lastPingError := ""
	for ctx.Err() == nil {
		pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := pool.Ping(pingCtx)
		cancel()
		if err == nil {
			if !connected {
				state := "connected"
				if everConnected {
					state = "recovered"
				}
				logger.Info("worker database " + state)
			}
			connected = true
			everConnected = true
			lastPingError = ""
			healthy.Store(true)
			if onConnected != nil {
				if err := onConnected(ctx, pool); err != nil {
					logger.Warn("worker unlock audit not recorded; will retry", "err", err)
				} else {
					onConnected = nil
				}
			}
			delay = pingEvery
		} else {
			if connected {
				logger.Warn("worker database lost", "err", err)
			} else if message := err.Error(); message != lastPingError {
				logger.Warn("worker database unreachable", "err", err)
				lastPingError = message
			}
			connected = false
			healthy.Store(false)
			if delay > time.Second {
				delay = time.Second
			}
		}
		wait := delay
		if !waitForRetry(ctx, wait) {
			return
		}
		if !connected && delay < 30*time.Second {
			delay *= 2
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
		}
	}
}

func waitForRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
