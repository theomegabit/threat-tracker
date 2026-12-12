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
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/db"
	"github.com/theomegabit/threat-tracker/internal/secrets"
)

const (
	configEnv       = "TT_CONFIG"
	healthListenEnv = "TT_WORKER_HEALTH_LISTEN"
	defaultConfig   = "config/threattracker.yaml"
	defaultListen   = "127.0.0.1:8081"
	pingEvery       = 15 * time.Second
)

// Run serves health locally while retrying database connections and pings
// until shutdown. Config problems are logged but do not stop the worker.
//
// The worker starts "locked" when its secret files are absent: the health
// endpoint says so and a goroutine waits for `make unlock` to deliver them. It
// then loads them into memory once and carries on without them.
func Run(ctx context.Context, logger *slog.Logger) error {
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
		var store secrets.Store
		loaded, failed := store.Load(secrets.References(cfg))
		for _, ref := range failed {
			logger.Warn("worker could not read a file secret reference", "ref", ref)
		}
		secrets.Consume(files...)
		locked.Store(false)
		logger.Info("worker secrets loaded", "file_refs", loaded, "was_locked", wasLocked)
		pingDatabase(workerCtx, logger, &healthy, unlockAudit(len(files), wasLocked))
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
	return runErr
}

// secretFiles lists every file the worker needs before it can run: its
// database password and each file:// reference in the configuration.
func secretFiles(cfg *config.Config) []string {
	files := secrets.FilePaths(cfg)
	if p := db.PasswordFilePath(); p != "" {
		files = append([]string{p}, files...)
	}
	return files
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
func pingDatabase(ctx context.Context, logger *slog.Logger, healthy *atomic.Bool, onConnected func(context.Context, *pgxpool.Pool) error) {
	delay := time.Second
	var pool *pgxpool.Pool
	lastSetupError := ""
	for ctx.Err() == nil {
		poolCfg, err := db.PoolConfig()
		if err == nil {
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
