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
func Run(ctx context.Context, logger *slog.Logger) error {
	loadConfig(logger)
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
		pingDatabase(workerCtx, logger, &healthy)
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

func loadConfig(logger *slog.Logger) {
	path := os.Getenv(configEnv)
	if path == "" {
		path = defaultConfig
	}
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- operator-provided config path
	if err != nil {
		logger.Error("worker config unavailable", "path", path, "err", err)
		return
	}
	_, issues := config.CheckRaw(raw)
	if config.HasErrors(issues) {
		logger.Error("worker config invalid", "path", path, "issues", len(issues))
		return
	}
	logger.Info("worker config valid", "path", path)
}

func pingDatabase(ctx context.Context, logger *slog.Logger, healthy *atomic.Bool) {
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
