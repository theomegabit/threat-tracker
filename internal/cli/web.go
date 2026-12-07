package cli

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/configversions"
	"github.com/theomegabit/threat-tracker/internal/db"
	"github.com/theomegabit/threat-tracker/web"
)

// runWeb serves the embedded UI over plain HTTP.
//
// P0 scaffold only: TLS is deliberately absent here. The P1 auth card replaces
// this with HTTPS on 8443 (certificate loading, HSTS and the rest of the
// hardening in design §4.4) and adds authentication in front of every route.
func runWeb(logger *slog.Logger) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	configFile := os.Getenv(configEnv)
	if configFile == "" {
		configFile = defaultConfigPath
	}
	watcher := config.NewWatcher(configFile, 0, logger)
	var pool *pgxpool.Pool
	var recorder *configversions.Recorder
	var dbMonitorDone <-chan struct{}
	if os.Getenv("TT_DB_PASSWORD_FILE") == "" {
		logger.Warn("config version recording disabled; TT_DB_PASSWORD_FILE is not set")
	} else if poolCfg, err := db.PoolConfig(); err != nil {
		logger.Warn("config version recording disabled; database settings unavailable", "error", err)
	} else if pool, err = pgxpool.NewWithConfig(ctx, poolCfg); err != nil {
		logger.Warn("config version recording disabled; database pool unavailable", "error", err)
	} else {
		recorder = configversions.New(pool, logger)
		dbMonitorDone = monitorWebPool(ctx, pool, logger)
	}
	writer := &config.Writer{Path: configFile}
	configversions.Wire(watcher, writer, recorder)
	watcherDone := make(chan struct{})
	if err := watcher.Load(); err != nil {
		logger.Error("configuration watcher could not load config", "error", err)
	}
	go func() { defer close(watcherDone); _ = watcher.Run(ctx) }()
	cleanupDone := make(chan struct{})
	var cleanupOnce sync.Once
	startCleanup := func() <-chan struct{} {
		cleanupOnce.Do(func() {
			go func() {
				stop()
				var wg sync.WaitGroup
				wg.Add(1)
				go func() {
					defer wg.Done()
					select {
					case <-watcherDone:
					case <-time.After(2 * time.Second):
						logger.Warn("config watcher shutdown timed out")
					}
				}()
				if recorder != nil {
					wg.Add(1)
					go func() { defer wg.Done(); recorder.Close(5 * time.Second) }()
				}
				if dbMonitorDone != nil {
					wg.Add(1)
					go func() {
						defer wg.Done()
						select {
						case <-dbMonitorDone:
						case <-time.After(2 * time.Second):
							logger.Warn("database monitor shutdown timed out")
						}
					}()
				}
				wg.Wait()
				close(cleanupDone)
			}()
		})
		return cleanupDone
	}
	defer func() {
		<-startCleanup()
		if pool != nil {
			pool.Close()
		}
	}()

	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		logger.Error("embedded web assets are missing", "err", err)
		return 1
	}

	mux := http.NewServeMux()
	mux.Handle("GET /healthz", healthHandler())
	mux.Handle("/", http.FileServerFS(dist))

	srv := &http.Server{
		Addr:              listenAddr(),
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	serveErr := make(chan error, 1)
	go func() {
		logger.Info("web listening", "addr", srv.Addr)
		serveErr <- srv.ListenAndServe()
	}()

	select {
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			logger.Error("web server stopped", "err", err)
			return 1
		}
		return 0
	case <-ctx.Done():
		cleanupFinished := startCleanup()
		logger.Info("web server shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "err", err)
			// Close is the last resort; shutdown already failed and is logged.
			_ = srv.Close()
			return 1
		}
		<-cleanupFinished
		return 0
	}
}

// monitorWebPool performs the initial connection and retries in the
// background, so database startup never delays /healthz. It logs transitions,
// not each retry; the recorder independently retries queued inserts.
func monitorWebPool(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		backoff := 500 * time.Millisecond
		connected := false
		for {
			pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			err := pool.Ping(pingCtx)
			cancel()
			if ctx.Err() != nil {
				return
			}
			wait := backoff
			if err == nil {
				if !connected {
					logger.Info("web database connection ready")
					connected = true
				}
				backoff = 500 * time.Millisecond
				wait = 30 * time.Second
			} else if connected {
				logger.Warn("web database connection unavailable; retrying in background")
				connected = false
			} else if backoff == 500*time.Millisecond {
				logger.Warn("web database connection unavailable; retrying in background")
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				return
			case <-timer.C:
			}
			if err != nil {
				backoff *= 2
				if backoff > 30*time.Second {
					backoff = 30 * time.Second
				}
			}
		}
	}()
	return done
}

// healthHandler serves the liveness probe used by the container health check.
func healthHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		// A failed write cannot be reported to a client that is already gone.
		_, _ = io.WriteString(w, "ok")
	})
}
