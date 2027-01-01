package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/auth"
	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/configversions"
	"github.com/theomegabit/threat-tracker/internal/db"
	"github.com/theomegabit/threat-tracker/internal/httpx"
	"github.com/theomegabit/threat-tracker/internal/secrets"
	"github.com/theomegabit/threat-tracker/internal/sources"
	"github.com/theomegabit/threat-tracker/web"
)

// runWeb serves the embedded UI and authenticated API over HTTPS.
func runWeb(logger *slog.Logger) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	configFile := os.Getenv(configEnv)
	if configFile == "" {
		configFile = defaultConfigPath
	}
	// Unreadable config is a deployment error, so say so before waiting on
	// anything. Read-only config is survivable: hand edits still apply, but the
	// UI cannot save, and that is said here rather than on the first save.
	f, openErr := os.Open(configFile) // #nosec G304 G703 -- operator-provided config path
	if openErr != nil {
		logger.Error("configuration file cannot be read", "path", configFile, "error", config.ExplainReadError(configFile, openErr))
		return 1
	}
	_ = f.Close()
	if err := config.CheckWritable(configFile); err != nil {
		logger.Error("configuration directory is not writable: changes made in the UI cannot be saved (hand edits to the file still apply). On native Linux the config directory belongs to the host user; see config/README.md",
			"dir", filepath.Dir(configFile), "uid", os.Getuid(), "error", err)
	}
	// Locked until `make unlock` delivers the database password: every route
	// answers 503 "locked" meanwhile, so the container health check stays
	// unhealthy and says why. The password is then loaded into memory and the
	// file is never read again.
	if path := db.PasswordFilePath(); path != "" {
		stopLocked := func() {}
		if len(secrets.Missing(path)) > 0 {
			var lockedErr error
			if stopLocked, lockedErr = serveLocked(ctx, logger, configFile); lockedErr != nil {
				// A deployment error, reported now rather than after unlock
				// delivers the password: the same exit as the unlocked path.
				return 1
			}
		}
		_, err := secrets.WaitUnlocked(ctx, logger, "web", path)
		stopLocked()
		if err != nil {
			return 0
		}
		if err := db.LoadPassword(); err != nil {
			logger.Warn("database password unavailable", "error", err)
		}
		secrets.Consume(path)
	}
	watcher := config.NewWatcher(configFile, 0, logger)
	var pool *pgxpool.Pool
	var recorder *configversions.Recorder
	var dbMonitorDone <-chan struct{}
	if os.Getenv("TT_DB_PASSWORD_FILE") == "" {
		logger.Warn("config version recording disabled; TT_DB_PASSWORD_FILE is not set")
	} else if poolCfg, err := db.PoolConfig(); err != nil {
		logger.Warn("config version recording disabled; database settings unavailable", "error", err)
	} else if pool, err = pgxpool.NewWithConfig(ctx, withConns(poolCfg, 8)); err != nil {
		logger.Warn("config version recording disabled; database pool unavailable", "error", err)
	} else {
		recorder = configversions.New(pool, logger)
		dbMonitorDone = monitorWebPool(ctx, pool, logger)
	}
	writer := &config.Writer{Path: configFile}
	configversions.Wire(watcher, writer, recorder)
	// Every change to the config file, from the UI or from a hand edit, is
	// announced on the event stream (hash and origin only), so open pages
	// reload what changed without a refresh. The version recorder keeps its
	// place in front: it is the callback Wire installed.
	hub := auth.NewHub()
	recordChange := watcher.OnChange
	watcher.OnChange = func(event config.Event) {
		if recordChange != nil {
			recordChange(event)
		}
		if event.Config != nil && !config.HasErrors(event.Issues) {
			hub.SetConfigHash(event.Hash)
		}
		if !sources.Broken("dash-noevent") {
			hub.Broadcast(auth.ConfigNotice(event.Hash, event.Origin, event.Config != nil && !config.HasErrors(event.Issues)))
		}
	}
	installE2EHooks(writer, configFile)
	watcherDone := make(chan struct{})
	if err := watcher.Load(); err != nil {
		logger.Error("configuration watcher could not load config", "error", err)
	}
	go func() { defer close(watcherDone); _ = watcher.Run(ctx) }()
	cfg, currentHash := watcher.Current()
	hub.SetConfigHash(currentHash)
	if cfg == nil {
		logger.Error("no valid server configuration")
		stop()
		<-watcherDone
		if recorder != nil {
			recorder.Close(5 * time.Second)
		}
		if pool != nil {
			pool.Close()
		}
		return 1
	}
	authService, authErr := auth.New(ctx, pool, cfg.Auth, cfg.Server, logger)
	if authErr != nil {
		logger.Error("authentication initialization failed", "error", authErr)
		stop()
		<-watcherDone
		if recorder != nil {
			recorder.Close(5 * time.Second)
		}
		if pool != nil {
			pool.Close()
		}
		return 1
	}
	authService.EnableSecretSealing(configFile, writer)
	// Sources: the endpoints the settings pages use, "Poll now" (a request row
	// the worker acts on; web never touches the job queue) and the live change
	// stream.
	if pool != nil {
		go hub.Listen(ctx, pool, logger)
	}
	authService.EnableSources(configFile, writer)
	authService.EnableDashboards(configFile, writer)
	authService.EnableIntegrations(configFile, writer)
	authService.EnableSettings(configFile, writer)
	authService.EnableItems(configFile)
	if err := authService.EnableIOCTracker(configFile, writer); err != nil {
		logger.Error("the IOC Tracker is not available", "err", err)
	}
	defer func() { stop(); <-authService.Done() }()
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
				<-authService.Done()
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
	if err == nil {
		// Host builds made before `make web` embed only a placeholder
		// (scripts/init.sh): never serve that.
		_, err = fs.Stat(dist, "index.html")
	}
	if err != nil {
		logger.Error("embedded web assets are missing: run `make web` before building", "err", err)
		return 1
	}

	mux := http.NewServeMux()
	mux.Handle("GET /healthz", healthHandler())
	mux.Handle("GET /api/events", authService.EventsHandler(hub))
	mux.Handle("/api/", authService.Handler())
	files := http.FileServerFS(dist)
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/" && sources.Broken("csp-inline") {
			// Fault for the end-to-end suite only (the brokensrc build): the
			// page carries an inline style, which the CSP must refuse.
			if page, readErr := fs.ReadFile(dist, "index.html"); readErr == nil {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write(bytes.Replace(page, []byte("</head>"), []byte("<style>body{margin:0}</style></head>"), 1)) // nosemgrep: no-direct-write-to-responsewriter -- the app's own embedded index page, brokensrc test build only
				return
			}
		}
		// The item pages (/items, /items/{id}), the settings pages (/settings,
		// /settings/{page}) and the IOC Tracker (/ioc-tracker, /ioc-tracker/{id})
		// are routes of the single-page app: the browser loads the same index
		// page and the app reads the URL.
		if isAppRoute(r.URL.Path) {
			page := r.Clone(r.Context())
			page.URL.Path = "/"
			files.ServeHTTP(w, page)
			return
		}
		if r.URL.Path != "/" {
			info, statErr := fs.Stat(dist, strings.TrimPrefix(r.URL.Path, "/"))
			if statErr != nil || info.IsDir() {
				http.NotFound(w, r)
				return
			}
		}
		files.ServeHTTP(w, r)
	}))
	tlsConfig, err := httpx.TLSConfig(cfg.Server)
	if err != nil {
		// The deferred startCleanup waits for auth, watcher and recorder, then
		// closes the pool on this error path as on every other return.
		logTLSError(logger, err)
		<-startCleanup()
		return 1
	}

	srv := &http.Server{
		Addr:              listenAddr(),
		Handler:           httpx.Harden(dropCSPIfBroken(mux)),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	serveErr := make(chan error, 1)
	go func() {
		logger.Info("web listening", "addr", srv.Addr)
		serveErr <- srv.ListenAndServeTLS("", "")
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

// withConns sets the pool size. The change listener holds one connection for
// good, so web needs more than the migration job's two.
func withConns(cfg *pgxpool.Config, n int32) *pgxpool.Config {
	cfg.MaxConns = n
	return cfg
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

// lockedHandler answers every request with 503 and the body "locked".
func lockedHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "locked")
	})
}

// serveLocked listens on the web address while the database password is
// missing and answers every route with lockedHandler. It needs the server
// section of the config for the TLS settings; without a usable one it serves
// nothing, as web did before it had a locked state. A TLS certificate that
// cannot be used is a deployment error and is logged and returned here, not
// after the password arrives, with the same message as the unlocked path. The
// returned function closes the listener so the real server can take the port.
func serveLocked(ctx context.Context, logger *slog.Logger, configFile string) (stop func(), err error) {
	raw, err := os.ReadFile(configFile) // #nosec G304 G703 -- operator-provided config path
	if err != nil {
		return func() {}, nil
	}
	cfg, issues := config.CheckRaw(raw)
	if cfg == nil || config.HasErrors(issues) {
		return func() {}, nil
	}
	tlsConfig, err := httpx.TLSConfig(cfg.Server)
	if err != nil {
		logTLSError(logger, err)
		return func() {}, err
	}
	srv := &http.Server{
		Addr:              listenAddr(),
		Handler:           lockedHandler(),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Warn("locked web listener stopped", "error", err)
		}
	}()
	return func() {
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if srv.Shutdown(shutdownCtx) != nil {
			_ = srv.Close()
		}
	}, nil
}

// logTLSError reports an unusable TLS certificate. Only a permission error is
// spelled out: it names a path and the fix, never anything read from the key.
func logTLSError(logger *slog.Logger, err error) {
	if errors.Is(err, fs.ErrPermission) {
		logger.Error("TLS certificate unavailable", "error", err)
	} else {
		logger.Error("TLS certificate unavailable")
	}
}

// isAppRoute says whether a path is a page of the single-page app.
func isAppRoute(path string) bool {
	for _, root := range []string{"/items", "/settings", "/ioc-tracker"} {
		if path == root || strings.HasPrefix(path, root+"/") {
			return true
		}
	}
	return false
}
