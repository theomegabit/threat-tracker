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
	"syscall"
	"time"

	"github.com/theomegabit/threat-tracker/web"
)

// runWeb serves the embedded UI over plain HTTP.
//
// P0 scaffold only: TLS is deliberately absent here. The P1 auth card replaces
// this with HTTPS on 8443 (certificate loading, HSTS and the rest of the
// hardening in design §4.4) and adds authentication in front of every route.
func runWeb(logger *slog.Logger) int {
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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
		stop()
		logger.Info("web server shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "err", err)
			// Close is the last resort; shutdown already failed and is logged.
			_ = srv.Close()
			return 1
		}
		return 0
	}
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
