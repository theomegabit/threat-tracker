package cli

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/theomegabit/threat-tracker/internal/worker"
)

func runWorker(logger *slog.Logger, version string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := worker.Run(ctx, logger, version); err != nil {
		logger.Error("worker stopped", "err", err)
		return 1
	}
	return 0
}
