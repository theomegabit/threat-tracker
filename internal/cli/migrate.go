package cli

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/theomegabit/threat-tracker/internal/db"
)

// runMigrate applies the database migrations, or prints the migration status
// when status is true. The one-shot job is cancelled by SIGINT/SIGTERM so a
// container stop does not leave it half-running longer than necessary.
func runMigrate(logger *slog.Logger, stdout io.Writer, status bool) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	if status {
		err = db.Status(ctx, stdout)
	} else {
		err = db.Migrate(ctx, logger)
	}
	if err != nil {
		logger.Error("migrate", "err", err)
		return 1
	}
	return 0
}
