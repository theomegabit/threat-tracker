// Command config-e2e is a small integration driver for the config file API.
// It is intentionally separate from the production image.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"gopkg.in/yaml.v3"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/configversions"
	"github.com/theomegabit/threat-tracker/internal/db"
)

type eventLine struct {
	Type        string   `json:"type"`
	Hash        string   `json:"hash"`
	Origin      string   `json:"origin"`
	Valid       bool     `json:"valid"`
	Issues      []string `json:"issues"`
	RestartKeys []string `json:"restart_keys"`
	Current     string   `json:"current_retention_items,omitempty"`
	CurrentHash string   `json:"current_hash,omitempty"`
}

type response struct {
	Type   string `json:"type"`
	Status string `json:"status"`
	Hash   string `json:"hash,omitempty"`
	Error  string `json:"error,omitempty"`
}

func main() {
	poll := flag.Duration("poll", 0, "watcher polling interval (0 uses the library default)")
	flag.Parse()
	if flag.NArg() != 1 {
		_, _ = fmt.Fprintln(os.Stderr, "usage: config-e2e [-poll duration] PATH")
		os.Exit(2)
	}
	if err := run(flag.Arg(0), *poll, os.Stdin, os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(path string, poll time.Duration, input io.Reader, output io.Writer) error {
	watcher := config.NewWatcher(path, poll, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := watcher.Load(); err != nil {
		return err
	}
	_ = json.NewEncoder(output).Encode(response{Type: "ready", Status: "ok"})
	writer := &config.Writer{Path: path}
	var pool *pgxpool.Pool
	var recorder *configversions.Recorder
	if os.Getenv("TT_CONFIG_E2E_DB") == "1" {
		poolCfg, err := db.PoolConfig()
		if err != nil {
			return fmt.Errorf("config-e2e database settings: %w", err)
		}
		pool, err = pgxpool.NewWithConfig(context.Background(), poolCfg)
		if err != nil {
			return fmt.Errorf("config-e2e database pool: %w", err)
		}
		recorder = configversions.New(pool, slog.Default())
		defer func() { recorder.Close(5 * time.Second); pool.Close() }()
	}
	// Keep the watcher expectation wiring identical in recording and non-recording mode.
	configversions.Wire(watcher, writer, recorder)
	encMu := make(chan struct{}, 1)
	encMu <- struct{}{}
	recordChange := watcher.OnChange
	watcher.OnChange = func(event config.Event) {
		if recordChange != nil {
			recordChange(event)
		}
		line := eventLine{Type: "event", Hash: shortHash(event.Hash), Origin: string(event.Origin), Valid: event.Config != nil && !config.HasErrors(event.Issues), RestartKeys: event.RestartRequired, Issues: make([]string, 0, len(event.Issues))}
		for _, i := range event.Issues {
			line.Issues = append(line.Issues, fmt.Sprintf("%s:%d:%s:%s", i.Path, i.Line, i.Severity, i.Message))
		}
		if cfg, currentHash := watcher.Current(); cfg != nil {
			line.Current = cfg.Retention.Items.String()
			line.CurrentHash = currentHash
		}
		writeJSON(output, encMu, line)
	}
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- watcher.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-runDone:
			_ = err
		case <-time.After(time.Second):
		}
	}()

	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		parts := strings.SplitN(scanner.Text(), " ", 3)
		if len(parts) == 1 && parts[0] == "quit" {
			return nil
		}
		switch {
		case len(parts) == 3 && parts[0] == "set":
			raw, err := os.ReadFile(path) // #nosec G304 G703 -- path is explicitly supplied by the local harness.
			if err == nil {
				var value any
				err = yaml.Unmarshal([]byte(parts[2]), &value)
				if err != nil {
					writeJSON(output, encMu, response{Type: "result", Status: "invalid", Error: "value must be a YAML scalar"})
					continue
				}
				var updated []byte
				updated, err = config.SetValue(raw, parts[1], value)
				if err == nil {
					var hash string
					hash, err = writer.Save(updated, config.Hash(raw))
					if config.Committed(err) {
						writeJSON(output, encMu, response{Type: "result", Status: "ok", Hash: shortHash(hash)})
						continue
					}
				}
			}
			writeJSON(output, encMu, resultFor(err))
		case len(parts) == 1 && parts[0] == "save-stale":
			raw, err := os.ReadFile(path) // #nosec G304 G703 -- path is explicitly supplied by the local harness.
			if err == nil {
				_, err = writer.Save(raw, "deliberately-stale-config-hash")
			}
			writeJSON(output, encMu, resultFor(err))
		case len(parts) == 2 && parts[0] == "hash":
			raw, err := os.ReadFile(parts[1]) // #nosec G304 G703 -- path is supplied by the local harness.
			if err != nil {
				writeJSON(output, encMu, response{Type: "result", Status: "error", Error: err.Error()})
				continue
			}
			sum := sha256.Sum256(raw)
			writeJSON(output, encMu, response{Type: "result", Status: "ok", Hash: hex.EncodeToString(sum[:])})
		default:
			writeJSON(output, encMu, response{Type: "result", Status: "invalid", Error: "unknown command"})
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return nil
}

func resultFor(err error) response {
	if err == nil {
		return response{Type: "result", Status: "ok"}
	}
	if errors.Is(err, config.ErrConflict) {
		return response{Type: "result", Status: "conflict"}
	}
	var invalid *config.InvalidError
	if errors.As(err, &invalid) {
		return response{Type: "result", Status: "invalid", Error: err.Error()}
	}
	return response{Type: "result", Status: "error", Error: err.Error()}
}

func shortHash(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

func writeJSON(output io.Writer, lock chan struct{}, value any) {
	<-lock
	defer func() { lock <- struct{}{} }()
	_ = json.NewEncoder(output).Encode(value)
}
