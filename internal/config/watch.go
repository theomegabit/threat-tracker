package config

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
)

// Event describes one observed change to the configuration file.
//
// Config is the newly parsed configuration on a valid change, and nil on an
// invalid one (the last good configuration stays current). Issues carries the
// validation problems of the change: warnings or none on a valid change, the
// errors on an invalid one. Hash is the lowercase hex SHA-256 of the file as
// it now stands, so it can be compared directly with the writer's Hash.
// RestartRequired lists the restart-only keys that changed. Err is reserved
// for other origins and left nil by the watcher.
type Event struct {
	Config          *Config
	Hash            string
	Origin          Origin
	Issues          []Issue
	RestartRequired []string
	Err             error
	At              time.Time
}

// snapshot is the immutable pair the watcher swaps in on a valid change, so
// Current always returns a config and hash that belong together.
type snapshot struct {
	cfg  *Config
	hash string
}

type expectedOrigin struct {
	origin  Origin
	expires time.Time
}

type callbackEvent struct {
	callback func(Event)
	event    Event
}

// eventDispatcher preserves change order without making Run wait for callback
// work. Stop drops queued events; a callback already in progress may finish
// after Run returns.
type eventDispatcher struct {
	mu      sync.Mutex
	ready   *sync.Cond
	queue   []callbackEvent
	stopped bool
	logger  *slog.Logger
}

func newEventDispatcher(logger *slog.Logger) *eventDispatcher {
	d := &eventDispatcher{logger: logger}
	d.ready = sync.NewCond(&d.mu)
	go d.run()
	return d
}

func (d *eventDispatcher) enqueue(item callbackEvent) {
	d.mu.Lock()
	if !d.stopped {
		d.queue = append(d.queue, item)
		d.ready.Signal()
	}
	d.mu.Unlock()
}

func (d *eventDispatcher) stop() {
	d.mu.Lock()
	d.stopped = true
	d.queue = nil
	d.ready.Broadcast()
	d.mu.Unlock()
}

func (d *eventDispatcher) run() {
	for {
		d.mu.Lock()
		for len(d.queue) == 0 && !d.stopped {
			d.ready.Wait()
		}
		if d.stopped {
			d.mu.Unlock()
			return
		}
		item := d.queue[0]
		copy(d.queue, d.queue[1:])
		d.queue[len(d.queue)-1] = callbackEvent{}
		d.queue = d.queue[:len(d.queue)-1]
		d.mu.Unlock()

		func() {
			defer func() {
				if recover() != nil {
					d.logger.Error("config change callback panicked")
				}
			}()
			item.callback(item.event)
		}()
	}
}

// Watcher watches one configuration file. It applies a valid change as soon as
// it lands — signalled by fsnotify on the parent directory or found by polling
// — and keeps the last good configuration when the file becomes invalid. It is
// safe for concurrent use.
type Watcher struct {
	path   string
	dir    string
	poll   time.Duration
	logger *slog.Logger

	// OnChange, when non-nil, receives every observed change in order through
	// one dispatcher. A slow callback does not block file observation or Run's
	// return on cancellation; queued callbacks are dropped when Run stops.
	OnChange func(Event)

	current atomic.Pointer[snapshot]

	mu        sync.Mutex
	lastMtime time.Time
	diskHash  string
	issues    []Issue
	expected  map[string]expectedOrigin
	dispatch  *eventDispatcher
}

// fsNotifyDisabled, when true, makes the watcher rely on polling alone. It is
// an internal seam for checking the polling fallback: a throwaway program
// built with -overlay flips it via an init file in this package. It is never
// set in normal operation.
var fsNotifyDisabled bool

// fsnotifySettle coalesces the burst of events a single save produces (write,
// rename, chmod) into one read a moment after the stream goes quiet.
const fsnotifySettle = 50 * time.Millisecond

// NewWatcher returns a watcher for the file at path. poll is the polling
// interval; 0 selects the default of 2 seconds. logger may be nil.
func NewWatcher(path string, poll time.Duration, logger *slog.Logger) *Watcher {
	if logger == nil {
		logger = slog.Default()
	}
	return &Watcher{
		path:   path,
		dir:    filepath.Dir(path),
		poll:   poll,
		logger: logger,
	}
}

// Load performs the initial read. It returns an error when the file is missing
// or does not parse, or when it is invalid (has errors); in the invalid case
// the issues are kept so LastIssues can report them.
func (w *Watcher) Load() error {
	data, err := os.ReadFile(w.path) // #nosec G304 -- the operator names the config file
	if err != nil {
		return fmt.Errorf("config: read %s: %w", w.path, err)
	}
	cfg, issues := CheckRaw(data)
	if cfg == nil || HasErrors(issues) {
		w.setIssues(issues)
		return invalidError(w.path, issues)
	}
	hash := sha256hex(data)
	w.current.Store(&snapshot{cfg: cfg, hash: hash})
	w.setIssues(nil)
	if info, err := os.Stat(w.path); err == nil {
		w.mu.Lock()
		w.lastMtime = info.ModTime()
		w.diskHash = hash
		w.mu.Unlock()
	}
	return nil
}

// Expect marks the next observed change with hash as having the supplied
// origin. Expectations expire after 30 seconds. Wire Writer.OnSaved to this
// method (writer.OnSaved = func(h, o) { watcher.Expect(h, o) }) so UI saves
// can be distinguished from hand edits; the web process is the only writer.
func (w *Watcher) Expect(hash string, origin Origin) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pruneExpectationsLocked(time.Now())
	if w.expected == nil {
		w.expected = make(map[string]expectedOrigin)
	}
	w.expected[hash] = expectedOrigin{origin: origin, expires: time.Now().Add(30 * time.Second)}
}

// Run watches the file until ctx is cancelled and returns ctx.Err() on
// cancellation. It watches the parent directory with fsnotify (so temp+rename
// and editors that replace the file are seen) and also polls by modification
// time and hash. When fsnotify cannot start, it logs a warning and keeps
// polling, which is the fallback for filesystems that do not deliver events
// (for example Docker Desktop bind mounts on macOS).
func (w *Watcher) Run(ctx context.Context) error {
	dispatch := newEventDispatcher(w.logger)
	w.mu.Lock()
	w.dispatch = dispatch
	w.mu.Unlock()
	defer func() {
		dispatch.stop()
		w.mu.Lock()
		if w.dispatch == dispatch {
			w.dispatch = nil
		}
		w.mu.Unlock()
	}()

	if stop := w.startNotifier(); stop != nil {
		defer stop()
	}

	poll := w.poll
	if poll <= 0 {
		poll = 2 * time.Second
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			w.pollOnce()
		}
	}
}

// Current returns the last good configuration and its hash. It is nil and ""
// until Load succeeds or the first valid change is applied.
func (w *Watcher) Current() (*Config, string) {
	s := w.current.Load()
	if s == nil {
		return nil, ""
	}
	return s.cfg, s.hash
}

// LastIssues returns the issues of the most recent invalid change, or nil once
// a valid change has been applied. It is the source of the invalid-config
// banner.
func (w *Watcher) LastIssues() []Issue {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]Issue(nil), w.issues...)
}

// startNotifier sets up fsnotify on the parent directory and returns a stop
// function, or nil when fsnotify cannot be used. Events are filtered to this
// file (or to the parent directory itself, which is how kqueue reports a
// rename into the directory), coalesced over fsnotifySettle, then handed to
// process.
func (w *Watcher) startNotifier() func() {
	if fsNotifyDisabled {
		return nil
	}
	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		w.logger.Warn("fsnotify unavailable; using polling only", "error", err)
		return nil
	}
	if err := fsw.Add(w.dir); err != nil {
		w.logger.Warn("fsnotify cannot watch config directory; using polling only", "dir", w.dir, "error", err)
		_ = fsw.Close()
		return nil
	}

	done := make(chan struct{})
	go func() {
		var settle *time.Timer
		for {
			select {
			case <-done:
				if settle != nil {
					settle.Stop()
				}
				return
			case ev, ok := <-fsw.Events:
				if !ok {
					if settle != nil {
						settle.Stop()
					}
					return
				}
				if ev.Name != w.path && ev.Name != w.dir {
					continue
				}
				if settle == nil {
					settle = time.AfterFunc(fsnotifySettle, w.process)
				} else {
					settle.Reset(fsnotifySettle)
				}
			case _, ok := <-fsw.Errors:
				if !ok {
					if settle != nil {
						settle.Stop()
					}
					return
				}
			}
		}
	}()

	return func() {
		close(done)
		_ = fsw.Close()
	}
}

// pollOnce checks the file's modification time and, when it has changed,
// re-reads it. In-place edits are caught here; the poll is also the fallback
// for filesystems that do not deliver fsnotify events.
func (w *Watcher) pollOnce() {
	info, err := os.Stat(w.path) // #nosec G304 -- the operator names the config file
	if err != nil {
		return
	}
	w.mu.Lock()
	unchanged := info.ModTime().Equal(w.lastMtime)
	w.mu.Unlock()
	if !unchanged {
		w.process()
	}
}

// process handles a change signalled by fsnotify.
func (w *Watcher) process() {
	w.mu.Lock()
	data, err := os.ReadFile(w.path) // #nosec G304 -- the operator names the config file
	if err != nil {
		w.mu.Unlock()
		return
	}
	if info, err := os.Stat(w.path); err == nil {
		w.lastMtime = info.ModTime()
	}
	hash := sha256hex(data)
	if hash == w.diskHash {
		w.pruneExpectationsLocked(time.Now())
		w.mu.Unlock()
		return
	}
	w.diskHash = hash
	cfg, issues := CheckRaw(data)
	origin := OriginDisk
	w.pruneExpectationsLocked(time.Now())
	if expected, ok := w.expected[hash]; ok {
		origin = expected.origin
		delete(w.expected, hash)
	}
	var event Event
	if cfg == nil || HasErrors(issues) {
		w.issues = append([]Issue(nil), issues...)
		w.logger.Error("config invalid; keeping last good configuration",
			"hash", shortHash(hash),
			"issues", issues,
		)
		event = Event{Hash: hash, Origin: origin, Issues: issues, At: time.Now()}
	} else {
		var restart []string
		if cur := w.current.Load(); cur != nil && cur.cfg != nil {
			restart = RestartRequired(cur.cfg, cfg)
		}
		w.current.Store(&snapshot{cfg: cfg, hash: hash})
		w.issues = nil

		warnings := 0
		for _, i := range issues {
			if i.Severity == "warning" {
				warnings++
			}
		}
		w.logger.Info("config reloaded",
			"hash", shortHash(hash),
			"restart", restart,
			"warnings", warnings,
		)
		event = Event{
			Config:          cfg,
			Hash:            hash,
			Origin:          origin,
			Issues:          issues,
			RestartRequired: restart,
			At:              time.Now(),
		}
	}
	callback := w.OnChange
	dispatch := w.dispatch
	if callback != nil && dispatch != nil {
		// Enqueue while holding w.mu so events enter the dispatcher in the
		// same order that changes update Current and LastIssues.
		dispatch.enqueue(callbackEvent{callback: callback, event: event})
	}
	w.mu.Unlock()
}

func (w *Watcher) pruneExpectationsLocked(now time.Time) {
	for hash, expected := range w.expected {
		if !now.Before(expected.expires) {
			delete(w.expected, hash)
		}
	}
}

// setIssues records the issues of the most recent change.
func (w *Watcher) setIssues(issues []Issue) {
	w.mu.Lock()
	w.issues = issues
	w.mu.Unlock()
}

// sha256hex returns the lowercase hex SHA-256 of data, the same form the
// writer's Hash uses, so the two can be compared directly.
func sha256hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// shortHash returns a short prefix of a hash for logging.
func shortHash(h string) string {
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

// invalidError formats the error Load returns for an invalid file, naming the
// first error. The messages are validation messages, which never include a
// secret value.
func invalidError(path string, issues []Issue) error {
	for _, i := range issues {
		if i.Severity == "warning" {
			continue
		}
		if i.Path != "" {
			return fmt.Errorf("config: %s is invalid: %s: %s", path, i.Path, i.Message)
		}
		return fmt.Errorf("config: %s is invalid: %s", path, i.Message)
	}
	return fmt.Errorf("config: %s is invalid", path)
}
