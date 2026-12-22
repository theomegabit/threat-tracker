package auth

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/sources"
)

const (
	maxEventStreams = 100
	eventHeartbeat  = 15 * time.Second
	eventWriteLimit = 10 * time.Second
	clientBuffer    = 32
)

// Hub fans change notices from the worker (Postgres NOTIFY) out to the open
// event streams. A notice carries source and item ids only.
type Hub struct {
	mu      sync.Mutex
	clients map[chan hubEvent]struct{}
	hash    string // the config file's current hash, told to every new stream

	// The "items" event: stored data changed. It is debounced here, so a burst
	// of notices (a feed run, an enrichment batch) is one event, and two events
	// are never closer than itemsMinGap.
	itemsTimer *time.Timer
	itemsSeq   int
	itemsLast  time.Time
}

// hubEvent is one server-sent event: its name and its JSON data.
type hubEvent struct {
	name string
	data []byte
}

// Debounce of the "items" event (design §8.2): wait itemsQuiet after the last
// notice, and send no two events less than itemsMinGap apart. Pages read every
// widget again on each event, so the gap also bounds that traffic.
const (
	itemsQuiet  = time.Second
	itemsMinGap = 3 * time.Second
)

// NewHub returns an empty hub.
func NewHub() *Hub { return &Hub{clients: map[chan hubEvent]struct{}{}} }

// SetConfigHash records the hash of the config file as it now stands. A stream
// that opens (or reopens) is told it, so a page reads the file again only when
// it missed a change, not on every reconnect.
func (h *Hub) SetConfigHash(hash string) {
	h.mu.Lock()
	h.hash = hash
	h.mu.Unlock()
}

func (h *Hub) configHash() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hash
}

func (h *Hub) subscribe() (chan hubEvent, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.clients) >= maxEventStreams && !sources.Broken("sse-nolimit") {
		return nil, false
	}
	ch := make(chan hubEvent, clientBuffer)
	h.clients[ch] = struct{}{}
	return ch, true
}

func (h *Hub) unsubscribe(ch chan hubEvent) {
	h.mu.Lock()
	delete(h.clients, ch)
	h.mu.Unlock()
}

// Broadcast sends a notice to every stream as a "change" event. A stream that
// has fallen behind loses the notice and is told to refresh instead.
func (h *Hub) Broadcast(payload []byte) { h.send(hubEvent{name: "change", data: payload}) }

func (h *Hub) send(ev hubEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.clients {
		select {
		case ch <- ev:
		default:
			// Buffer full: drop the oldest and queue a resync marker.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- hubEvent{name: "change", data: []byte(`{"kind":"resync"}`)}:
			default:
			}
		}
	}
}

// itemsChanged records that stored data changed and schedules the one
// debounced "items" event. The event carries a counter only, never item data:
// the page asks the API again.
func (h *Hub) itemsChanged() {
	if sources.Broken("wgt-noitems") {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.itemsTimer != nil {
		return // one is already scheduled; it will carry this change too
	}
	wait := itemsQuiet
	if gap := time.Until(h.itemsLast.Add(itemsMinGap)); gap > wait {
		wait = gap
	}
	h.itemsTimer = time.AfterFunc(wait, func() {
		h.mu.Lock()
		h.itemsTimer = nil
		h.itemsSeq++
		h.itemsLast = time.Now()
		data := []byte(`{"seq":` + strconv.Itoa(h.itemsSeq) + `}`)
		h.mu.Unlock()
		h.send(hubEvent{name: "items", data: data})
	})
}

// Listen relays the worker's change notices from Postgres to the hub until ctx
// ends, reconnecting when the connection drops. It re-checks nothing about the
// payload except its shape: only the fields of sources.Change are forwarded,
// so nothing else a notice might carry can reach a browser.
//
// Live widgets (design §8.2): every notice also schedules the one debounced
// "items" event (see itemsChanged). The signal path is the worker's own
// pg_notify (a feed run, and a trigger on tt.cves for enrichment, migration
// 00016) and web's LISTEN: web gets no new write path, and no polling. A page
// that misses a notice (a dropped connection) is told "resync" and reads again.
func (h *Hub) Listen(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger) {
	delay := time.Second
	for ctx.Err() == nil {
		err := h.listenOnce(ctx, pool)
		if ctx.Err() != nil {
			return
		}
		logger.Warn("change listener lost its connection; retrying", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if delay < 15*time.Second {
			delay *= 2
		}
		// Anything published meanwhile was missed: tell the open pages.
		h.Broadcast([]byte(`{"kind":"resync"}`))
	}
}

func (h *Hub) listenOnce(ctx context.Context, pool *pgxpool.Pool) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "LISTEN "+sources.ChangeChannel); err != nil {
		return err
	}
	for {
		n, err := conn.Conn().WaitForNotification(ctx)
		if err != nil {
			return err
		}
		var c sources.Change
		if json.Unmarshal([]byte(n.Payload), &c) != nil || (c.Kind != "items" && c.Kind != "source") {
			continue
		}
		out, err := json.Marshal(c)
		if err != nil {
			continue
		}
		h.Broadcast(out)
		h.itemsChanged()
	}
}

// eventsAuthorized reports whether the request carries a full session. It
// does not count as activity (an open page must not keep an idle session alive). It
// releases the session lock at once: a stream must not hold up the session's
// other requests.
func (s *Service) eventsAuthorized(w http.ResponseWriter, r *http.Request) bool {
	if sources.Broken("sse-noauth") {
		return true
	}
	s.stateMu.Lock()
	initialized := s.initialized
	s.stateMu.Unlock()
	if !initialized {
		return false
	}
	q := &request{w: w, r: r, s: s, passive: true}
	if err := q.loadSession(); err != nil || q.session == nil {
		return false
	}
	ok := !q.session.enrolment
	q.session.mu.Unlock()
	return ok
}

// EventsHandler serves GET /api/events as a server-sent event stream: one
// "change" event per notice (ids only, no item text), a debounced "items" event
// (a counter only) when stored data changed, a heartbeat comment every 15
// seconds, and "resync" when notices may have been missed. It requires a
// full session, checked again at every heartbeat so a signed-out or expired
// session ends its stream.
func (s *Service) EventsHandler(h *Hub) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !s.eventsAuthorized(w, r) {
			w.Header().Set("Content-Type", "application/json")
			jsonError(w, 401, "sign in required")
			return
		}
		ch, ok := h.subscribe()
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			jsonError(w, 503, "too many open event streams")
			return
		}
		defer h.unsubscribe(ch)
		rc := http.NewResponseController(w)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Accel-Buffering", "no")
		write := func(chunk string) error {
			_ = rc.SetWriteDeadline(time.Now().Add(eventWriteLimit))
			if _, err := io.WriteString(w, chunk); err != nil { // nosemgrep: no-io-writestring-to-responsewriter -- text/event-stream of item ids only, never HTML or user content
				return err
			}
			return rc.Flush()
		}
		if err := write("retry: 3000\nevent: hello\ndata: {\"hash\":\"" + h.configHash() + "\"}\n\n"); err != nil {
			return
		}
		beat := time.NewTicker(eventHeartbeat)
		defer beat.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case ev := <-ch:
				if err := write("event: " + ev.name + "\ndata: " + string(ev.data) + "\n\n"); err != nil {
					return
				}
			case <-beat.C:
				if !s.eventsAuthorized(w, r) {
					_ = write("event: end\ndata: {}\n\n")
					return
				}
				if err := write(": ping\n\n"); err != nil {
					return
				}
			}
		}
	})
}
