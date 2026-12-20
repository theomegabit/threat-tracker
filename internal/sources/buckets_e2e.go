//go:build e2e

package sources

// buckets is the number of destinations with a request in flight or waiting.
func (h *hostLimiter) buckets() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.sems)
}

// reportBuckets logs the number of per-host buckets whenever it changes, so the
// suite can see that a bucket goes away with its last request. Compiled only
// with the e2e build tag.
var lastBuckets = -1

func (s *Scheduler) reportBuckets() {
	n := s.hosts.buckets()
	if n == lastBuckets {
		return
	}
	lastBuckets = n
	s.Logger.Info("e2e host buckets", "n", n)
}

// reportBatch logs how many "Poll now" requests one tick took, so the suite can
// see that a flood is worked off in bounded batches.
func (s *Scheduler) reportBatch(n int) {
	if n > 0 {
		s.Logger.Info("e2e poll batch", "n", n)
	}
}
