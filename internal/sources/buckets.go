//go:build !e2e

package sources

// reportBuckets does nothing in a real build; the end-to-end suite's build
// reports the number of per-host buckets (buckets_e2e.go).
func (s *Scheduler) reportBuckets() {}

// reportBatch does nothing in a real build.
func (s *Scheduler) reportBatch(int) {}
