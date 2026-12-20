package sources

import (
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

// PollArgs is the River job that runs one source once. The worker inserts it
// when a source is due, and for a "Poll now" request that web recorded in
// tt.poll_requests (Manual set). Only SourceID decides uniqueness, so a source never has two runs queued
// or running at once, whoever asked.
type PollArgs struct {
	SourceID string `json:"source_id" river:"unique"`
	Manual   bool   `json:"manual"`
}

// Kind is the River job kind.
func (PollArgs) Kind() string { return "poll_source" }

// InsertOpts allows one attempt (the scheduler owns retries and backoff, so River
// must not retry on its own), and unique while a job of the source is waiting
// or running (completed jobs do not block the next run).
func (PollArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 1,
		UniqueOpts: river.UniqueOpts{
			ByArgs: true,
			ByState: []rivertype.JobState{
				rivertype.JobStateAvailable, rivertype.JobStatePending, rivertype.JobStateRunning,
				rivertype.JobStateRetryable, rivertype.JobStateScheduled,
			},
		},
	}
}
