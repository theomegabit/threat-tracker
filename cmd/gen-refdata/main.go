// Command gen-refdata builds the reference-data snapshot that is bundled with
// the image (internal/extract/data/refdata.json.gz) from the upstream files:
// MISP galaxy JSON (ATT&CK techniques, groups, campaigns, threat actors) and the
// public suffix list. It is the release tool behind `make refdata`; neither the
// image nor the worker ever runs it, and the running program never downloads
// reference data. It downloads directly, not through the worker's egress proxy.
//
//	go run ./cmd/gen-refdata [-out internal/extract/data/refdata.json.gz] [-dir DIR]
//	go run ./cmd/gen-refdata -check DIR
//
// It builds the candidate snapshot (Build, which runs Validate), compares it
// with the snapshot committed now (the one compiled into this program) and
// prints a review report: counts and churn per dataset, new and removed actors
// and names, names that fail the quality rules, public suffix rules added,
// removed or moved between sections, new wildcard and exception rules, and the
// canary results (internal/extract/refcheck.go). Put the report in the pull
// request that carries the new snapshot.
//
// Exit status: 0 when there is no failure (warnings are for the reviewer, and
// the file is written), 1 on a failure (the candidate does not parse or is out
// of bounds, shrank by a fifth or more, or breaks a canary; nothing is
// written), 2 on a usage error.
//
// With -dir the upstream files are read from DIR (named after the last part of
// each URL) instead of being downloaded. With -check DIR the same, and nothing
// is written: the offline mode that CI and the end-to-end suite use.
package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/theomegabit/threat-tracker/internal/extract"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gen-refdata", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "internal/extract/data/refdata.json.gz", "output file")
	dir := fs.String("dir", "", "read the upstream files from this directory instead of downloading")
	check := fs.String("check", "", "review the upstream files in this directory against the committed snapshot; write nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *check != "" {
		*dir = *check
	}
	var up extract.Upstream
	for _, f := range []struct {
		url string
		dst *[]byte
	}{
		{extract.URLTechniques, &up.Techniques},
		{extract.URLGroups, &up.Groups},
		{extract.URLCampaigns, &up.Campaigns},
		{extract.URLActors, &up.Actors},
		{extract.URLPSL, &up.PSL},
	} {
		b, err := fetch(f.url, *dir)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "gen-refdata: %s: %v\n", f.url, err)
			return 1
		}
		*f.dst = b
	}
	r, err := extract.Build(up, time.Now())
	if err != nil {
		// Build's errors are fixed categories; they never repeat file content.
		_, _ = fmt.Fprintf(stdout, "  FAIL the candidate does not build or is out of bounds: %v\nreview result: 1 failures, 0 warnings\n", err)
		return 1
	}
	cur, err := extract.Bundled()
	if err != nil {
		cur = nil
	}
	rv := extract.ReviewSnapshot(r, cur)
	rv.Write(stdout)
	if len(rv.Failures) > 0 {
		_, _ = fmt.Fprintln(stderr, "gen-refdata: the candidate failed the review; nothing was written")
		return 1
	}
	if *check != "" {
		return 0
	}
	gz, err := r.Marshal()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "gen-refdata: %v\n", err)
		return 1
	}
	// The image loads the snapshot through Unmarshal and its size limit; a
	// snapshot it could not load must never be written.
	if back, err := extract.Unmarshal(gz); err != nil {
		_, _ = fmt.Fprintf(stderr, "gen-refdata: the snapshot would not load in the image (%v); nothing was written\n", err)
		return 1
	} else if err := back.Validate(); err != nil {
		_, _ = fmt.Fprintf(stderr, "gen-refdata: the reloaded snapshot is invalid (%v); nothing was written\n", err)
		return 1
	}
	if err := writeAtomic(*out, gz); err != nil {
		_, _ = fmt.Fprintf(stderr, "gen-refdata: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "wrote %s: %d bytes gzip; techniques=%d actors=%d psl_rules=%d label=%s sha256=%s\n",
		*out, len(gz), len(r.Techniques), len(r.Actors), r.Counts()["psl_rules"], r.Label, extract.Digest(gz))
	for _, s := range r.Sources {
		_, _ = fmt.Fprintf(stdout, "  %s | %s | %s | %s\n", s.Name, s.URL, s.Version, s.License)
	}
	if len(rv.Warnings) > 0 {
		_, _ = fmt.Fprintf(stdout, "%d warnings: review them before merging; update data/NOTICE.txt if a source version changed\n", len(rv.Warnings))
	}
	return 0
}

func fetch(url, dir string) ([]byte, error) {
	if dir != "" {
		return os.ReadFile(filepath.Join(dir, path.Base(url))) // #nosec G304 -- developer-supplied directory
	}
	client := &http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Get(url) // #nosec G107 -- fixed upstream URLs, developer tool
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

// writeAtomic writes data to a temporary file beside path and renames it into
// place, so a failed or interrupted write never leaves a partial snapshot.
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".refdata-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil { // #nosec G302 -- a public data file
		return err
	}
	return os.Rename(name, path)
}
