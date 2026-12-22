//go:build e2e

package extract

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// runHostile is the time-bound harness of the extraction end-to-end suite. It
// builds hostile input and hostile reference data in memory, runs Extract and
// prints the time Extract itself took (not the time to schedule or store an
// item). Compiled only with the e2e build tag.
//
//	extract-hostile alias-bucket   thousands of names that start with one word,
//	                               and a text that repeats that word
//	extract-hostile url-parens     a URL followed by 250,000 closing parentheses
//
// Output is key=value lines the suite reads. Each mode ends with "within=1" when
// extraction stayed inside its bound, "within=0" when not.
func runHostile(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: extract-hostile alias-bucket|url-parens")
		return 2
	}
	switch args[0] {
	case "alias-bucket":
		return hostileAliasBucket(stdout, stderr)
	case "url-parens":
		return hostileURLParens(stdout, stderr)
	}
	_, _ = fmt.Fprintln(stderr, "unknown mode")
	return 2
}

// hostileRef is the bundled data plus nActors actors with nAliases names each,
// every name starting with the same word and continuing differently.
func hostileRef(nActors, nAliases int) (*RefData, error) {
	b, err := Bundled()
	if err != nil {
		return nil, err
	}
	r := &RefData{Format: refFormat, Label: "hostile", Techniques: b.Techniques, PSL: b.PSL}
	r.Actors = append(r.Actors, b.Actors...)
	for i := 0; i < nActors; i++ {
		a := ActorRef{Name: "Hostile Actor " + strconv.Itoa(i), Kind: "group"}
		for j := 0; j < nAliases; j++ {
			a.Aliases = append(a.Aliases, "zzword q"+strconv.Itoa(i)+"x"+strconv.Itoa(j))
		}
		r.Actors = append(r.Actors, a)
	}
	return r, nil
}

func hostileAliasBucket(stdout, stderr io.Writer) int {
	const nActors, nAliases = 2000, 90 // 180,000 names that all start with "zzword"
	r, err := hostileRef(nActors, nAliases)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "no snapshot")
		return 1
	}
	// 1. Validation: does the dataset get in at all?
	verdict := "accepted"
	if err := r.Validate(); err != nil {
		verdict = "refused: " + err.Error()
	}
	_, _ = fmt.Fprintf(stdout, "validate=%s\n", verdict)

	// 2. The matcher, on a copy that is prepared without validation (what a
	// dataset that slipped past every check would meet).
	r, _ = hostileRef(nActors, nAliases)
	t0 := time.Now()
	if _, err := r.prepare(); err != nil {
		_, _ = fmt.Fprintln(stderr, "prepare failed")
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "prepare_ms=%d\n", time.Since(t0).Milliseconds())
	html := "<p>" + strings.Repeat("zzword ", 40000) + "</p>"
	t0 = time.Now()
	res, err := Extract(Input{Title: "t", HTML: html}, r, Options{})
	took := time.Since(t0)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "extract failed")
		return 1
	}
	return report(stdout, took, Budget+500*time.Millisecond, res)
}

func hostileURLParens(stdout, stderr io.Writer) int {
	b, err := Bundled()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "no snapshot")
		return 1
	}
	html := "<p>see http://hostile-host.org/a" + strings.Repeat(")", 250000) + "</p>"
	t0 := time.Now()
	res, err := Extract(Input{Title: "t", HTML: html}, b, Options{})
	took := time.Since(t0)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "extract failed")
		return 1
	}
	return report(stdout, took, urlBound, res)
}

// urlBound is how long the parenthesis case may take. Linear trimming does it in
// a few milliseconds; the quadratic version took over a second on a fast machine.
const urlBound = 400 * time.Millisecond

func report(stdout io.Writer, took, bound time.Duration, res Result) int {
	within := 0
	if took <= bound {
		within = 1
	}
	_, _ = fmt.Fprintf(stdout, "extract_ms=%d\nbound_ms=%d\ntruncated=%t\niocs=%d\nwithin=%d\n",
		took.Milliseconds(), bound.Milliseconds(), res.Truncated, len(res.IOCs), within)
	return 0
}
