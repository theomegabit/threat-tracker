package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Hash returns the lowercase hex SHA-256 of data.
func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ErrConflict is returned by Writer.Save when the file on disk no longer
// matches baseHash, i.e. it changed since the caller loaded it.
var ErrConflict = errors.New("config: file changed on disk since it was loaded")

// MaintenanceError reports that Save committed the new configuration but a
// follow-up step (pruning old history files) failed. The save itself stands:
// Save returns the new hash together with this error, and a caller that sees it
// must treat the configuration as written (see Committed).
type MaintenanceError struct {
	Err error
}

// Error describes the failed maintenance step.
func (e *MaintenanceError) Error() string {
	return "config: saved, but history maintenance failed: " + e.Err.Error()
}

// Unwrap returns the underlying error.
func (e *MaintenanceError) Unwrap() error { return e.Err }

// DurabilityError reports that Save replaced the configuration file but could
// not confirm the replacement reached the disk (the directory could not be
// opened or synced). The new file is in place, so the save is committed, but a
// crash or power loss may bring the old file back: a caller that depends on the
// new file surviving (a key rotation) must not discard what it would need to
// recover from either outcome.
type DurabilityError struct {
	Err error
}

// Error describes the failed step.
func (e *DurabilityError) Error() string {
	return "config: saved, but the change could not be confirmed on disk: " + e.Err.Error()
}

// Unwrap returns the underlying error.
func (e *DurabilityError) Unwrap() error { return e.Err }

// NotDurable reports whether err says a committed save is not known to be on disk.
func NotDurable(err error) bool {
	var d *DurabilityError
	return errors.As(err, &d)
}

// Committed reports whether a Save that returned err had already replaced the
// configuration file: true for nil, for a *MaintenanceError and for a
// *DurabilityError, false for every failure that left the file untouched.
func Committed(err error) bool {
	var maintenance *MaintenanceError
	return err == nil || errors.As(err, &maintenance) || NotDurable(err)
}

// InvalidError reports that a configuration failed to parse or validate.
// Error never includes secret values: the messages it joins are produced by
// Validate (which redacts secret fields) and by the YAML parser (which does
// not echo secret references).
type InvalidError struct {
	Issues []Issue
}

// Error returns the joined issue messages. It never includes secret values.
func (e InvalidError) Error() string {
	if len(e.Issues) == 0 {
		return "config: invalid configuration"
	}
	for _, issue := range e.Issues {
		if issue.Severity != "error" {
			continue
		}
		location := issue.Path
		if issue.Line > 0 {
			location += ":" + strconv.Itoa(issue.Line)
		}
		if location == "" {
			return "config: invalid configuration: " + issue.Message
		}
		return "config: invalid configuration: " + location + ": " + issue.Message
	}
	return "config: invalid configuration"
}

// Origin records where a configuration change came from. It is written to the
// config_versions audit table in a later round (see Writer.Save and
// Watcher.OnChange).
type Origin string

const (
	// OriginUI is a change made through the UI (via Writer.Save).
	OriginUI Origin = "ui"
	// OriginDisk is a change detected on disk by the watcher.
	OriginDisk Origin = "disk"
)

// Writer saves a validated configuration back to its file atomically and keeps
// a bounded history of previous versions. It is safe for concurrent use.
//
// Zero-value fields default as follows: HistoryDir to <directory of Path>/
// .history, Keep to 10, and Now to time.Now.
type Writer struct {
	// Path is the configuration file to read and write.
	Path string
	// HistoryDir is where previous versions are kept. Empty means the
	// .history directory next to Path.
	HistoryDir string
	// Keep is the number of history files to retain. Zero means 10.
	Keep int
	// Now returns the timestamp used to name history files. Nil means
	// time.Now.
	Now func() time.Time
	// OnSaving runs immediately before the atomic rename. Wire it to
	// Watcher.Expect so the watcher can identify the change as UI-originated.
	OnSaving func(newHash string, origin Origin)
	// OnSaved runs after a successful rename and after the per-path lock has
	// been released. Kept for compatibility with existing callers.
	OnSaved func(newHash string, origin Origin)
}

var writerLocks sync.Map // map[clean absolute path]*sync.Mutex

func writerLock(path string) (*sync.Mutex, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	key := filepath.Clean(abs)
	lock, _ := writerLocks.LoadOrStore(key, &sync.Mutex{})
	return lock.(*sync.Mutex), nil
}

// Save validates newRaw and, if it is valid, writes it to w.Path atomically.
// baseHash must equal Hash of the file as the caller last loaded it; if it
// does not, Save returns ErrConflict and changes nothing. A previous version
// of the file is copied into the history directory before the new one is
// written. It returns the hash of the new file contents. Once the new file is in
// place the save is committed: a later pruning failure comes back as a
// *MaintenanceError alongside the new hash, never as a failed save.
func (w *Writer) Save(newRaw []byte, baseHash string) (string, error) {
	lock, err := writerLock(w.Path)
	if err != nil {
		return "", err
	}
	lock.Lock()
	locked := true
	defer func() {
		if locked {
			lock.Unlock()
		}
	}()

	current, err := os.ReadFile(w.Path)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if Hash(current) != baseHash {
		return "", ErrConflict
	}

	cfg, issues := CheckRaw(newRaw)
	if cfg == nil || HasErrors(issues) {
		return "", &InvalidError{Issues: issues}
	}
	newHash := Hash(newRaw)
	if w.OnSaving != nil {
		// A failed write leaves this expectation until its 30-second expiry;
		// it only matters if identical bytes appear on disk during that window.
		w.OnSaving(newHash, OriginUI)
	}

	var historyPath string
	var durability error
	if err := w.atomicWrite(newRaw, func() error {
		if exists {
			var archiveErr error
			if historyPath, archiveErr = w.archive(current); archiveErr != nil {
				return archiveErr
			}
		}
		// Another process (the CLI beside the web server, say) may have saved
		// since the check above, and the in-process lock cannot see it: look once
		// more as late as possible, so a lost update needs a change inside the
		// few microseconds between this read and the rename.
		if latest, readErr := os.ReadFile(w.Path); (readErr != nil && exists) || Hash(latest) != baseHash {
			return ErrConflict
		}
		return nil
	}); err != nil {
		if !NotDurable(err) {
			if historyPath != "" {
				_ = os.Remove(historyPath)
			}
			return "", err
		}
		// The file was replaced; only the directory sync failed. Carry on as a
		// committed save and report it once the rest is done.
		durability = err
	}
	var pruneErr error
	if historyPath != "" {
		pruneErr = w.prune(filepath.Dir(historyPath))
	}
	lock.Unlock()
	locked = false
	if w.OnSaved != nil {
		w.OnSaved(newHash, OriginUI)
	}
	var maintenance error
	if pruneErr != nil {
		maintenance = &MaintenanceError{Err: pruneErr}
	}
	return newHash, errors.Join(durability, maintenance)
}

// historyDir resolves the history directory, applying the default.
func (w *Writer) historyDir() string {
	if w.HistoryDir != "" {
		return w.HistoryDir
	}
	return filepath.Join(filepath.Dir(w.Path), ".history")
}

// keep resolves the number of history files to retain, applying the default.
func (w *Writer) keep() int {
	if w.Keep > 0 {
		return w.Keep
	}
	return 10
}

// now resolves the timestamp source, applying the default.
func (w *Writer) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// archive copies current into the history directory as
// threattracker.<UTC timestamp>.yaml (mode 0600) and prunes it to the newest
// Keep files. The timestamp is bumped by a nanosecond on collision so two
// saves in the same instant never overwrite each other.
func (w *Writer) archive(current []byte) (string, error) {
	dir := w.historyDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}

	ts := w.now().UTC()
	for {
		name := "threattracker." + ts.Format("20060102T150405.000000000Z07:00") + ".yaml"
		path := filepath.Join(dir, name)
		// #nosec G304 -- path is built from Writer.HistoryDir and a timestamp,
		// never from untrusted input.
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			if _, werr := f.Write(current); werr != nil {
				_ = f.Close()
				_ = os.Remove(path)
				return "", werr
			}
			if serr := f.Sync(); serr != nil {
				_ = f.Close()
				_ = os.Remove(path)
				return "", serr
			}
			if cerr := f.Close(); cerr != nil {
				_ = os.Remove(path)
				return "", cerr
			}
			return path, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
		ts = ts.Add(time.Nanosecond)
	}

}

// prune removes the oldest history files so at most Keep remain. The
// timestamp format sorts lexicographically, so sorting names sorts newest
// last.
func (w *Writer) prune(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	const prefix = "threattracker."
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if strings.HasPrefix(n, prefix) && strings.HasSuffix(n, ".yaml") {
			names = append(names, n)
		}
	}
	keep := w.keep()
	if len(names) <= keep {
		return nil
	}
	sort.Strings(names)
	for _, n := range names[:len(names)-keep] {
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			return err
		}
	}
	return nil
}

// atomicWrite writes data to a temp file in the same directory as w.Path,
// fsyncs it, gives it the existing file's mode (0600 if the file is new), then
// renames it over w.Path and fsyncs the directory.
func (w *Writer) atomicWrite(data []byte, beforeRename func() error) error {
	dir := filepath.Dir(w.Path)
	tmp, err := os.CreateTemp(dir, ".threattracker-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}()

	mode := os.FileMode(0o600)
	if fi, err := os.Stat(w.Path); err == nil {
		mode = fi.Mode().Perm()
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if beforeRename != nil {
		if err := beforeRename(); err != nil {
			return err
		}
	}
	if err := os.Rename(name, w.Path); err != nil {
		return err
	}
	// The rename is done: from here a failure is a durability problem, not a
	// failed save. It is returned as such so the caller can tell.
	if err := syncConfigDir(dir); err != nil {
		return &DurabilityError{Err: err}
	}
	return nil
}

// SyncFile makes the configuration file at path, and the directory entry that
// names it, durable. It is for a caller that must know the config on disk is the
// one it is about to act on (a key rotation settling after an interrupted save)
// without saving anything. It uses the same directory sync as Save.
func SyncFile(path string) error {
	// #nosec G304 G703 -- the operator's config file, opened only to fsync it
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return syncConfigDir(filepath.Dir(path))
}

// syncConfigDir makes the rename durable.
func syncConfigDir(dir string) error {
	if err := injectedDirSyncFailure(); err != nil {
		return err
	}
	// #nosec G304 -- dir is the config file's own directory, opened only to
	// fsync the rename.
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// step is one navigation step of a config path: either a mapping key or a
// sequence index.
type step struct {
	isIndex bool
	key     string
	index   int
}

// parsePath turns a dotted/indexed path such as "retention.items",
// "sources[2].enabled" or "dashboards[0].widgets[1].x" into a flat list of
// mapping-key and sequence-index steps.
func parsePath(path string) ([]step, error) {
	if path == "" {
		return nil, errors.New("config: empty path")
	}
	parts := strings.Split(path, ".")
	steps := make([]step, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil, fmt.Errorf("config: invalid path %q: empty segment", path)
		}
		if i := strings.IndexByte(p, '['); i >= 0 {
			if i == 0 || !strings.HasSuffix(p, "]") {
				return nil, fmt.Errorf("config: invalid path segment %q", p)
			}
			n, err := strconv.Atoi(p[i+1 : len(p)-1])
			if err != nil || n < 0 {
				return nil, fmt.Errorf("config: invalid index in path segment %q", p)
			}
			steps = append(steps, step{key: p[:i]}, step{isIndex: true, index: n})
		} else {
			steps = append(steps, step{key: p})
		}
	}
	return steps, nil
}

// SetValueCreating is SetValue for a string value that also works when a parent
// mapping is absent: it adds the shortest missing branch as one nested value, so
// "secrets.provider" works on a file that has no secrets: block yet.
func SetValueCreating(raw []byte, key, value string) ([]byte, error) {
	edited, err := SetValue(raw, key, value)
	if err == nil {
		return edited, nil
	}
	parts := strings.Split(key, ".")
	for cut := len(parts) - 1; cut >= 1; cut-- {
		var nested any = value
		for i := len(parts) - 1; i >= cut; i-- {
			nested = map[string]any{parts[i]: nested}
		}
		if edited, retry := SetValue(raw, strings.Join(parts[:cut], "."), nested); retry == nil {
			return edited, nil
		}
	}
	return nil, err
}

// SetValue edits raw at path, preserving original bytes for single-line
// scalar changes and supported flat flow values. Unsupported structures use
// yaml.v3 re-encoding, which can normalize comments and blank lines because
// yaml.v3 cannot represent all presentation details in its node tree.
func SetValue(raw []byte, path string, value any) ([]byte, error) {
	steps, err := parsePath(path)
	if err != nil {
		return nil, err
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, errors.New("config: empty YAML document")
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode && root.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("config: root must be a mapping, got %s", root.ShortTag())
	}

	nv, err := valueNode(value)
	if err != nil {
		return nil, err
	}
	if !steps[len(steps)-1].isIndex {
		if out, ok := editRawValue(raw, &doc, root, steps, nv); ok {
			return out, nil
		}
	}
	if out, handled, err := insertRawFinalKey(raw, root, steps, nv); handled {
		return out, err
	}
	return setValueReencoded(doc, root, steps, nv, path)
}

// editRawScalar locates and replaces a single-line scalar token using yaml.v3
// node positions, which count runes rather than bytes. ok is false when this
// shape cannot be safely edited without re-encoding.
func editRawValue(raw []byte, doc, root *yaml.Node, steps []step, nv *yaml.Node) ([]byte, bool) {
	cur := root
	for _, st := range steps {
		if st.isIndex {
			if cur.Kind != yaml.SequenceNode || st.index < 0 || st.index >= len(cur.Content) {
				return nil, false
			}
			cur = cur.Content[st.index]
			continue
		}
		if cur.Kind != yaml.MappingNode {
			return nil, false
		}
		idx := findKeyIndex(cur, st.key)
		if idx < 0 {
			return nil, false
		}
		cur = cur.Content[idx+1]
	}
	if hasAnchorHazard(doc, cur) {
		return nil, false
	}
	if cur.Kind == yaml.MappingNode || cur.Kind == yaml.SequenceNode {
		if cur.Style&yaml.FlowStyle == 0 || (nv.Kind != yaml.MappingNode && nv.Kind != yaml.SequenceNode) {
			return nil, false
		}
		start, end, ok := flowExtent(raw, cur)
		if !ok {
			return nil, false
		}
		replacement, ok := renderFlatFlow(nv)
		if !ok {
			return nil, false
		}
		return splice(raw, start, end, replacement), true
	}
	if nv.Kind != yaml.ScalarNode || strings.ContainsAny(nv.Value, "\r\n") {
		return nil, false
	}
	if cur.Kind != yaml.ScalarNode || cur.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return nil, false
	}
	// yaml.Node columns count runes, so lineOffset converts to a byte index.
	start, ok := lineOffset(raw, cur.Line, cur.Column)
	if !ok {
		return nil, false
	}
	lineEnd := lineContentEnd(raw, start)
	if start >= lineEnd {
		return nil, false
	}
	end, _, ok := scalarToken(raw[start:lineEnd], cur)
	if !ok || end <= 0 {
		return nil, false
	}
	newToken, ok := renderScalar(nv, cur.Style)
	if !ok {
		return nil, false
	}
	newEnd := start + end
	comment := -1
	for p := newEnd; p < lineEnd; p++ {
		if raw[p] == '#' {
			comment = p
			break
		}
		if raw[p] != ' ' && raw[p] != '\t' {
			break
		}
	}
	if comment >= 0 && cur.LineComment != "" {
		want := comment - start
		spaces := want - len(newToken)
		if spaces < 1 {
			spaces = 1
		}
		return splice(raw, start, comment, append(append([]byte(nil), newToken...), bytes.Repeat([]byte{' '}, spaces)...)), true
	}
	return splice(raw, start, newEnd, newToken), true
}

// hasAnchorHazard prevents a raw splice from invalidating YAML aliases. A
// replacement of an anchored node is re-encoded with its anchor carried over;
// alias nodes and nodes targeted by aliases also use the document fallback.
func hasAnchorHazard(doc, target *yaml.Node) bool {
	if target.Anchor != "" || target.Kind == yaml.AliasNode {
		return true
	}
	var visit func(*yaml.Node) bool
	visit = func(n *yaml.Node) bool {
		if n.Kind == yaml.AliasNode && n.Alias == target {
			return true
		}
		for _, child := range n.Content {
			if visit(child) {
				return true
			}
		}
		return false
	}
	return visit(doc)
}

// flowExtent finds a single-line flow collection's byte extent, respecting
// quoted strings and nested flow collections.
func flowExtent(raw []byte, node *yaml.Node) (int, int, bool) {
	start, ok := lineOffset(raw, node.Line, node.Column)
	if !ok || start >= lineContentEnd(raw, start) {
		return 0, 0, false
	}
	lineEnd := lineContentEnd(raw, start)
	open, closing := byte('{'), byte('}')
	if node.Kind == yaml.SequenceNode {
		open, closing = '[', ']'
	}
	if raw[start] != open {
		return 0, 0, false
	}
	depth := 0
	var quote byte
	escaped := false
	for i := start; i < lineEnd; i++ {
		c := raw[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && !escaped {
				escaped = true
				continue
			}
			if c == quote && !escaped {
				quote = 0
			}
			escaped = false
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		switch c {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				if c != closing {
					return 0, 0, false
				}
				return start, i + 1, true
			}
		}
	}
	return 0, 0, false
}

// renderFlatFlow returns a compact flow representation for mappings and
// sequences whose direct children are scalars. Nested non-flat values fall
// back to yaml.v3 document encoding.
func renderFlatFlow(node *yaml.Node) ([]byte, bool) {
	if node.Kind != yaml.MappingNode && node.Kind != yaml.SequenceNode {
		return nil, false
	}
	parts := make([][]byte, 0, len(node.Content))
	if node.Kind == yaml.MappingNode {
		if len(node.Content)%2 != 0 {
			return nil, false
		}
		for i := 0; i < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			if key.Kind != yaml.ScalarNode || value.Kind != yaml.ScalarNode {
				return nil, false
			}
			k, ok := renderFlowScalar(key)
			if !ok {
				return nil, false
			}
			v, ok := renderFlowScalar(value)
			if !ok {
				return nil, false
			}
			parts = append(parts, append(append(k, []byte(": ")...), v...))
		}
	} else {
		for _, value := range node.Content {
			if value.Kind != yaml.ScalarNode {
				return nil, false
			}
			v, ok := renderFlowScalar(value)
			if !ok {
				return nil, false
			}
			parts = append(parts, v)
		}
	}
	open, closing := []byte{'{'}, []byte{'}'}
	if node.Kind == yaml.SequenceNode {
		open, closing = []byte{'['}, []byte{']'}
	}
	out := append([]byte(nil), open...)
	for i, part := range parts {
		if i > 0 {
			out = append(out, []byte(", ")...)
		}
		out = append(out, part...)
	}
	return append(out, closing...), true
}

// renderFlowScalar asks yaml.v3 to render the scalar in flow context so commas,
// brackets, and other flow delimiters receive quoting when needed.
func renderFlowScalar(node *yaml.Node) ([]byte, bool) {
	if node.Kind != yaml.ScalarNode {
		return nil, false
	}
	copyNode := *node
	sequence := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle, Content: []*yaml.Node{&copyNode}}
	b, err := yaml.Marshal(sequence)
	if err != nil {
		return nil, false
	}
	b = bytes.TrimSpace(b)
	if len(b) < 2 || b[0] != '[' || b[len(b)-1] != ']' {
		return nil, false
	}
	return append([]byte(nil), b[1:len(b)-1]...), true
}

func scalarToken(line []byte, node *yaml.Node) (int, string, bool) {
	if node.Style&yaml.SingleQuotedStyle != 0 || node.Style&yaml.DoubleQuotedStyle != 0 {
		quote := byte('\'')
		if node.Style&yaml.DoubleQuotedStyle != 0 {
			quote = '"'
		}
		if line[0] != quote {
			return 0, "", false
		}
		for i := 1; i < len(line); i++ {
			if line[i] != quote {
				continue
			}
			if quote == '\'' && i+1 < len(line) && line[i+1] == '\'' {
				i++
				continue
			}
			if quote == '"' && i > 0 && line[i-1] == '\\' {
				// Count consecutive escapes; an even number leaves this quote open.
				escapes := 0
				for j := i - 1; j >= 0 && line[j] == '\\'; j-- {
					escapes++
				}
				if escapes%2 == 1 {
					continue
				}
			}
			var parsed yaml.Node
			if err := yaml.Unmarshal(line[:i+1], &parsed); err != nil || len(parsed.Content) == 0 || parsed.Content[0].Value != node.Value {
				return 0, "", false
			}
			return i + 1, string(line[:i+1]), true
		}
		return 0, "", false
	}
	end := len(node.Value)
	if end == 0 || end > len(line) || string(line[:end]) != node.Value || !plainScalarSuffix(line[end:]) {
		return 0, "", false
	}
	return end, string(line[:end]), true
}

func plainScalarSuffix(suffix []byte) bool {
	for len(suffix) > 0 && (suffix[0] == ' ' || suffix[0] == '\t') {
		suffix = suffix[1:]
	}
	if len(suffix) == 0 || bytes.HasPrefix(suffix, []byte("#")) || bytes.HasPrefix(suffix, []byte(",")) || bytes.HasPrefix(suffix, []byte("]")) || bytes.HasPrefix(suffix, []byte("}")) {
		return true
	}
	return false
}

func renderScalar(node *yaml.Node, oldStyle yaml.Style) ([]byte, bool) {
	copyNode := *node
	if oldStyle&yaml.SingleQuotedStyle != 0 {
		copyNode.Style = yaml.SingleQuotedStyle
	} else if oldStyle&yaml.DoubleQuotedStyle != 0 {
		copyNode.Style = yaml.DoubleQuotedStyle
	}
	b, err := yaml.Marshal(&copyNode)
	if err != nil {
		return nil, false
	}
	return bytes.TrimSuffix(b, []byte{'\n'}), true
}

func lineOffset(raw []byte, line, column int) (int, bool) {
	if line < 1 || column < 1 {
		return 0, false
	}
	start := 0
	for n := 1; n < line; n++ {
		i := bytes.IndexByte(raw[start:], '\n')
		if i < 0 {
			return 0, false
		}
		start += i + 1
	}
	remaining := raw[start:lineContentEnd(raw, start)]
	for col := 1; col < column; col++ {
		if len(remaining) == 0 {
			return 0, false
		}
		_, size := utf8.DecodeRune(remaining)
		remaining = remaining[size:]
		start += size
	}
	return start, true
}

func lineContentEnd(raw []byte, start int) int {
	if i := bytes.IndexByte(raw[start:], '\n'); i >= 0 {
		end := start + i
		if end > start && raw[end-1] == '\r' {
			end--
		}
		return end
	}
	return len(raw)
}

func splice(raw []byte, start, end int, replacement []byte) []byte {
	out := make([]byte, 0, len(raw)-(end-start)+len(replacement))
	out = append(out, raw[:start]...)
	out = append(out, replacement...)
	out = append(out, raw[end:]...)
	return out
}

func insertRawFinalKey(raw []byte, root *yaml.Node, steps []step, nv *yaml.Node) ([]byte, bool, error) {
	if len(steps) == 0 || steps[len(steps)-1].isIndex || (nv.Kind == yaml.ScalarNode && strings.ContainsAny(nv.Value, "\r\n")) {
		return nil, false, nil
	}
	cur := root
	for i, st := range steps {
		if st.isIndex {
			if cur.Kind != yaml.SequenceNode || st.index >= len(cur.Content) {
				return nil, false, nil
			}
			cur = cur.Content[st.index]
			continue
		}
		if cur.Kind != yaml.MappingNode {
			return nil, false, nil
		}
		idx := findKeyIndex(cur, st.key)
		if idx < 0 {
			if i != len(steps)-1 || len(cur.Content) == 0 {
				if cur.Kind == yaml.MappingNode && cur.Style&yaml.FlowStyle != 0 && i == len(steps)-1 {
					return insertRawFlowKey(raw, cur, st.key, nv)
				}
				return nil, false, nil
			}
			if cur.Style&yaml.FlowStyle != 0 {
				return insertRawFlowKey(raw, cur, st.key, nv)
			}
			indent := cur.Content[0].Column - 1
			lastLine := maxNodeLine(cur)
			insert, ok := offsetAfterLine(raw, lastLine)
			if !ok {
				return nil, true, fmt.Errorf("config: cannot locate end of mapping for %q", st.key)
			}
			key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: st.key}
			keyText, ok := renderScalar(key, 0)
			if !ok {
				return nil, true, fmt.Errorf("config: cannot render key %q", st.key)
			}
			valueText, ok := renderScalar(nv, 0)
			if nv.Kind == yaml.MappingNode || nv.Kind == yaml.SequenceNode {
				valueText, ok = renderFlatFlow(nv)
			}
			if !ok {
				return nil, true, fmt.Errorf("config: cannot render value for %q", st.key)
			}
			newline := []byte("\n")
			if bytes.Contains(raw, []byte("\r\n")) {
				newline = []byte("\r\n")
			}
			line := append(bytes.Repeat([]byte{' '}, indent), keyText...)
			line = append(line, []byte(": ")...)
			line = append(line, valueText...)
			addition := append(line, newline...)
			if insert == len(raw) && len(raw) > 0 && raw[len(raw)-1] != '\n' {
				addition = append([]byte("\n"), addition...)
			}
			return splice(raw, insert, insert, addition), true, nil
		}
		cur = cur.Content[idx+1]
	}
	return nil, false, nil
}

func insertRawFlowKey(raw []byte, mapping *yaml.Node, key string, nv *yaml.Node) ([]byte, bool, error) {
	if mapping.Kind != yaml.MappingNode {
		return nil, false, nil
	}
	start, end, ok := flowExtent(raw, mapping)
	if !ok {
		return nil, false, nil
	}
	keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	keyText, ok := renderFlowScalar(keyNode)
	if !ok {
		return nil, true, fmt.Errorf("config: cannot render key %q", key)
	}
	valueText, ok := renderFlowScalar(nv)
	if nv.Kind == yaml.MappingNode || nv.Kind == yaml.SequenceNode {
		valueText, ok = renderFlatFlow(nv)
	}
	if !ok {
		return nil, false, nil
	}
	addition := append(append(append([]byte(nil), keyText...), []byte(": ")...), valueText...)
	if len(mapping.Content) != 0 {
		prefix := []byte(", ")
		if bytes.HasSuffix(bytes.TrimSpace(raw[start+1:end-1]), []byte(",")) {
			prefix = []byte(" ")
		}
		addition = append(prefix, addition...)
	}
	return splice(raw, end-1, end-1, addition), true, nil
}

func maxNodeLine(n *yaml.Node) int {
	maxLine := n.Line
	for _, child := range n.Content {
		if childLine := maxNodeLine(child); childLine > maxLine {
			maxLine = childLine
		}
	}
	return maxLine
}

func offsetAfterLine(raw []byte, line int) (int, bool) {
	start, ok := lineOffset(raw, line, 1)
	if !ok {
		return 0, false
	}
	if i := bytes.IndexByte(raw[start:], '\n'); i >= 0 {
		return start + i + 1, true
	}
	return len(raw), true
}

func setValueReencoded(doc yaml.Node, root *yaml.Node, steps []step, nv *yaml.Node, path string) ([]byte, error) {

	cur := root
	for i, st := range steps {
		last := i == len(steps)-1
		if st.isIndex {
			if cur.Kind != yaml.SequenceNode {
				return nil, fmt.Errorf("config: path %q: not a sequence at step %d", path, i)
			}
			if st.index < 0 || st.index >= len(cur.Content) {
				return nil, fmt.Errorf("config: path %q: index %d out of range (length %d)", path, st.index, len(cur.Content))
			}
			if last {
				copyComments(nv, cur.Content[st.index])
				nv.Anchor = cur.Content[st.index].Anchor
				cur.Content[st.index] = nv
				break
			}
			cur = cur.Content[st.index]
			continue
		}
		if cur.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("config: path %q: not a mapping at step %d", path, i)
		}
		idx := findKeyIndex(cur, st.key)
		if idx < 0 {
			if last {
				key := &yaml.Node{Kind: yaml.ScalarNode, Value: st.key, Tag: "!!str"}
				cur.Content = append(cur.Content, key, nv)
				break
			}
			return nil, fmt.Errorf("config: path %q: missing intermediate key %q", path, st.key)
		}
		if last {
			copyComments(nv, cur.Content[idx+1])
			nv.Anchor = cur.Content[idx+1].Anchor
			cur.Content[idx+1] = nv
			break
		}
		cur = cur.Content[idx+1]
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(detectIndent(root))
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// findKeyIndex returns the index in a mapping's Content of the key node named
// key, or -1.
func findKeyIndex(m *yaml.Node, key string) int {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return i
		}
	}
	return -1
}

// valueNode encodes value as a yaml.Node so it can be grafted into the
// document tree.
func valueNode(value any) (*yaml.Node, error) {
	b, err := yaml.Marshal(value)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}, nil
	}
	return doc.Content[0], nil
}

// copyComments carries a replaced node's comments (including any inline
// comment) onto the new node so they survive the edit.
func copyComments(dst, src *yaml.Node) {
	dst.HeadComment = src.HeadComment
	dst.LineComment = src.LineComment
	dst.FootComment = src.FootComment
}

// detectIndent returns the indentation of the first nested mapping, relative
// to the top-level keys, falling back to yaml.v3's default of 4 spaces.
func detectIndent(root *yaml.Node) int {
	if root == nil || root.Kind != yaml.MappingNode || len(root.Content) < 2 {
		return 4
	}
	base := root.Content[0].Column
	for i := 1; i < len(root.Content); i += 2 {
		v := root.Content[i]
		if v.Kind == yaml.MappingNode && len(v.Content) > 0 {
			if ind := v.Content[0].Column - base; ind >= 1 {
				return ind
			}
		}
	}
	return 4
}

// Debouncer coalesces repeated Trigger calls into a single fn call after a
// quiet period of d. It is used with d=1s for layout writes so a burst of drag
// events produces one save.
type Debouncer struct {
	d  time.Duration
	fn func()

	mu      sync.Mutex
	timer   *time.Timer
	gen     uint64
	stopped bool
}

// NewDebouncer returns a Debouncer that runs fn once d after the most recent
// Trigger.
func NewDebouncer(d time.Duration, fn func()) *Debouncer {
	return &Debouncer{d: d, fn: fn}
}

// Trigger schedules fn to run after d, resetting any pending run. It is a
// no-op after Stop.
func (b *Debouncer) Trigger() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped {
		return
	}
	b.gen++
	gen := b.gen
	if b.timer != nil {
		b.timer.Stop()
	}
	b.timer = time.AfterFunc(b.d, func() { b.fire(gen) })
}

// Flush runs fn immediately if a run is pending, cancelling the timer.
func (b *Debouncer) Flush() {
	b.mu.Lock()
	has := b.timer != nil
	if has {
		b.timer.Stop()
		b.timer = nil
		b.gen++ // invalidate any in-flight fire from the superseded timer
	}
	b.mu.Unlock()
	if has {
		b.fn()
	}
}

// Stop cancels any pending run and prevents future Triggers from scheduling
// one.
func (b *Debouncer) Stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopped = true
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
}

// fire runs fn once the timer elapses, unless a later Trigger or Stop already
// superseded it (a generation guard keeps a stale timer from firing twice).
func (b *Debouncer) fire(gen uint64) {
	b.mu.Lock()
	if b.stopped || gen != b.gen {
		b.mu.Unlock()
		return
	}
	b.timer = nil
	b.mu.Unlock()
	b.fn()
}
