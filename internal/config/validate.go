package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
	"gopkg.in/yaml.v3"

	"github.com/theomegabit/threat-tracker/internal/jsonpath"
)

// Issue is one validation problem: its YAML path, the line number when it is
// known (0 otherwise), its severity, and a message.
//
// Severity is "error" (the default) or "warning". A warning — for example
// binding to 0.0.0.0 — is shown to the user but does not make validation
// fail; HasErrors reports whether any error is present.
type Issue struct {
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// HasErrors reports whether issues contains at least one error. Warnings
// (Severity "warning") alone do not count; the zero value "" counts as an
// error, matching the default severity.
func HasErrors(issues []Issue) bool {
	for _, i := range issues {
		if i.Severity != "warning" {
			return true
		}
	}
	return false
}

// idPattern is the required shape of a source, integration, tab or widget id.
const idPattern = `^[a-z0-9][a-z0-9-]{0,62}$`

var idRe = regexp.MustCompile(idPattern)

var (
	schemaOnce     sync.Once
	errSchema      error
	compiledSchema *jsonschema.Schema
)

// Validate checks raw against the JSON Schema and the semantic rules and
// returns every problem found. c should be the result of Parse(raw). When raw
// cannot be parsed (for example it contains an unknown key), pass Default() so
// the schema pass still reports the problem.
func Validate(c *Config, raw []byte) []Issue {
	lines := lineMap(raw)

	// Semantic issues first so schema issues that repeat the same problem at
	// the same path can be dropped in favour of the clearer semantic message.
	sem := semanticIssues(c)
	covered := map[string]bool{}
	for _, i := range sem {
		covered[i.Path] = true
	}

	var issues []Issue
	issues = append(issues, schemaIssues(raw, c, covered)...)
	issues = append(issues, sem...)
	issues = append(issues, secretAliasIssues(c, raw)...)

	for i := range issues {
		// A config written before AWS Secrets Manager was removed still has this
		// block; say why it is refused instead of "additional property".
		if issues[i].Path == "secrets.aws_sm" {
			issues[i].Message = awsSMUnsupported
		}
		if issues[i].Severity == "" {
			issues[i].Severity = "error"
		}
		if issues[i].Line == 0 {
			issues[i].Line = issueLine(lines, issues[i].Path)
		}
	}

	return issues
}

// issueLine returns the line of path, or of the nearest existing parent when
// path itself has no line (for example a missing key such as sources[3].url
// that is absent from the file), or 0 when no ancestor matches either.
func issueLine(lines map[string]int, path string) int {
	for p := path; p != ""; p = parentPath(p) {
		if n := lines[p]; n != 0 {
			return n
		}
	}
	return 0
}

// parentPath drops the last segment of a YAML path: "sources[3].url" becomes
// "sources[3]", "sources[3]" becomes "sources", and a path with no parent
// becomes "".
func parentPath(p string) string {
	if strings.HasSuffix(p, "]") {
		if i := strings.LastIndexByte(p, '['); i >= 0 {
			return p[:i]
		}
	}
	if i := strings.LastIndexByte(p, '.'); i >= 0 {
		return p[:i]
	}
	return ""
}

// compiled returns the compiled config schema, building it once.
func compiled() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		b, err := Schema()
		if err != nil {
			errSchema = err
			return
		}
		var doc any
		if err := json.Unmarshal(b, &doc); err != nil {
			errSchema = err
			return
		}
		c := jsonschema.NewCompiler()
		if err := c.AddResource(SchemaID, doc); err != nil {
			errSchema = err
			return
		}
		compiledSchema, errSchema = c.Compile(SchemaID)
	})
	return compiledSchema, errSchema
}

// schemaIssues runs the JSON Schema against the raw document and flattens the
// result. covered lists paths already reported by the semantic pass; a schema
// issue at one of those paths is dropped so each problem is reported once.
func schemaIssues(raw []byte, c *Config, covered map[string]bool) []Issue {
	secretPaths := map[string]bool{}
	for _, ref := range Refs(c) {
		secretPaths[ref.Path] = true
	}

	sch, err := compiled()
	if err != nil {
		return []Issue{{Path: "", Message: err.Error()}}
	}

	var v any
	if err := yaml.Unmarshal(raw, &v); err != nil {
		return []Issue{{Path: "", Line: yamlErrorLine(err), Message: err.Error()}}
	}
	// An empty or comment-only file is the empty object, not null.
	if v == nil {
		v = map[string]any{}
	}

	err = sch.Validate(v)
	if err == nil {
		return nil
	}
	var verr *jsonschema.ValidationError
	if !errors.As(err, &verr) {
		return []Issue{{Path: "", Message: err.Error()}}
	}

	out := verr.BasicOutput()
	units := out.Errors
	if len(units) == 0 {
		units = []jsonschema.OutputUnit{*out}
	}
	var issues []Issue
	for _, u := range units {
		if u.Error == nil {
			continue
		}
		path := jsonPointerToPath(u.InstanceLocation)
		// additionalProperties is reported at the object, not the key, so
		// point the issue at the offending key for a useful path.
		if ap, ok := u.Error.Kind.(*kind.AdditionalProperties); ok && len(ap.Properties) == 1 {
			if path != "" {
				path += "."
			}
			path += ap.Properties[0]
		}
		if covered[path] {
			continue
		}
		issues = append(issues, Issue{
			Path:    path,
			Message: schemaMessage(u.Error, secretPaths[path]),
		})
	}
	return issues
}

// durationPattern is the JSON Schema pattern generated for Duration fields
// (Duration.JSONSchema), used to recognise a failed duration value.
const durationPattern = `^[0-9]+(s|m|h|d|w|y)$`

// durationMessage explains the accepted duration syntax.
const durationMessage = "must be a duration such as 15m, 6h or 7d (units s, m, h, d, w, y)"

// schemaMessage builds the message for one schema output error. A secret
// field gets a fixed message that never embeds the value, and a pattern
// failure says what the field expects (duration or id syntax, or the pattern
// itself) instead of leaking the offending value into the message.
func schemaMessage(e *jsonschema.OutputError, isSecret bool) string {
	if isSecret {
		return secretFieldMessage
	}
	if p, ok := e.Kind.(*kind.Pattern); ok {
		switch p.Want {
		case durationPattern:
			return durationMessage
		case idPattern:
			return fmt.Sprintf("id must match %s", idPattern)
		default:
			return fmt.Sprintf("value must match the pattern %s", p.Want)
		}
	}
	return e.String()
}

// jsonPointerToPath converts a JSON pointer like /sources/0/interval to the
// equivalent dotted path sources[0].interval.
func jsonPointerToPath(p string) string {
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")[1:]
	var sb strings.Builder
	for i, part := range parts {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		if isIndex(part) {
			sb.WriteString("[" + part + "]")
		} else {
			if i > 0 {
				sb.WriteByte('.')
			}
			sb.WriteString(part)
		}
	}
	return sb.String()
}

func isIndex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

var yamlLineRe = regexp.MustCompile(`line (\d+)`)

// yamlErrorLine extracts the line number from a yaml.v3 error such as
// "yaml: line 1: did not find expected ',' or ']'", or 0 when unknown.
func yamlErrorLine(err error) int {
	m := yamlLineRe.FindStringSubmatch(err.Error())
	if len(m) == 2 {
		if n, e := strconv.Atoi(m[1]); e == nil {
			return n
		}
	}
	return 0
}

// lineMap maps every YAML path to the line number of its value, so issues can
// point at the offending line.
func lineMap(raw []byte) map[string]int {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	m := map[string]int{}
	var walk func(n *yaml.Node, path string)
	walk = func(n *yaml.Node, path string) {
		switch n.Kind {
		case yaml.DocumentNode:
			if len(n.Content) > 0 {
				walk(n.Content[0], path)
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				child := k.Value
				if path != "" {
					child = path + "." + k.Value
				}
				m[child] = v.Line
				walk(v, child)
			}
		case yaml.SequenceNode:
			for i, item := range n.Content {
				child := fmt.Sprintf("%s[%d]", path, i)
				m[child] = item.Line
				walk(item, child)
			}
		}
	}
	walk(&doc, "")
	return m
}

// semanticIssues runs the rules that the JSON Schema cannot express.
func semanticIssues(c *Config) []Issue {
	var issues []Issue

	if c.Version != currentVersion {
		issues = append(issues, Issue{
			Path:    "version",
			Message: fmt.Sprintf("version must be %d, got %d", currentVersion, c.Version),
		})
	}

	if c.Server.Port < 1 || c.Server.Port > 65535 {
		issues = append(issues, Issue{
			Path:    "server.port",
			Message: fmt.Sprintf("port must be between 1 and 65535, got %d", c.Server.Port),
		})
	}
	switch c.Server.BindAddr {
	case "0.0.0.0", "::":
		issues = append(issues, Issue{
			Path:     "server.bind_addr",
			Severity: "warning",
			Message:  fmt.Sprintf("bind_addr %q exposes the service on all interfaces", c.Server.BindAddr),
		})
	default:
		if !validBindAddr(c.Server.BindAddr) {
			issues = append(issues, Issue{
				Path:    "server.bind_addr",
				Message: fmt.Sprintf("bind_addr must be an IP address or \"localhost\", got %q", c.Server.BindAddr),
			})
		}
	}

	if c.Server.TLS.Mode == "files" {
		if c.Server.TLS.CertFile == "" {
			issues = append(issues, Issue{Path: "server.tls.cert_file", Message: "tls mode files requires cert_file"})
		}
		if c.Server.TLS.KeyFile == "" {
			issues = append(issues, Issue{Path: "server.tls.key_file", Message: "tls mode files requires key_file"})
		}
	}

	if !validSecretProvider(c.Secrets.Provider) {
		issues = append(issues, Issue{
			Path:    "secrets.provider",
			Message: providerMessage(c.Secrets.Provider),
		})
	}
	if !ValidKeychainName(c.Secrets.Keychain.ServicePrefix) {
		issues = append(issues, Issue{
			Path:    "secrets.keychain.service_prefix",
			Message: "service_prefix must be letters, digits, dot, dash or underscore, start with a letter or digit, and be at most 64 characters",
		})
	}

	if c.Retention.Items < 7*day || c.Retention.Items > 7*year {
		issues = append(issues, Issue{
			Path:    "retention.items",
			Message: fmt.Sprintf("items must be between 7d and 7y, got %s", c.Retention.Items),
		})
	}

	if c.Retention.AuditLog < 30*day || c.Retention.AuditLog > 10*year {
		issues = append(issues, Issue{
			Path:    "retention.audit_log",
			Message: fmt.Sprintf("audit_log must be between 30d and 10y, got %s", c.Retention.AuditLog),
		})
	}
	issues = append(issues, groupingIssues(&c.Grouping)...)
	issues = append(issues, watchlistIssues(&c.Watchlist)...)

	if c.IOCTracker.DefaultRecheck < 1*hour || c.IOCTracker.DefaultRecheck > 30*day {
		issues = append(issues, Issue{
			Path:    "ioc_tracker.default_recheck",
			Message: fmt.Sprintf("default_recheck must be between 1h and 30d, got %s", c.IOCTracker.DefaultRecheck),
		})
	}

	issues = append(issues, extractionIssues(&c.Extraction)...)
	issues = append(issues, enrichmentIssues(&c.Enrichment)...)
	if len(c.Sources) > MaxSources {
		issues = append(issues, Issue{Path: "sources", Message: fmt.Sprintf("at most %d sources, got %d", MaxSources, len(c.Sources))})
	}
	issues = append(issues, sourceIssues(c.Sources)...)
	issues = append(issues, integrationIssues(&c.Integrations)...)
	issues = append(issues, iocProviderIssues(&c.IOCTracker.Providers)...)
	issues = append(issues, llmIssues(&c.LLM)...)
	issues = append(issues, dashboardIssues(c.Dashboards)...)
	issues = append(issues, appearanceIssues(c.Appearance)...)

	for _, ref := range Refs(c) {
		switch {
		case strings.HasPrefix(string(ref.Ref), awsSMScheme):
			issues = append(issues, Issue{Path: ref.Path, Message: awsSMUnsupported})
		case ref.Ref != "" && !ref.Ref.Valid():
			issues = append(issues, Issue{Path: ref.Path, Message: secretFieldMessage})
		}
		if msg := keychainRefIssue(ref.Ref, c.Secrets.Keychain.ServicePrefix); msg != "" {
			issues = append(issues, Issue{Path: ref.Path, Message: msg})
		}
		if name, ok := ReservedFileSecret(ref.Ref); ok {
			message := fmt.Sprintf("file reference names %s, a startup secret that belongs to another service; use a different file name", name)
			if HasKeychainFilePrefix(name) {
				message = fmt.Sprintf("file reference names %s, a name reserved for macOS Keychain values; use a different file name", name)
			}
			issues = append(issues, Issue{Path: ref.Path, Message: message})
		}
	}
	issues = append(issues, stagedNameCollisions(Refs(c))...)

	return issues
}

// StagedName returns the file name `make unlock` gives the worker for ref under
// /run/secrets: the file's own name for file:///run/secrets/<name>, or
// keychain.<item> for keychain://<service>/<item>. ok is false for any other
// kind of reference.
func StagedName(ref SecretRef) (name string, ok bool) {
	if _, item, isKeychain, err := KeychainItem(ref); isKeychain {
		if err != nil {
			return "", false
		}
		return KeychainFilePrefix + item, true
	}
	s := string(ref)
	const prefix = "file://"
	if !strings.HasPrefix(s, prefix) {
		return "", false
	}
	p := path.Clean(strings.TrimPrefix(s, prefix))
	if path.Dir(p) != "/run/secrets" {
		return "", false
	}
	return path.Base(p), true
}

// stagedNameCollisions reports references whose staged files would be the same
// file on a case-insensitive file system (macOS) without being the same name:
// staging would overwrite one value with the other and deliver the wrong one.
// (A reference to the worker's own password file in other letter case is not a
// collision: on a case-insensitive file system it is the same file with the same
// content, which is why it stays allowed.)
func stagedNameCollisions(uses []RefUse) []Issue {
	var issues []Issue
	// The startup files `make unlock` stages for the worker come first: a
	// reference that differs from one of them only in letter case would
	// overwrite it (DB_TT_WORKER_PASSWORD over db_tt_worker_password), and the
	// worker needs the exact lower-case name. The canonical spelling is the
	// same file with the same content, so it stays allowed.
	first := map[string]string{}
	for _, name := range workerStartupFiles {
		first[strings.ToLower(name)] = name
	}
	for _, use := range uses {
		name, ok := StagedName(use.Ref)
		if !ok {
			continue
		}
		key := strings.ToLower(name)
		other, seen := first[key]
		switch {
		case !seen:
			first[key] = name
		case other != name:
			issues = append(issues, Issue{
				Path:    use.Path,
				Message: fmt.Sprintf("the staged file %s would be the same file as %s on a case-insensitive file system (macOS); use names that differ by more than letter case", name, other),
			})
		}
	}
	return issues
}

// workerStartupFiles are the files `make unlock` always stages for the worker
// (scripts/secrets-common.sh service_files worker).
var workerStartupFiles = []string{"db_tt_worker_password", "worker_x25519.key"}

// reservedFileSecrets are the startup secret files unlock delivers to the
// database and to services other than the worker. The worker may not name them
// in a file:// reference, or a config edit would copy another service's
// password into its volume. Its own password is the one exception. Its sealing
// private key is reserved as well: a reference to it would hand the key to an
// integration that uses the field as a credential.
var reservedFileSecrets = map[string]bool{
	"db_postgres_password":   true,
	"db_tt_migrate_password": true,
	"db_tt_web_password":     true,
	"worker_x25519.key":      true,
	"worker_x25519.key.next": true, // a key a rotation has staged but not yet promoted
}

// ReservedFileSecret reports the file name when ref is a file:///run/secrets
// reference to a startup secret the worker must not read.
func ReservedFileSecret(ref SecretRef) (name string, reserved bool) {
	const prefix = "file://"
	s := string(ref)
	if !strings.HasPrefix(s, prefix) {
		return "", false
	}
	p := path.Clean(strings.TrimPrefix(s, prefix))
	if path.Dir(p) != "/run/secrets" {
		return "", false
	}
	name = path.Base(p)
	if HasKeychainFilePrefix(name) {
		return name, true
	}
	// Host file systems (macOS) are case-insensitive, so DB_POSTGRES_PASSWORD
	// in the store is the same file as db_postgres_password.
	return name, reservedFileSecrets[strings.ToLower(name)]
}

// sourceIssues checks source ids, their uniqueness, and the poll interval.
func sourceIssues(sources []Source) []Issue {
	var issues []Issue
	seen := map[string]int{}
	for i, s := range sources {
		prefix := fmt.Sprintf("sources[%d]", i)
		if !validID(s.ID) {
			issues = append(issues, Issue{
				Path:    prefix + ".id",
				Message: fmt.Sprintf("id %q must match %s", s.ID, idPattern),
			})
		}
		if s.ID != "" {
			if j, ok := seen[s.ID]; ok {
				issues = append(issues, Issue{
					Path:    prefix + ".id",
					Message: fmt.Sprintf("duplicate source id %q (first seen at sources[%d])", s.ID, j),
				})
			} else {
				seen[s.ID] = i
			}
		}
		if s.Interval < 1*minute || s.Interval > 7*day {
			issues = append(issues, Issue{
				Path:    prefix + ".interval",
				Message: fmt.Sprintf("interval must be between 1m and 7d, got %s", s.Interval),
			})
		}
		if (s.Type == "feed" || s.Type == "json-api") && s.URL == "" {
			issues = append(issues, Issue{
				Path:    prefix + ".url",
				Message: fmt.Sprintf("source of type %q requires a non-empty url", s.Type),
			})
		}
		issues = append(issues, sourceDetailIssues(prefix, s)...)
	}
	return issues
}

// forbiddenAuthHeaders are headers a source's auth may not set: they belong to
// the HTTP client, and setting them could confuse a proxy or a server.
var forbiddenAuthHeaders = map[string]bool{
	"host": true, "content-length": true, "transfer-encoding": true, "connection": true,
	"user-agent": true, "accept": true, "accept-encoding": true, "if-none-match": true,
	"if-modified-since": true, "proxy-authorization": true, "proxy-connection": true,
	"te": true, "upgrade": true, "trailer": true, "expect": true,
}

// SecretPlaceholder is where a source's auth.secret goes inside auth.value.
const SecretPlaceholder = "{{secret}}"

// authValueRE is the only shape auth.value may have: the placeholder, alone or
// after one scheme word. Anything more could carry a credential in plain text
// (a valid file must hold references only).
var authValueRE = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9._-]{0,31} )?` + regexp.QuoteMeta(SecretPlaceholder) + `$`)

// MaxSources bounds the sources list (each is listed, polled and shown).
const MaxSources = 500

// sourceDetailIssues checks the parts of a source a connector depends on: the
// URL, the auth header and the json-api mapping.
func sourceDetailIssues(prefix string, s Source) []Issue {
	var issues []Issue
	if s.URL != "" {
		u, err := url.Parse(s.URL)
		switch {
		case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "":
			issues = append(issues, Issue{Path: prefix + ".url", Message: "url must be an http or https URL with a host"})
		case u.User != nil:
			issues = append(issues, Issue{Path: prefix + ".url", Message: "url must not contain credentials; use auth with a secret reference"})
		default:
			if i := credentialQueryIssue(prefix+".url", s.URL); i != nil {
				issues = append(issues, *i)
			}
		}
	}
	if a := s.Auth; a != nil {
		switch {
		case a.Header == "" || !validHeaderName(a.Header) || forbiddenAuthHeaders[strings.ToLower(a.Header)]:
			issues = append(issues, Issue{Path: prefix + ".auth.header", Message: "auth.header must be a plain HTTP header name such as Authorization or X-Api-Key"})
		}
		if a.Secret == "" {
			issues = append(issues, Issue{Path: prefix + ".auth.secret", Message: "auth.secret must be a secret reference (op://, keychain://, sealed:v1: or file://)"})
		}
		if a.Value != "" && !authValueRE.MatchString(a.Value) {
			issues = append(issues, Issue{Path: prefix + ".auth.value", Message: "auth.value must be " + SecretPlaceholder + ", optionally after one scheme word (like Bearer " + SecretPlaceholder + "); the secret itself, or anything else, never goes in the file"})
		}
		if len(a.Value) > 256 {
			issues = append(issues, Issue{Path: prefix + ".auth.value", Message: "auth.value is too long"})
		}
	}
	if s.Type == "json-api" {
		m := s.Mapping
		if m == nil {
			issues = append(issues, Issue{Path: prefix + ".mapping", Message: "a json-api source requires a mapping (items, title and link)"})
			return issues
		}
		for _, f := range []struct {
			name, path string
			required   bool
		}{
			{"items", m.Items, true}, {"title", m.Title, true}, {"link", m.Link, true},
			{"published", m.Published, false}, {"body", m.Body, false},
		} {
			if f.path == "" {
				if f.required {
					issues = append(issues, Issue{Path: prefix + ".mapping." + f.name, Message: "mapping." + f.name + " is required"})
				}
				continue
			}
			if _, err := jsonpath.Parse(f.path); err != nil {
				issues = append(issues, Issue{Path: prefix + ".mapping." + f.name, Message: "invalid path: " + err.Error()})
			}
		}
	}
	return issues
}

// validHeaderName reports whether name is an RFC 9110 token.
func validHeaderName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if !isTokenByte(b) {
			return false
		}
	}
	return true
}

// isTokenByte reports whether b may appear in an RFC 9110 token.
func isTokenByte(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0
}

// integrationIssues checks that every enabled integration has its required
// fields (listed in design §10).
func integrationIssues(in *Integrations) []Issue {
	var issues []Issue
	issues = append(issues, scheduleIssues("integrations.x", in.X.Interval, in.X.DailyCap, in.X.Lookback)...)
	issues = append(issues, scheduleIssues("integrations.bluesky", in.Bluesky.Interval, in.Bluesky.DailyCap, in.Bluesky.Lookback)...)
	issues = append(issues, scheduleIssues("integrations.mastodon", in.Mastodon.Interval, in.Mastodon.DailyCap, in.Mastodon.Lookback)...)
	issues = append(issues, scheduleIssues("integrations.reddit", in.Reddit.Interval, in.Reddit.DailyCap, in.Reddit.Lookback)...)
	issues = append(issues, scheduleIssues("integrations.hackernews", in.HackerNews.Interval, in.HackerNews.DailyCap, in.HackerNews.Lookback)...)
	issues = append(issues, scheduleIssues("integrations.websearch", in.WebSearch.Interval, in.WebSearch.DailyCap, in.WebSearch.Lookback)...)
	if in.X.Enabled && in.X.BearerToken == "" {
		issues = append(issues, Issue{Path: "integrations.x.bearer_token", Message: "x is enabled but bearer_token is not set"})
	}
	if in.Mastodon.Enabled {
		if in.Mastodon.InstanceURL == "" {
			issues = append(issues, Issue{Path: "integrations.mastodon.instance_url", Message: "mastodon is enabled but instance_url is not set"})
		}
		if in.Mastodon.AccessToken == "" {
			issues = append(issues, Issue{Path: "integrations.mastodon.access_token", Message: "mastodon is enabled but access_token is not set"})
		}
	}
	if in.Reddit.Enabled {
		if in.Reddit.ClientID == "" {
			issues = append(issues, Issue{Path: "integrations.reddit.client_id", Message: "reddit is enabled but client_id is not set"})
		}
		if in.Reddit.ClientSecret == "" {
			issues = append(issues, Issue{Path: "integrations.reddit.client_secret", Message: "reddit is enabled but client_secret is not set"})
		}
		if in.Reddit.UserAgent == "" {
			issues = append(issues, Issue{Path: "integrations.reddit.user_agent", Message: "reddit is enabled but user_agent is not set"})
		}
	}
	if in.WebSearch.Enabled {
		if !validWebSearchProvider(in.WebSearch.Provider) {
			issues = append(issues, Issue{
				Path:    "integrations.websearch.provider",
				Message: fmt.Sprintf("websearch provider must be one of brave, tavily, exa, serpapi, got %q", in.WebSearch.Provider),
			})
		} else {
			key, keyPath := "", ""
			switch in.WebSearch.Provider {
			case "brave":
				key, keyPath = string(in.WebSearch.Brave.APIKey), "integrations.websearch.brave.api_key"
			case "tavily":
				key, keyPath = string(in.WebSearch.Tavily.APIKey), "integrations.websearch.tavily.api_key"
			case "exa":
				key, keyPath = string(in.WebSearch.Exa.APIKey), "integrations.websearch.exa.api_key"
			case "serpapi":
				key, keyPath = string(in.WebSearch.SerpAPI.APIKey), "integrations.websearch.serpapi.api_key"
			}
			if key == "" {
				issues = append(issues, Issue{
					Path:    keyPath,
					Message: fmt.Sprintf("websearch is enabled with provider %q but its api_key is not set", in.WebSearch.Provider),
				})
			}
		}
	}
	if in.GeoLite2.Enabled {
		if in.GeoLite2.AccountID == "" {
			issues = append(issues, Issue{Path: "integrations.geolite2.account_id", Message: "geolite2 is enabled but account_id is not set"})
		}
		if in.GeoLite2.LicenseKey == "" {
			issues = append(issues, Issue{Path: "integrations.geolite2.license_key", Message: "geolite2 is enabled but license_key is not set"})
		}
	}
	if in.NVD.Enabled && in.NVD.APIKey == "" {
		issues = append(issues, Issue{Path: "integrations.nvd.api_key", Message: "nvd is enabled but api_key is not set"})
	}
	if in.GitHub.Enabled && in.GitHub.Token == "" {
		issues = append(issues, Issue{Path: "integrations.github.token", Message: "github is enabled but token is not set"})
	}
	return append(issues, extraIntegrationIssues(in)...)
}

// iocProviderIssues checks that every enabled IOC lookup provider has its
// required key (design §10.1).
func iocProviderIssues(p *IOCProviders) []Issue {
	var issues []Issue
	authKey := func(name string, p IOCProvider) {
		if p.Enabled && p.AuthKey == "" {
			issues = append(issues, Issue{Path: "ioc_tracker.providers." + name + ".auth_key", Message: name + " is enabled but auth_key is not set"})
		}
	}
	apiKey := func(name string, p IOCProvider) {
		if p.Enabled && p.APIKey == "" {
			issues = append(issues, Issue{Path: "ioc_tracker.providers." + name + ".api_key", Message: name + " is enabled but api_key is not set"})
		}
	}
	authKey("threatfox", p.ThreatFox)
	authKey("urlhaus", p.URLHaus)
	authKey("malwarebazaar", p.MalwareBazaar)
	apiKey("greynoise", p.GreyNoise)
	apiKey("abuseipdb", p.AbuseIPDB)
	apiKey("shodan", p.Shodan)
	apiKey("virustotal", p.VirusTotal)
	apiKey("hibp", p.HIBP)
	apiKey("hybrid_analysis", p.HybridAnalysis)
	return append(issues, extraIOCProviderIssues(p)...)
}

// llmIssues checks LLM providers, features, and the compatible private
// endpoint (design §11).
func llmIssues(l *LLM) []Issue {
	var issues []Issue
	p := l.Providers

	known := map[string]bool{"anthropic": true, "openai": true, "xai": true, "gemini": true, "compatible": true}
	enabled := map[string]bool{
		"anthropic":  p.Anthropic.Enabled,
		"openai":     p.OpenAI.Enabled,
		"xai":        p.XAI.Enabled,
		"gemini":     p.Gemini.Enabled,
		"compatible": p.Compatible.Enabled,
	}

	if !l.AcknowledgedDataEgress {
		for name, on := range enabled {
			if on {
				issues = append(issues, Issue{
					Path:    "llm.acknowledged_data_egress",
					Message: fmt.Sprintf("llm provider %q is enabled but acknowledged_data_egress is not true", name),
				})
				break
			}
		}
	}

	keyModel := func(base string, isEnabled bool, key SecretRef, model string) {
		if !isEnabled {
			return
		}
		if key == "" {
			issues = append(issues, Issue{Path: base + ".api_key", Message: "provider is enabled but api_key is not set"})
		}
		if model == "" {
			issues = append(issues, Issue{Path: base + ".model", Message: "provider is enabled but model is not set"})
		}
	}
	keyModel("llm.providers.anthropic", p.Anthropic.Enabled, p.Anthropic.APIKey, p.Anthropic.Model)
	keyModel("llm.providers.openai", p.OpenAI.Enabled, p.OpenAI.APIKey, p.OpenAI.Model)
	keyModel("llm.providers.xai", p.XAI.Enabled, p.XAI.APIKey, p.XAI.Model)
	keyModel("llm.providers.gemini", p.Gemini.Enabled, p.Gemini.APIKey, p.Gemini.Model)

	if p.Compatible.Enabled {
		if p.Compatible.BaseURL == "" {
			issues = append(issues, Issue{Path: "llm.providers.compatible.base_url", Message: "compatible is enabled but base_url is not set"})
		}
		if p.Compatible.Model == "" {
			issues = append(issues, Issue{Path: "llm.providers.compatible.model", Message: "compatible is enabled but model is not set"})
		}
		if p.Compatible.DisplayName == "" {
			issues = append(issues, Issue{Path: "llm.providers.compatible.display_name", Message: "compatible is enabled but display_name is not set"})
		}
	}
	if p.Compatible.AllowPrivateEndpoint != "" && !validHostPort(p.Compatible.AllowPrivateEndpoint) {
		issues = append(issues, Issue{
			Path:    "llm.providers.compatible.allow_private_endpoint",
			Message: fmt.Sprintf("allow_private_endpoint must be an exact host:port, got %q", p.Compatible.AllowPrivateEndpoint),
		})
	}

	featureProvider := func(base, provider string, featureEnabled bool) {
		if provider == "" {
			if featureEnabled {
				issues = append(issues, Issue{Path: base + ".provider", Message: "feature is enabled but provider is not set"})
			}
			return
		}
		if !known[provider] {
			issues = append(issues, Issue{Path: base + ".provider", Message: fmt.Sprintf("feature names provider %q which does not exist", provider)})
			return
		}
		if featureEnabled && !enabled[provider] {
			issues = append(issues, Issue{Path: base + ".provider", Message: fmt.Sprintf("feature names provider %q which is disabled", provider)})
		}
	}
	featureProvider("llm.features.summaries", l.Features.Summaries.Provider, l.Features.Summaries.Enabled)
	featureProvider("llm.features.extraction_review", l.Features.ExtractionReview.Provider, l.Features.ExtractionReview.Enabled)
	featureProvider("llm.features.tagging", l.Features.Tagging.Provider, l.Features.Tagging.Enabled)

	return issues
}

// dashboardIssues checks tab and widget ids and their uniqueness, and bounds
// the size of what a tab or widget may hold. The same checks apply to a hand
// edit and to a save from the UI (both go through Validate).
func dashboardIssues(dashboards []Dashboard) []Issue {
	var issues []Issue
	if len(dashboards) > MaxDashboardTabs {
		issues = append(issues, Issue{Path: "dashboards", Message: fmt.Sprintf("at most %d tabs are allowed", MaxDashboardTabs)})
	}
	seenTabs := map[string]int{}
	for i, d := range dashboards {
		prefix := fmt.Sprintf("dashboards[%d]", i)
		if !validID(d.ID) {
			issues = append(issues, Issue{Path: prefix + ".id", Message: fmt.Sprintf("id %q must match %s", d.ID, idPattern)})
		}
		if d.ID != "" {
			if j, ok := seenTabs[d.ID]; ok {
				issues = append(issues, Issue{Path: prefix + ".id", Message: fmt.Sprintf("duplicate tab id %q (first seen at dashboards[%d])", d.ID, j)})
			} else {
				seenTabs[d.ID] = i
			}
		}
		if n := utf8.RuneCountInString(strings.TrimSpace(d.Name)); n == 0 || utf8.RuneCountInString(d.Name) > MaxDashboardNameLen {
			issues = append(issues, Issue{Path: prefix + ".name", Message: fmt.Sprintf("name must be 1 to %d characters", MaxDashboardNameLen)})
		}
		if len(d.Widgets) > MaxWidgetsPerTab {
			issues = append(issues, Issue{Path: prefix + ".widgets", Message: fmt.Sprintf("at most %d widgets are allowed in a tab", MaxWidgetsPerTab)})
		}
		seenWidgets := map[string]int{}
		for j, w := range d.Widgets {
			wprefix := fmt.Sprintf("%s.widgets[%d]", prefix, j)
			if !validID(w.ID) {
				issues = append(issues, Issue{Path: wprefix + ".id", Message: fmt.Sprintf("id %q must match %s", w.ID, idPattern)})
			}
			if w.ID != "" {
				if k, ok := seenWidgets[w.ID]; ok {
					issues = append(issues, Issue{Path: wprefix + ".id", Message: fmt.Sprintf("duplicate widget id %q in tab %q (first seen at %s.widgets[%d])", w.ID, d.ID, prefix, k)})
				} else {
					seenWidgets[w.ID] = j
				}
			}
			if !slices.Contains(WidgetTypes, w.Type) {
				issues = append(issues, Issue{Path: wprefix + ".type", Message: fmt.Sprintf("type %q must be one of %s", w.Type, strings.Join(WidgetTypes, ", "))})
			}
			if utf8.RuneCountInString(w.Title) > MaxWidgetTitleLen {
				issues = append(issues, Issue{Path: wprefix + ".title", Message: fmt.Sprintf("title must be at most %d characters", MaxWidgetTitleLen)})
			}
			if msg := filterIssue(w.Filters, 1); msg != "" {
				issues = append(issues, Issue{Path: wprefix + ".filters", Message: msg})
			}
			for name, pos := range map[string]*GridPos{"lg": w.Layout.LG, "md": w.Layout.MD, "sm": w.Layout.SM} {
				if pos == nil {
					continue
				}
				if pos.X < 0 || pos.Y < 0 || pos.W < 1 || pos.H < 1 || pos.X > MaxGridX || pos.W > MaxGridX || pos.Y > MaxGridY || pos.H > MaxGridH {
					issues = append(issues, Issue{Path: wprefix + ".layout." + name, Message: fmt.Sprintf("x and y must be at least 0, w and h at least 1, and x, w at most %d, y at most %d, h at most %d", MaxGridX, MaxGridY, MaxGridH)})
				}
			}
		}
	}
	return issues
}

// filterIssue bounds a widget's filter map: how deep it nests and how many
// keys one level holds. It returns "" when the map is within bounds.
func filterIssue(v any, depth int) string {
	if depth > MaxFilterDepth+1 {
		return fmt.Sprintf("filters may nest at most %d levels", MaxFilterDepth)
	}
	switch t := v.(type) {
	case map[string]any:
		if len(t) > MaxFilterKeys {
			return fmt.Sprintf("a filter level may hold at most %d keys", MaxFilterKeys)
		}
		for k, x := range t {
			if len(k) > MaxFilterKeyLen {
				return fmt.Sprintf("a filter key may be at most %d characters", MaxFilterKeyLen)
			}
			if msg := filterIssue(x, depth+1); msg != "" {
				return msg
			}
		}
	case []any:
		if len(t) > MaxFilterKeys {
			return fmt.Sprintf("a filter list may hold at most %d values", MaxFilterKeys)
		}
		for _, x := range t {
			if msg := filterIssue(x, depth+1); msg != "" {
				return msg
			}
		}
	case string:
		if len(t) > MaxFilterString {
			return fmt.Sprintf("a filter value may be at most %d bytes", MaxFilterString)
		}
	}
	return ""
}

// appearanceIssues checks the theme (the JSON Schema has the same enum).
func appearanceIssues(a Appearance) []Issue {
	switch a.Theme {
	case "", "light", "dark", "auto":
		return nil
	}
	return []Issue{{Path: "appearance.theme", Message: fmt.Sprintf("theme %q must be light, dark or auto", a.Theme)}}
}

func validID(s string) bool {
	return idRe.MatchString(s)
}

func validBindAddr(s string) bool {
	if s == "localhost" {
		return true
	}
	return net.ParseIP(s) != nil
}

func validSecretProvider(s string) bool {
	switch s {
	case "onepassword", "keychain", "sealed", "file":
		return true
	}
	return false
}

// awsSMScheme starts a reference to AWS Secrets Manager, which is not supported.
const awsSMScheme = "aws-sm://"

// awsSMUnsupported is what an old config that still uses AWS Secrets Manager is
// told. The provider was parked (design §4.7): ThreatTracker is a simple
// container that runs anywhere, and the choices that remain need no cloud account.
const awsSMUnsupported = "AWS Secrets Manager is not supported; use keychain, onepassword, sealed or file (see README, Secrets)"

// secretFieldMessage is the fixed answer for a secret field that is not a
// reference. It never embeds the value.
const secretFieldMessage = "secret field must be a reference (op://, keychain://, sealed:v1: or file:///), not a plain value"

// providerMessage explains an unusable secrets.provider. aws-sm gets its own
// message, since a config written before it was removed names it.
func providerMessage(provider string) string {
	if provider == "aws-sm" {
		return awsSMUnsupported
	}
	return fmt.Sprintf("provider must be one of keychain, onepassword, sealed, file, got %q", provider)
}

func validWebSearchProvider(s string) bool {
	switch s {
	case "brave", "tavily", "exa", "serpapi":
		return true
	}
	return false
}

// validHostPort reports whether s is an exact host:port, with no extra colon
// and a port in 1..65535.
func validHostPort(s string) bool {
	host, port, ok := strings.Cut(s, ":")
	if !ok || host == "" || strings.Contains(host, ":") {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

// maxBenignDomains bounds extraction.benign_domains.
const maxBenignDomains = 500

var benignDomainRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

func extractionIssues(e *Extraction) []Issue {
	var issues []Issue
	if len(e.BenignDomains) > maxBenignDomains {
		issues = append(issues, Issue{Path: "extraction.benign_domains", Message: fmt.Sprintf("at most %d domains", maxBenignDomains)})
	}
	for i, d := range e.BenignDomains {
		if len(d) > 253 || !benignDomainRe.MatchString(d) {
			issues = append(issues, Issue{
				Path:    fmt.Sprintf("extraction.benign_domains[%d]", i),
				Message: "must be a lower-case domain name such as example.com (letters, digits, dots and hyphens)",
			})
		}
	}
	return issues
}

// Bounds of the enrichment settings (design §6.1, §12.1).
const (
	maxNVDDailyCap = 20000
	minNVDTTL      = 1 * hour
	maxNVDTTL      = 365 * day
	minFeedEvery   = 1 * hour
	maxFeedEvery   = 30 * day
)

func enrichmentIssues(e *Enrichment) []Issue {
	var issues []Issue
	if e.NVD.DailyCap < 1 || e.NVD.DailyCap > maxNVDDailyCap {
		issues = append(issues, Issue{Path: "enrichment.nvd.daily_cap", Message: fmt.Sprintf("must be between 1 and %d", maxNVDDailyCap)})
	}
	if e.NVD.TTL < minNVDTTL || e.NVD.TTL > maxNVDTTL {
		issues = append(issues, Issue{Path: "enrichment.nvd.ttl", Message: "must be between 1h and 365d"})
	}
	for _, f := range []struct {
		path string
		v    EnrichmentFeed
	}{{"enrichment.epss.interval", e.EPSS}, {"enrichment.kev.interval", e.KEV}} {
		if f.v.Interval < minFeedEvery || f.v.Interval > maxFeedEvery {
			issues = append(issues, Issue{Path: f.path, Message: "must be between 1h and 30d"})
		}
	}
	return issues
}

// groupingIssues checks the grouping settings (design §7).
func groupingIssues(g *Grouping) []Issue {
	var issues []Issue
	switch g.Mode {
	case "cve+title", "actor", "none":
	default:
		issues = append(issues, Issue{Path: "grouping.mode", Message: fmt.Sprintf("mode must be cve+title, actor or none, got %q", g.Mode)})
	}
	if g.TitleSimilarity < 0.3 || g.TitleSimilarity > 0.95 {
		issues = append(issues, Issue{Path: "grouping.title_similarity", Message: fmt.Sprintf("title_similarity must be between 0.3 and 0.95, got %v", g.TitleSimilarity)})
	}
	if g.Window < 1*hour || g.Window > 30*day {
		issues = append(issues, Issue{Path: "grouping.window", Message: fmt.Sprintf("window must be between 1h and 30d, got %s", g.Window)})
	}
	return issues
}

// maxWatchTerms and maxWatchTermLen bound the watchlist (design §7): each list
// holds at most 500 entries of at most 128 characters.
const (
	maxWatchTerms   = 500
	maxWatchTermLen = 128
)

func watchlistIssues(w *Watchlist) []Issue {
	var issues []Issue
	for _, l := range []struct {
		name  string
		terms []string
	}{{"keywords", w.Keywords}, {"vendors", w.Vendors}, {"products", w.Products}, {"cves", w.CVEs}, {"actors", w.Actors}} {
		if len(l.terms) > maxWatchTerms {
			issues = append(issues, Issue{Path: "watchlist." + l.name, Message: fmt.Sprintf("at most %d entries, got %d", maxWatchTerms, len(l.terms))})
		}
		for i, t := range l.terms {
			if len(t) > maxWatchTermLen {
				issues = append(issues, Issue{Path: fmt.Sprintf("watchlist.%s[%d]", l.name, i), Message: fmt.Sprintf("an entry is at most %d characters", maxWatchTermLen)})
			}
		}
	}
	return issues
}

// Bounds of an integration's schedule: how often it may run, how many calls a
// day it may make and how far back it looks.
const (
	IntegrationMinInterval = time.Minute
	IntegrationMaxInterval = 30 * 24 * time.Hour
	IntegrationMinLookback = time.Hour
	IntegrationMaxLookback = 90 * 24 * time.Hour
	IntegrationMaxDailyCap = 100000
)

// scheduleIssues checks an integration's interval, daily cap and lookback.
func scheduleIssues(path string, interval Duration, dailyCap int, lookback Duration) []Issue {
	var issues []Issue
	if d := time.Duration(interval); d < IntegrationMinInterval || d > IntegrationMaxInterval {
		issues = append(issues, Issue{Path: path + ".interval", Message: fmt.Sprintf("interval must be between 1m and 30d, got %s", interval)})
	}
	if dailyCap < 0 || dailyCap > IntegrationMaxDailyCap {
		issues = append(issues, Issue{Path: path + ".daily_cap", Message: fmt.Sprintf("daily_cap must be between 0 and %d, got %d", IntegrationMaxDailyCap, dailyCap)})
	}
	if d := time.Duration(lookback); d < IntegrationMinLookback || d > IntegrationMaxLookback {
		issues = append(issues, Issue{Path: path + ".lookback", Message: fmt.Sprintf("lookback must be between 1h and 90d, got %s", lookback)})
	}
	return issues
}
