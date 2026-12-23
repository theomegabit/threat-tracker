package config

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// secretAliasIssues refuses a YAML anchor or alias on any secret field or on
// anything that contains one, and a merge key (<<) in a mapping that contains
// one. With any of these, a secret reference can be copied into an ordinary
// field (say a source's name) where the UI and API show it, although they only
// ever report secret fields as set or not set (design §4.7). Secret-holding
// parts of the file must simply be written out.
func secretAliasIssues(c *Config, raw []byte) []Issue {
	secret := map[string]bool{}
	for _, use := range Refs(c) {
		secret[use.Path] = true
	}
	if len(secret) == 0 {
		return nil
	}
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil || len(doc.Content) == 0 {
		return nil // a parse error is reported elsewhere
	}
	// holds reports whether path is a secret field or contains one.
	holds := func(path string) bool {
		for p := range secret {
			if p == path || path == "" || strings.HasPrefix(p, path+".") || strings.HasPrefix(p, path+"[") {
				return true
			}
		}
		return false
	}
	var issues []Issue
	var walk func(n *yaml.Node, path string)
	walk = func(n *yaml.Node, path string) {
		if holds(path) && (n.Kind == yaml.AliasNode || n.Anchor != "") {
			issues = append(issues, Issue{Path: path, Message: "a secret field, and anything that contains one, must be written out: no YAML anchor (&) or alias (*) on it"})
			return
		}
		switch n.Kind {
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				if n.Content[i].Kind == yaml.AliasNode {
					// An alias as a key (`*k : …`) resolves to another name than the
					// key's text, so the paths here would not match the real ones.
					issues = append(issues, Issue{Path: path, Message: "a YAML alias (*) must not be used as a key"})
					return
				}
				if n.Content[i].Value == "<<" && holds(path) {
					// A merge key can bring a secret field in under another path,
					// where the checks above and the masking would not see it.
					issues = append(issues, Issue{Path: path, Message: "a mapping that holds a secret field must not use a YAML merge key (<<)"})
					return
				}
			}
			for i := 0; i+1 < len(n.Content); i += 2 {
				child := n.Content[i].Value
				if path != "" {
					child = path + "." + child
				}
				walk(n.Content[i+1], child)
			}
		case yaml.SequenceNode:
			for i, item := range n.Content {
				walk(item, fmt.Sprintf("%s[%d]", path, i))
			}
		}
	}
	walk(doc.Content[0], "")
	return issues
}

// credentialParamRE names query parameters that carry credentials. A source URL
// must not hold one: credentials go in auth, as a secret reference.
var credentialParamRE = regexp.MustCompile(`(?i)^(?:x[-_])?(?:api[-_]?key|apikey|key|token|access[-_]?token|auth|auth[-_]?token|authorization|secret|client[-_]?secret|password|passwd|pwd|pass|sig|signature|session|sid)$`)

// credentialQueryIssue reports a source URL whose query string carries a
// credential-like parameter.
func credentialQueryIssue(path, raw string) *Issue {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	for name := range u.Query() {
		if credentialParamRE.MatchString(strings.TrimSpace(name)) {
			return &Issue{Path: path, Message: "url must not carry a credential in its query (" + name + "=…); use auth with a secret reference"}
		}
	}
	return nil
}
