// Package jsonpath evaluates the small path syntax a json-api source's
// mapping uses to pick fields out of a decoded JSON document. It is a subset
// of JSONPath and nothing more: it only walks the document, so a path can
// select data but never run code.
//
// Syntax (documented in config/README.md):
//
//	$                the document root; every path starts with it
//	.name            a key of an object (letters, digits, "_" and "-")
//	['name']         a key of an object, for any other characters
//	["name"]         the same with double quotes
//	[3]              an element of an array (counted from 0)
//	[*] and .*       every element of an array, or every value of an object
//
// Not supported: recursive descent (..), filters, slices, unions and script
// expressions. A path is at most 256 bytes and 16 steps long, and one path
// selects at most 10000 values.
package jsonpath

import (
	"container/heap"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	maxLength  = 256
	maxSteps   = 16
	maxMatches = 10000
)

type step struct {
	key      string
	index    int
	wildcard bool
	isIndex  bool
}

// Path is a parsed path.
type Path struct {
	steps []step
}

// Parse checks and compiles expr.
func Parse(expr string) (*Path, error) {
	if len(expr) > maxLength {
		return nil, fmt.Errorf("path is longer than %d bytes", maxLength)
	}
	if !strings.HasPrefix(expr, "$") {
		return nil, errors.New(`path must start with "$"`)
	}
	p := &Path{}
	rest := expr[1:]
	for rest != "" {
		if len(p.steps) >= maxSteps {
			return nil, fmt.Errorf("path has more than %d steps", maxSteps)
		}
		switch rest[0] {
		case '.':
			rest = rest[1:]
			if strings.HasPrefix(rest, ".") {
				return nil, errors.New(`recursive descent ("..") is not supported`)
			}
			if strings.HasPrefix(rest, "*") {
				p.steps = append(p.steps, step{wildcard: true})
				rest = rest[1:]
				continue
			}
			n := 0
			for n < len(rest) && isNameByte(rest[n]) {
				n++
			}
			if n == 0 {
				return nil, errors.New(`expected a key name after "."`)
			}
			p.steps = append(p.steps, step{key: rest[:n]})
			rest = rest[n:]
		case '[':
			end := strings.IndexByte(rest, ']')
			if end < 0 {
				return nil, errors.New(`missing "]"`)
			}
			inner := rest[1:end]
			switch {
			case inner == "*":
				p.steps = append(p.steps, step{wildcard: true})
			case len(inner) >= 2 && (inner[0] == '\'' || inner[0] == '"') && inner[len(inner)-1] == inner[0]:
				key := inner[1 : len(inner)-1]
				if strings.ContainsRune(key, rune(inner[0])) {
					return nil, errors.New("a quote inside a quoted key is not supported")
				}
				p.steps = append(p.steps, step{key: key})
			default:
				n, err := strconv.Atoi(inner)
				if err != nil || n < 0 || inner != strconv.Itoa(n) {
					return nil, fmt.Errorf("unsupported selector [%s]: use a non-negative index, *, or a quoted key", inner)
				}
				p.steps = append(p.steps, step{index: n, isIndex: true})
			}
			rest = rest[end+1:]
		default:
			return nil, fmt.Errorf("unexpected %q in path", rest[0])
		}
	}
	return p, nil
}

func isNameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-'
}

// Select returns every value the path reaches in doc (the result of decoding
// JSON into any). A path that reaches nothing returns nil. Object values for a
// wildcard come back in key order, so results are stable.
func (p *Path) Select(doc any) []any {
	cur := []any{doc}
	for _, st := range p.steps {
		var next []any
		for _, v := range cur {
			room := maxMatches - len(next) // what may still be added; never more
			switch node := v.(type) {
			case map[string]any:
				switch {
				case st.wildcard:
					for _, k := range smallestKeys(node, room) {
						next = append(next, node[k])
					}
				case !st.isIndex:
					if child, ok := node[st.key]; ok && room > 0 {
						next = append(next, child)
					}
				}
			case []any:
				switch {
				case st.wildcard:
					next = append(next, node[:min(len(node), room)]...)
				case st.isIndex && st.index < len(node) && room > 0:
					next = append(next, node[st.index])
				}
			}
			if len(next) >= maxMatches {
				break
			}
		}
		cur = next
		if len(cur) == 0 {
			return nil
		}
	}
	return cur
}

// smallestKeys returns the n smallest keys of m in order (all of them when m has
// no more than n). It keeps at most n keys at a time, so an object with millions
// of keys is walked once without being copied or fully sorted.
func smallestKeys(m map[string]any, n int) []string {
	if n <= 0 {
		return nil
	}
	if len(m) <= n {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return keys
	}
	h := &maxKeyHeap{}
	for k := range m {
		switch {
		case h.Len() < n:
			heap.Push(h, k)
		case k < (*h)[0]:
			(*h)[0] = k
			heap.Fix(h, 0)
		}
	}
	keys := []string(*h)
	sort.Strings(keys)
	return keys
}

// maxKeyHeap is a heap of strings whose root is the largest.
type maxKeyHeap []string

func (h maxKeyHeap) Len() int           { return len(h) }
func (h maxKeyHeap) Less(i, j int) bool { return h[i] > h[j] }
func (h maxKeyHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *maxKeyHeap) Push(x any)        { *h = append(*h, x.(string)) }
func (h *maxKeyHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// First returns the first value the path reaches.
func (p *Path) First(doc any) (any, bool) {
	all := p.Select(doc)
	if len(all) == 0 {
		return nil, false
	}
	return all[0], true
}
