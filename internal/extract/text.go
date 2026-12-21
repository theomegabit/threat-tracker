package extract

import (
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// Input limits (design §4.5: hostile input, bounded work).
const (
	// MaxInputBytes is how much text (title plus body, as plain text) is
	// examined; the rest is ignored and the result is marked truncated.
	MaxInputBytes = 256 << 10
	// maxHTMLBytes is how much of the stored HTML is parsed.
	maxHTMLBytes = 1 << 20
	// MaxHrefs is how many link targets are examined, each at most maxHrefBytes.
	MaxHrefs     = 200
	maxHrefBytes = 2048
	// maxTokens bounds the word-level scans.
	maxTokens = 60000
)

// plainText turns the sanitized HTML of an item into plain text and the list of
// its link targets. Block elements become line breaks, so a name cannot match
// across two paragraphs. Entities are decoded by the tokenizer.
func plainText(markup string) (text string, hrefs []string, truncated bool) {
	if len(markup) > maxHTMLBytes {
		markup = cutUTF8(markup, maxHTMLBytes)
		truncated = true
	}
	var b strings.Builder
	z := html.NewTokenizer(strings.NewReader(markup))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return b.String(), hrefs, truncated
		case html.TextToken:
			b.Write(z.Text())
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			switch string(name) {
			case "br", "p", "li", "ul", "ol", "pre", "blockquote":
				b.WriteByte('\n')
			case "a":
				for hasAttr {
					var k, v []byte
					k, v, hasAttr = z.TagAttr()
					if string(k) == "href" && len(hrefs) < MaxHrefs && len(v) <= maxHrefBytes {
						hrefs = append(hrefs, string(v))
					}
				}
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			switch string(name) {
			case "p", "li", "ul", "ol", "pre", "blockquote":
				b.WriteByte('\n')
			}
		}
		if b.Len() > MaxInputBytes*2 {
			return b.String(), hrefs, true
		}
	}
}

// cutUTF8 cuts s to at most n bytes without splitting a character.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
