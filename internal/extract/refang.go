package extract

import (
	"regexp"
	"strings"
)

// Refang undoes the usual ways indicators are defanged in reports, so the
// extractor can see them. The forms handled (case-insensitive) are:
//
//	hxxp  hxxps  h**p  h**ps  hXXp          -> http  https
//	http[s]  https[:]  http(s)               -> https  https:
//	[://]  (://)  {://}                      -> ://
//	[:]  (:)  {:}                            -> :
//	[.]  (.)  {.}  [ . ]  \.                 -> .
//	[dot]  (dot)  {dot}  [DOT]               -> .
//	[@]  (@)  {@}  [at]  (at)  {at}          -> @
//	[/]  (/)  {/}                            -> /
//	U+3002 (ideographic full stop)           -> .
//	zero-width characters, soft hyphen       -> removed
//	no-break space                           -> space
//
// A bare " dot " or " at " between words is NOT rewritten: in running text that
// would turn ordinary prose into false indicators.
func Refang(s string) string {
	s = zeroWidth.Replace(s)
	s = refangHTTP.ReplaceAllStringFunc(s, func(m string) string {
		return "http" + strings.ToLower(m[4:]) // keeps the "s" of hxxps
	})
	s = refangHTTPS.ReplaceAllString(s, "https")
	s = refangScheme.ReplaceAllString(s, "://")
	s = refangColon.ReplaceAllString(s, ":")
	s = refangDot.ReplaceAllString(s, ".")
	s = refangAt.ReplaceAllString(s, "@")
	s = refangSlash.ReplaceAllString(s, "/")
	s = strings.ReplaceAll(s, "。", ".")
	s = strings.ReplaceAll(s, "\\.", ".")
	return s
}

var (
	zeroWidth    = strings.NewReplacer("\u200b", "", "\u200c", "", "\u200d", "", "\u2060", "", "\xef\xbb\xbf", "", "\u00ad", "", "\u00a0", " ")
	refangHTTP   = regexp.MustCompile(`(?i)\bh(?:xx|\*\*)p(s?)\b`)
	refangHTTPS  = regexp.MustCompile(`(?i)\bhttp(?:\[s\]|\(s\))`)
	refangScheme = regexp.MustCompile(`[\[\(\{]:\s?//[\]\)\}]|[\[\(\{]://[\]\)\}]`)
	refangColon  = regexp.MustCompile(`[\[\(\{]:[\]\)\}]`)
	refangDot    = regexp.MustCompile(`(?i)[\[\(\{]\s?(?:\.|dot)\s?[\]\)\}]`)
	refangAt     = regexp.MustCompile(`(?i)[\[\(\{]\s?(?:@|at)\s?[\]\)\}]`)
	refangSlash  = regexp.MustCompile(`[\[\(\{]/[\]\)\}]`)
)
