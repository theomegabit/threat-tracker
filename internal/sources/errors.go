package sources

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/theomegabit/threat-tracker/internal/egress"
)

// What a failed run records. Everything a feed or API server says is hostile
// text, so a run stores a fixed category (and, for a bad HTTP answer, the status
// code), never the server's words, a URL, or a parser's quotation of the
// document. The categories:
//
//	http_status    the server answered with a non-2xx status (code included)
//	content_type   the response type is not one the connector accepts
//	too_large      the response passed the size cap
//	encoding       an unsupported or broken Content-Encoding
//	timeout        the request or the run took too long
//	proxy_denied   the egress proxy refused the destination
//	redirects      too many redirects
//	scheme         a URL that is not plain http or https
//	network        the connection failed
//	parse          the response could not be read as the expected format
//	config         the source's own settings cannot be used
//	auth           the source's auth secret is not available to the worker
//	auth_origin_mismatch  the origin written in the secret is missing, malformed
//	               or not the origin the request goes to; nothing was sent
//	store          saving items failed
//	error          anything else
const (
	catHTTPStatus  = "http_status"
	catContentType = "content_type"
	catTooLarge    = "too_large"
	catEncoding    = "encoding"
	catTimeout     = "timeout"
	catDenied      = "proxy_denied"
	catRedirects   = "redirects"
	catScheme      = "scheme"
	catNetwork     = "network"
	catParse       = "parse"
	catConfig      = "config"
	catAuth        = "auth"
	catAuthOrigin  = "auth_origin_mismatch"
	catStore       = "store"
	catOther       = "error"
)

// fetchError is an error whose text is ours: a category and a fixed message
// written in this package.
type fetchError struct{ category, msg string }

func (e *fetchError) Error() string {
	if e.msg == "" {
		return e.category
	}
	return e.category + ": " + e.msg
}

func parseErr(msg string) error  { return &fetchError{catParse, msg} }
func configErr(msg string) error { return &fetchError{catConfig, msg} }
func authErr(msg string) error   { return &fetchError{catAuth, msg} }

// Describe is the text stored for a failed run: a category, a fixed message and
// the HTTP status code, never anything a server sent.
func Describe(err error) string {
	var fe *fetchError
	var se *egress.StatusError
	var ne net.Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &fe):
		return fe.Error()
	case errors.As(err, &se):
		return fmt.Sprintf("%s: HTTP %d", catHTTPStatus, se.Code)
	case errors.Is(err, egress.ErrDenied):
		return catDenied
	case errors.Is(err, egress.ErrContentType):
		return catContentType
	case errors.Is(err, egress.ErrTooLarge):
		return catTooLarge
	case errors.Is(err, egress.ErrEncoding):
		return catEncoding
	case errors.Is(err, egress.ErrRedirects):
		return catRedirects
	case errors.Is(err, egress.ErrScheme):
		return catScheme
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return catTimeout
	case errors.Is(err, egress.ErrRequest):
		return catNetwork
	}
	return catOther
}
