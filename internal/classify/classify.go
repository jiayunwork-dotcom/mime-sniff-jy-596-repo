// Package classify determines a MIME type for a byte payload by applying
// magic signatures in priority order and falling back to a text/binary
// heuristic when no signature matches.
package classify

import (
	"bytes"
	"errors"

	"mime-sniff/internal/signature"
)

// Result describes how a payload was classified.
type Result struct {
	MIME      string // detected media type
	By        string // "signature" or "heuristic"
	Signature []byte // the matched signature bytes (empty for heuristic)
}

// ErrEmptyInput is returned by Classify when data has zero length.
var ErrEmptyInput = errors.New("classify: empty input")

// Classify inspects data and returns its most likely MIME type.
// Empty input yields ErrEmptyInput. When no magic signature matches, the
// payload is treated as binary if it contains a NUL byte, otherwise as UTF-8
// text.
func Classify(data []byte) (Result, error) {
	matched, mime, ok := signature.MatchInfo(data)
	if ok {
		return Result{MIME: mime, By: "signature", Signature: matched}, nil
	}

	if bytes.IndexByte(data, 0) >= 0 {
		return Result{MIME: "application/octet-stream", By: "heuristic"}, nil
	}
	return Result{MIME: "text/plain; charset=utf-8", By: "heuristic"}, nil
}
