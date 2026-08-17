// Package signature detects MIME types from raw bytes using magic signatures.
package signature

import "bytes"

// Sig is a single magic-number rule: at Offset within the data, the Prefix
// bytes must match exactly for the MIME type to be reported.
type Sig struct {
	MIME   string
	Offset int
	Prefix []byte
}

// table is ordered by detection priority (earlier entries win).
var table = []Sig{
	{MIME: "image/png", Offset: 0, Prefix: []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}},
	{MIME: "image/jpeg", Offset: 0, Prefix: []byte{0xff, 0xd8, 0xff}},
	{MIME: "image/gif", Offset: 0, Prefix: []byte("GIF87a")},
	{MIME: "image/gif", Offset: 0, Prefix: []byte("GIF89a")},
	{MIME: "application/pdf", Offset: 0, Prefix: []byte("%PDF-")},
	{MIME: "application/zip", Offset: 0, Prefix: []byte("PK\x03\x04")},
	{MIME: "application/gzip", Offset: 0, Prefix: []byte{0x1f, 0x8b}},
	{MIME: "text/plain; charset=utf-8", Offset: 0, Prefix: []byte{0xef, 0xbb, 0xbf}},
	{MIME: "text/html", Offset: 0, Prefix: []byte("<!DOCTYPE")},
	{MIME: "text/html", Offset: 0, Prefix: []byte("<html")},
	{MIME: "application/json", Offset: 0, Prefix: []byte("{")},
	{MIME: "application/json", Offset: 0, Prefix: []byte("[")},
}

// Match returns the highest-priority MIME type whose signature matches data.
// ok is false when no signature matches.
func Match(data []byte) (mime string, ok bool) {
	_, mime, ok = MatchInfo(data)
	return mime, ok
}

// MatchInfo is like Match but also returns the exact bytes that matched.
func MatchInfo(data []byte) (matched []byte, mime string, ok bool) {
	for _, s := range table {
		if s.Offset < 0 {
			continue
		}
		end := s.Offset + len(s.Prefix)
		if end > len(data) {
			continue
		}
		seg := data[s.Offset:end]
		if bytes.Equal(seg, s.Prefix) {
			return append([]byte(nil), seg...), s.MIME, true
		}
	}
	return nil, "", false
}

// Table returns a copy of the signature table for inspection.
func Table() []Sig {
	out := make([]Sig, len(table))
	copy(out, table)
	return out
}
