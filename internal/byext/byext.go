// Package byext guesses a MIME type from a filename extension, used as a
// fallback when the raw bytes are inconclusive.
package byext

import "strings"

// extMap maps lowercase extensions (including the dot) to MIME types.
var extMap = map[string]string{
	".png":  "image/png",
	".jpg":  "image/jpeg",
	".jpeg": "image/jpeg",
	".gif":  "image/gif",
	".pdf":  "application/pdf",
	".zip":  "application/zip",
	".gz":   "application/gzip",
	".json": "application/json",
	".html": "text/html",
	".htm":  "text/html",
	".txt":  "text/plain; charset=utf-8",
	".go":   "text/plain; charset=utf-8",
	".md":   "text/plain; charset=utf-8",
}

// ExtHint returns a guessed MIME type based on filename's extension, or the
// empty string when the extension is missing or unknown.
func ExtHint(filename string) string {
	if filename == "" {
		return ""
	}
	dot := strings.LastIndex(filename, ".")
	if dot < 0 || dot == len(filename)-1 {
		return ""
	}
	ext := strings.ToLower(filename[dot:])
	if mime, ok := extMap[ext]; ok {
		return mime
	}
	return ""
}
