package byext

import "testing"

func TestExtHintKnown(t *testing.T) {
	cases := map[string]string{
		"photo.png":  "image/png",
		"a.JPG":      "image/jpeg",
		"doc.PDF":    "application/pdf",
		"pack.zip":   "application/zip",
		"data.json":  "application/json",
		"page.HTML":  "text/html",
		"note.txt":   "text/plain; charset=utf-8",
		"archive.gz": "application/gzip",
	}
	for name, want := range cases {
		if got := ExtHint(name); got != want {
			t.Fatalf("ExtHint(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestExtHintWithPath(t *testing.T) {
	if got := ExtHint("/var/data/report.pdf"); got != "application/pdf" {
		t.Fatalf("ExtHint with path = %q, want application/pdf", got)
	}
}

func TestExtHintUnknown(t *testing.T) {
	if got := ExtHint("data.unknownext"); got != "" {
		t.Fatalf("expected empty for unknown extension, got %q", got)
	}
}

func TestExtHintNoExtension(t *testing.T) {
	if got := ExtHint("Makefile"); got != "" {
		t.Fatalf("expected empty for no extension, got %q", got)
	}
}

func TestExtHintEmpty(t *testing.T) {
	if got := ExtHint(""); got != "" {
		t.Fatalf("expected empty for empty filename, got %q", got)
	}
}
