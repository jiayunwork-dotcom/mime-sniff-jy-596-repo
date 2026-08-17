package signature

import "testing"

func TestMatchPNG(t *testing.T) {
	data := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00}
	mime, ok := Match(data)
	if !ok || mime != "image/png" {
		t.Fatalf("expected image/png, got %q ok=%v", mime, ok)
	}
}

func TestMatchJPEG(t *testing.T) {
	data := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10}
	mime, ok := Match(data)
	if !ok || mime != "image/jpeg" {
		t.Fatalf("expected image/jpeg, got %q ok=%v", mime, ok)
	}
}

func TestMatchGIFVersions(t *testing.T) {
	for _, p := range []string{"GIF87a", "GIF89a"} {
		mime, ok := Match([]byte(p + "xxxx"))
		if !ok || mime != "image/gif" {
			t.Fatalf("prefix %q: expected image/gif, got %q ok=%v", p, mime, ok)
		}
	}
}

func TestMatchPDFZipGzip(t *testing.T) {
	cases := []struct {
		data []byte
		want string
	}{
		{[]byte("%PDF-1.4 stuff"), "application/pdf"},
		{[]byte("PK\x03\x04content"), "application/zip"},
		{[]byte{0x1f, 0x8b, 0x08, 0x00}, "application/gzip"},
	}
	for _, c := range cases {
		mime, ok := Match(c.data)
		if !ok || mime != c.want {
			t.Fatalf("data %v: expected %q, got %q ok=%v", c.data, c.want, mime, ok)
		}
	}
}

func TestMatchJSON(t *testing.T) {
	if mime, ok := Match([]byte("{ \"a\": 1 }")); !ok || mime != "application/json" {
		t.Fatalf("expected application/json, got %q ok=%v", mime, ok)
	}
	if mime, ok := Match([]byte("[1,2,3]")); !ok || mime != "application/json" {
		t.Fatalf("expected application/json, got %q ok=%v", mime, ok)
	}
}

func TestMatchHTML(t *testing.T) {
	if mime, ok := Match([]byte("<!DOCTYPE html>")); !ok || mime != "text/html" {
		t.Fatalf("expected text/html, got %q ok=%v", mime, ok)
	}
	if mime, ok := Match([]byte("<html><body>")); !ok || mime != "text/html" {
		t.Fatalf("expected text/html, got %q ok=%v", mime, ok)
	}
}

func TestMatchUTF8BOM(t *testing.T) {
	data := []byte{0xef, 0xbb, 0xbf, 'h', 'i'}
	if mime, ok := Match(data); !ok || mime != "text/plain; charset=utf-8" {
		t.Fatalf("expected text/plain; charset=utf-8, got %q ok=%v", mime, ok)
	}
}

func TestMatchNil(t *testing.T) {
	if mime, ok := Match(nil); ok {
		t.Fatalf("nil input should not match, got %q", mime)
	}
}

func TestMatchShortSlice(t *testing.T) {
	// data shorter than any signature prefix must not match.
	if mime, ok := Match([]byte("PK")); ok {
		t.Fatalf("short input should not match, got %q", mime)
	}
}

func TestMatchInfoBytes(t *testing.T) {
	matched, mime, ok := MatchInfo([]byte{0xff, 0xd8, 0xff, 0x00})
	if !ok || mime != "image/jpeg" {
		t.Fatalf("expected image/jpeg, got %q ok=%v", mime, ok)
	}
	if len(matched) != 3 || matched[0] != 0xff || matched[1] != 0xd8 || matched[2] != 0xff {
		t.Fatalf("unexpected matched bytes: %v", matched)
	}
}
