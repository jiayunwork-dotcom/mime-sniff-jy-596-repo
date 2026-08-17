package classify

import (
	"errors"
	"testing"
)

func TestClassifyPNG(t *testing.T) {
	data := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	res, err := Classify(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.MIME != "image/png" || res.By != "signature" {
		t.Fatalf("expected image/png signature, got %+v", res)
	}
	if len(res.Signature) != 8 {
		t.Fatalf("expected 8 signature bytes, got %d", len(res.Signature))
	}
}

func TestClassifyEmpty(t *testing.T) {
	_, err := Classify([]byte{})
	if err == nil {
		t.Fatalf("expected error for empty input")
	}
	if !errors.Is(err, ErrEmptyInput) {
		t.Fatalf("expected ErrEmptyInput, got %v", err)
	}
}

func TestClassifyBinaryNUL(t *testing.T) {
	// A NUL byte anywhere marks the payload as binary.
	data := []byte("hello\x00world")
	res, err := Classify(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.MIME != "application/octet-stream" || res.By != "heuristic" {
		t.Fatalf("expected binary heuristic, got %+v", res)
	}
}

func TestClassifyText(t *testing.T) {
	data := []byte("the quick brown fox jumps over the lazy dog")
	res, err := Classify(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.MIME != "text/plain; charset=utf-8" || res.By != "heuristic" {
		t.Fatalf("expected text heuristic, got %+v", res)
	}
}

func TestClassifyJSON(t *testing.T) {
	res, err := Classify([]byte("{ \"k\": [1, 2, 3] }"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.MIME != "application/json" {
		t.Fatalf("expected application/json, got %q", res.MIME)
	}
}
