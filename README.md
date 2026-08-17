# mime-sniff

Detect the MIME type of a file from its raw bytes using magic signatures, with
a priority-ordered signature table and an extension-based fallback hint.

## Build

```sh
export GOTOOLCHAIN=local CGO_ENABLED=0
go build ./...
go build -o mime-sniff .
```

## Test

```sh
export GOTOOLCHAIN=local CGO_ENABLED=0
go test ./...
```

## Usage

```sh
# print the detected type of a file
mime-sniff example/sample.png

# show the matched signature bytes (up to N) on a match
mime-sniff --peek 16 example/sample.json
```

Packages:
- `internal/signature` — magic signature table and `Match`/`MatchInfo`.
- `internal/classify` — `Classify` applies signatures by priority, then a
  text/binary heuristic (NUL byte -> binary).
- `internal/byext` — `ExtHint` guesses a type from a filename extension.
