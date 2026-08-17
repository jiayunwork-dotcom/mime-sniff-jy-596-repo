// Command mime-sniff detects the MIME type of files from their raw bytes using
// magic signatures, with an extension-based hint as a fallback.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"mime-sniff/internal/byext"
	"mime-sniff/internal/classify"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

// reorderArgs moves flags (tokens beginning with '-') ahead of positional
// arguments so that flags may appear after filenames while still being parsed.
func reorderArgs(args []string) []string {
	var flags, pos []string
	i := 0
	for i < len(args) {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" && a != "--" {
			if strings.Contains(a, "=") {
				flags = append(flags, a)
				i++
				continue
			}
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				flags = append(flags, a, args[i+1])
				i += 2
				continue
			}
			flags = append(flags, a)
			i++
			continue
		}
		pos = append(pos, a)
		i++
	}
	return append(flags, pos...)
}

func run(args []string) int {
	fs := flag.NewFlagSet("mime-sniff", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	peek := fs.Int("peek", 0, "number of leading signature bytes to display on a match")
	if err := fs.Parse(reorderArgs(args)); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fs.Usage()
		return 2
	}

	rc := 0
	for _, path := range rest {
		if err := process(path, *peek); err != nil {
			fmt.Fprintf(os.Stderr, "mime-sniff: %s: %v\n", path, err)
			rc = 1
		}
	}
	return rc
}

func process(path string, peek int) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	res, err := classify.Classify(data)
	if err != nil {
		return err
	}

	if peek > 0 && len(res.Signature) > 0 {
		n := peek
		if n > len(res.Signature) {
			n = len(res.Signature)
		}
		fmt.Printf("%s: %s (%s) signature=% x\n", path, res.MIME, res.By, res.Signature[:n])
		return nil
	}

	if hint := byext.ExtHint(path); hint != "" && res.MIME == "application/octet-stream" {
		fmt.Printf("%s: %s (%s) ext-hint=%s\n", path, res.MIME, res.By, hint)
		return nil
	}

	fmt.Printf("%s: %s (%s)\n", path, res.MIME, res.By)
	return nil
}
