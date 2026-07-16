// Package input reads targets from any of -l/-u/-d/stdin, auto-detects the
// type of each line (bare host, full URL, or direct .js URL), and normalizes
// them into a deduplicated target list.
package input

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// Kind classifies a target.
type Kind int

const (
	KindPage Kind = iota // HTML page / host to crawl
	KindJS               // a direct .js (or .mjs) file
)

// Target is one normalized input.
type Target struct {
	Raw       string // exactly as supplied
	URL       string // normalized absolute URL (scheme may still be probed)
	Kind      Kind
	SchemeSet bool // true if the input carried an explicit scheme
}

// Options controls where targets are read from.
type Options struct {
	ListFile string
	URL      string
	Domain   string
	Stdin    io.Reader // non-nil only when stdin is piped
}

// Collect gathers, normalizes and dedupes all targets from the options.
func Collect(opt Options) ([]Target, error) {
	var raw []string

	if opt.URL != "" {
		raw = append(raw, opt.URL)
	}
	if opt.Domain != "" {
		raw = append(raw, opt.Domain)
	}
	if opt.ListFile != "" {
		lines, err := readLines(opt.ListFile)
		if err != nil {
			return nil, err
		}
		raw = append(raw, lines...)
	}
	if opt.Stdin != nil {
		lines, err := readAll(opt.Stdin)
		if err != nil {
			return nil, err
		}
		raw = append(raw, lines...)
	}

	seen := map[string]struct{}{}
	var out []Target
	for _, line := range raw {
		t, ok := Normalize(line)
		if !ok {
			continue
		}
		if _, dup := seen[t.URL]; dup {
			continue
		}
		seen[t.URL] = struct{}{}
		out = append(out, t)
	}
	return out, nil
}

// Normalize turns a single raw line into a Target. It returns ok=false for
// blank lines and comments.
func Normalize(line string) (Target, bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return Target{}, false
	}

	t := Target{Raw: s}
	lower := strings.ToLower(s)

	switch {
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		t.URL = s
		t.SchemeSet = true
	default:
		// Bare host or host/path. Default to https and let the collector
		// fall back to http if the probe fails.
		s = strings.TrimPrefix(s, "//")
		t.URL = "https://" + s
		t.SchemeSet = false
	}

	if isJSPath(t.URL) {
		t.Kind = KindJS
	} else {
		t.Kind = KindPage
	}
	return t, true
}

func isJSPath(u string) bool {
	path := u
	if i := strings.Index(path, "://"); i >= 0 {
		path = path[i+3:]
	}
	// strip query/fragment
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	path = strings.ToLower(path)
	return strings.HasSuffix(path, ".js") || strings.HasSuffix(path, ".mjs") ||
		strings.HasSuffix(path, ".cjs") || strings.HasSuffix(path, ".jsx")
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readAll(f)
}

func readAll(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out, sc.Err()
}
