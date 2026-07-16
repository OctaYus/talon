package collect

import (
	"net/url"
	"strconv"
	"strings"
)

func looksLikeJS(contentType, u string) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript") {
		return true
	}
	if strings.Contains(ct, "application/json") {
		return true // API responses are worth extracting from too
	}
	p := strings.ToLower(stripFragment(u))
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	return strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".mjs") ||
		strings.HasSuffix(p, ".cjs") || strings.HasSuffix(p, ".json")
}

// hasJSBody heuristically decides whether a body (with an unhelpful
// content-type) is actually script worth scanning.
func hasJSBody(body string) bool {
	if len(body) < 24 {
		return false
	}
	head := body
	if len(head) > 4096 {
		head = head[:4096]
	}
	markers := []string{"function", "=>", "var ", "const ", "let ", "webpack", "__webpack", "module.exports", "!function"}
	hits := 0
	for _, m := range markers {
		if strings.Contains(head, m) {
			hits++
		}
	}
	return hits >= 2
}

func resolve(base, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "data:") || strings.HasPrefix(ref, "blob:") {
		return ""
	}
	b, err := url.Parse(base)
	if err != nil {
		return ""
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	resolved := b.ResolveReference(r)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	return stripFragment(resolved.String())
}

func originOf(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return p.Scheme + "://" + p.Host
}

func stripFragment(u string) string {
	if i := strings.Index(u, "#"); i >= 0 {
		return u[:i]
	}
	return u
}

func uniq(in []string) []string {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func itoa(i int) string { return strconv.Itoa(i) }
