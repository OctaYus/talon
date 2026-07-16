package collect

import (
	"context"
	"regexp"
	"strings"
	"sync"

	"golang.org/x/net/html"

	"github.com/octayus/talon/internal/model"
)

// staticCollector implements Tier 1: fetch, parse HTML, recurse through every
// referenced JS file, and reconstruct webpack chunk-map URLs that never loaded.
type staticCollector struct {
	f       *Fetcher
	depth   int
	logf    func(string, ...any)
	maxURLs int
}

// collectStatic walks the static asset graph starting at rootURL. It returns
// every JS/JSON asset discovered plus the root document's HTML (for SPA
// detection). Recursion is capped by depth and a hard URL ceiling.
func (c *staticCollector) collect(ctx context.Context, rootURL string, isJS bool) (assets []model.JSAsset, rootHTML string, err error) {
	visited := map[string]struct{}{}
	var mu sync.Mutex
	var collected []model.JSAsset

	addAsset := func(a model.JSAsset) {
		mu.Lock()
		collected = append(collected, a)
		mu.Unlock()
	}
	markNew := func(u string) bool {
		mu.Lock()
		defer mu.Unlock()
		if len(visited) >= c.maxURLs {
			return false
		}
		if _, ok := visited[u]; ok {
			return false
		}
		visited[u] = struct{}{}
		return true
	}

	// Fetch the root.
	root, err := c.f.Get(ctx, rootURL)
	if err != nil {
		return nil, "", err
	}
	markNew(root.FinalURL)
	markNew(rootURL)

	var jsQueue []string
	if isJS || looksLikeJS(root.ContentType, root.FinalURL) {
		// The target itself is a script.
		addAsset(model.JSAsset{URL: root.FinalURL, Content: root.Body, Via: "static"})
		jsQueue = append(jsQueue, extractJSRefs(root.FinalURL, root.Body)...)
	} else {
		rootHTML = root.Body
		jsURLs, inlines := parseHTML(root.FinalURL, root.Body)
		for i, inline := range inlines {
			addAsset(model.JSAsset{
				URL:     root.FinalURL + "#inline-" + itoa(i),
				Content: inline,
				Via:     "static",
			})
		}
		jsQueue = append(jsQueue, jsURLs...)
	}

	// BFS through referenced JS files, level by level, up to depth. Webpack
	// chunk-map reconstruction is handled centrally by the orchestrator so it
	// also covers browser-discovered assets and isn't done twice.
	for level := 0; level < c.depth && len(jsQueue) > 0; level++ {
		if ctx.Err() != nil {
			break
		}
		var next []string
		var nmu sync.Mutex
		var wg sync.WaitGroup

		for _, u := range jsQueue {
			if !markNew(u) {
				continue
			}
			wg.Add(1)
			go func(u string) {
				defer wg.Done()
				res, err := c.f.Get(ctx, u)
				if err != nil {
					if c.logf != nil {
						c.logf("  static: fetch failed %s: %v", u, err)
					}
					return
				}
				if !looksLikeJS(res.ContentType, res.FinalURL) && !hasJSBody(res.Body) {
					return
				}
				addAsset(model.JSAsset{URL: res.FinalURL, Content: res.Body, Via: "static"})

				refs := extractJSRefs(res.FinalURL, res.Body)
				nmu.Lock()
				next = append(next, refs...)
				nmu.Unlock()
			}(u)
		}
		wg.Wait()
		jsQueue = next
	}

	return collected, rootHTML, nil
}

// --- HTML parsing --------------------------------------------------------

func parseHTML(baseURL, body string) (jsURLs, inlineScripts []string) {
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return
	}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "script":
				src, hasSrc := attr(n, "src")
				if hasSrc {
					if u := resolve(baseURL, src); u != "" {
						jsURLs = append(jsURLs, u)
					}
				} else if n.FirstChild != nil {
					if txt := strings.TrimSpace(n.FirstChild.Data); len(txt) > 0 {
						inlineScripts = append(inlineScripts, txt)
					}
				}
			case "link":
				rel, _ := attr(n, "rel")
				href, hasHref := attr(n, "href")
				as, _ := attr(n, "as")
				rel = strings.ToLower(rel)
				if hasHref && (rel == "preload" || rel == "modulepreload" || rel == "prefetch") &&
					(strings.Contains(strings.ToLower(as), "script") || strings.HasSuffix(strings.ToLower(href), ".js")) {
					if u := resolve(baseURL, href); u != "" {
						jsURLs = append(jsURLs, u)
					}
				}
			}
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch)
		}
	}
	walk(doc)
	return uniq(jsURLs), inlineScripts
}

func attr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val, true
		}
	}
	return "", false
}

// --- JS reference extraction --------------------------------------------

var (
	jsRefRe = regexp.MustCompile(`["'` + "`" + `]([a-zA-Z0-9_./\-]+\.(?:js|mjs|cjs))(?:\?[^"'` + "`" + `]*)?["'` + "`" + `]`)
	absRe   = regexp.MustCompile(`https?://[a-zA-Z0-9._\-]+(?::\d+)?/[a-zA-Z0-9._~:/?#\[\]@!$&()*+,;=%\-]*\.(?:js|mjs|cjs)`)
)

// extractJSRefs finds JS files referenced from within a JS file.
func extractJSRefs(baseURL, content string) []string {
	var out []string
	for _, m := range absRe.FindAllString(content, -1) {
		out = append(out, stripFragment(m))
	}
	for _, m := range jsRefRe.FindAllStringSubmatch(content, -1) {
		if u := resolve(baseURL, m[1]); u != "" {
			out = append(out, u)
		}
	}
	return uniq(out)
}

// --- webpack chunk-map reconstruction -----------------------------------

var (
	// {123:"a1b2c3",456:"deadbeef"} style id -> content-hash maps.
	chunkMapRe = regexp.MustCompile(`\{((?:\s*"?\d+"?\s*:\s*"[0-9a-zA-Z]{4,40}"\s*,?){2,})\}`)
	chunkKVRe  = regexp.MustCompile(`"?(\d+)"?\s*:\s*"([0-9a-zA-Z]{4,40})"`)
	chunkDirRe = regexp.MustCompile(`([a-zA-Z0-9._\-/]*?static/chunks/(?:[a-zA-Z0-9._\-]+/)*)`)
)

// reconstructChunks parses the webpack runtime chunk map and synthesizes every
// chunk URL under a static/chunks/ path — even chunks that never loaded. It
// emits several plausible filename shapes; non-existent ones simply 404 and are
// dropped by the fetcher, favoring completeness.
func reconstructChunks(baseURL, content string, knownURLs []string) []string {
	bases := chunkBases(baseURL, content, knownURLs)
	if len(bases) == 0 {
		return nil
	}
	var out []string
	seen := map[string]struct{}{}
	push := func(u string) {
		if u == "" {
			return
		}
		if _, ok := seen[u]; ok {
			return
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}

	for _, mapMatch := range chunkMapRe.FindAllStringSubmatch(content, -1) {
		for _, kv := range chunkKVRe.FindAllStringSubmatch(mapMatch[1], -1) {
			id, hash := kv[1], kv[2]
			for _, b := range bases {
				push(b + id + "." + hash + ".js")
				push(b + hash + ".js")
				push(b + id + "-" + hash + ".js")
			}
		}
	}
	return out
}

// chunkBases derives candidate "static/chunks/" base directories from the file
// itself, from previously seen script URLs, and from the origin as a fallback.
func chunkBases(baseURL, content string, knownURLs []string) []string {
	set := map[string]struct{}{}
	add := func(dir string) {
		if dir != "" {
			set[dir] = struct{}{}
		}
	}

	origin := originOf(baseURL)
	// From known/loaded script URLs that live under a chunks dir.
	for _, u := range append(knownURLs, baseURL) {
		if i := strings.Index(u, "/static/chunks/"); i >= 0 {
			// keep directory portion up to the last slash
			if j := strings.LastIndex(u, "/"); j > i {
				add(u[:j+1])
			}
		}
	}
	// From an assetPrefix/publicPath hint inside the JS.
	for _, m := range chunkDirRe.FindAllStringSubmatch(content, -1) {
		frag := m[1]
		if strings.HasPrefix(frag, "http") {
			add(strings.TrimRight(frag, "/") + "/")
		} else {
			add(origin + "/" + strings.TrimLeft(frag, "/"))
		}
	}
	// Fallbacks.
	add(origin + "/_next/static/chunks/")
	add(origin + "/static/chunks/")

	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	return out
}
