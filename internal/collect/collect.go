// Package collect implements the two-tier collection core: Tier 1 static
// crawling (HTML + recursive JS + webpack chunk-map reconstruction) and Tier 2
// headless-browser capture via playwright-go, auto-selected per target.
package collect

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/octayus/talon/internal/input"
	"github.com/octayus/talon/internal/model"
)

// Config controls collection behavior.
type Config struct {
	HTTPConcurrency    int
	BrowserConcurrency int
	Timeout            time.Duration
	Retries            int
	RatePerHost        float64
	Depth              int
	MaxURLsPerTarget   int
	NoBrowser          bool
	ForceBrowser       bool
	Probe              bool
	Logf               func(string, ...any)
}

// Collector orchestrates both tiers.
type Collector struct {
	cfg     Config
	fetcher *Fetcher
	static  *staticCollector
	browser *browserPool
}

// Outcome reports what was collected for one target.
type Outcome struct {
	ResolvedURL string
	Assets      []model.JSAsset
	UsedBrowser bool
	IsSPA       bool
	Skipped     bool
	Err         error
}

// New builds a Collector. The HTTP fetcher and browser pool are shared across
// all targets so the two concurrency limits are global.
func New(cfg Config) *Collector {
	if cfg.Depth <= 0 {
		cfg.Depth = 3
	}
	if cfg.MaxURLsPerTarget <= 0 {
		cfg.MaxURLsPerTarget = 3000
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	f := NewFetcher(FetcherConfig{
		Concurrency: cfg.HTTPConcurrency,
		Timeout:     cfg.Timeout,
		Retries:     cfg.Retries,
		RatePerHost: cfg.RatePerHost,
	})
	return &Collector{
		cfg:     cfg,
		fetcher: f,
		static: &staticCollector{
			f:       f,
			depth:   cfg.Depth,
			logf:    logf,
			maxURLs: cfg.MaxURLsPerTarget,
		},
		browser: newBrowserPool(cfg.BrowserConcurrency, cfg.Timeout, logf),
	}
}

// Close releases the browser resources.
func (c *Collector) Close() { c.browser.close() }

// Collect gathers every JS asset related to a target using both tiers.
func (c *Collector) Collect(ctx context.Context, t input.Target) Outcome {
	out := Outcome{}

	resolved, err := c.resolveScheme(ctx, t)
	if err != nil {
		if c.cfg.Probe {
			out.Skipped = true
		}
		out.Err = err
		return out
	}
	out.ResolvedURL = resolved

	assetMap := map[string]model.JSAsset{}
	visited := map[string]struct{}{}
	var mu sync.Mutex
	addAsset := func(a model.JSAsset) {
		mu.Lock()
		if _, ok := assetMap[a.URL]; !ok {
			assetMap[a.URL] = a
		}
		visited[a.URL] = struct{}{}
		mu.Unlock()
	}

	// Tier 1 — always runs.
	staticAssets, rootHTML, serr := c.static.collect(ctx, resolved, t.Kind == input.KindJS)
	if serr != nil {
		out.Err = serr
	}
	for _, a := range staticAssets {
		addAsset(a)
	}
	out.IsSPA = isSPA(rootHTML)

	// Tier 2 — headless browser, auto-selected.
	if t.Kind != input.KindJS && c.wantBrowser(out.IsSPA) {
		if c.browser.available() {
			out.UsedBrowser = true
			c.cfg.Logf("  browser: driving %s (spa=%v)", resolved, out.IsSPA)
			bAssets, berr := c.browser.collect(ctx, resolved)
			if berr != nil {
				c.cfg.Logf("  browser: %v", berr)
			}
			for _, a := range bAssets {
				addAsset(a)
			}
		} else {
			c.cfg.Logf("  browser: unavailable, static-only for %s", resolved)
		}
	}

	// Backstop — webpack chunk-map enumeration over everything collected,
	// including browser-injected scripts, recursed up to depth.
	c.chunkBackstop(ctx, assetMap, visited, addAsset)

	out.Assets = make([]model.JSAsset, 0, len(assetMap))
	for _, a := range assetMap {
		out.Assets = append(out.Assets, a)
	}
	return out
}

func (c *Collector) wantBrowser(spa bool) bool {
	switch {
	case c.cfg.ForceBrowser:
		return true
	case c.cfg.NoBrowser:
		return false
	default:
		return spa
	}
}

// resolveScheme fetches the root, falling back https->http when the input had
// no explicit scheme. With --probe it doubles as a liveness pre-filter.
func (c *Collector) resolveScheme(ctx context.Context, t input.Target) (string, error) {
	if t.SchemeSet {
		if _, err := c.fetcher.Get(ctx, t.URL); err != nil {
			return "", err
		}
		return t.URL, nil
	}
	httpsURL := t.URL
	if _, err := c.fetcher.Get(ctx, httpsURL); err == nil {
		return httpsURL, nil
	}
	httpURL := "http://" + strings.TrimPrefix(httpsURL, "https://")
	if _, err := c.fetcher.Get(ctx, httpURL); err == nil {
		return httpURL, nil
	}
	return "", errDead
}

// chunkBackstop derives webpack chunk URLs from every asset body and fetches
// any not already seen, recursing so reconstructed chunks yield further chunks.
func (c *Collector) chunkBackstop(ctx context.Context, assetMap map[string]model.JSAsset, visited map[string]struct{}, addAsset func(model.JSAsset)) {
	var mu sync.Mutex
	known := func() []string {
		mu.Lock()
		defer mu.Unlock()
		ks := make([]string, 0, len(assetMap))
		for k := range assetMap {
			ks = append(ks, k)
		}
		return ks
	}

	for level := 0; level < c.cfg.Depth; level++ {
		if ctx.Err() != nil {
			return
		}
		knownURLs := known()

		// Gather candidate chunk URLs from current asset bodies.
		candSet := map[string]struct{}{}
		mu.Lock()
		for _, a := range assetMap {
			for _, u := range reconstructChunks(a.URL, a.Content, knownURLs) {
				candSet[u] = struct{}{}
			}
		}
		mu.Unlock()

		// Filter to genuinely new URLs.
		var candidates []string
		mu.Lock()
		for u := range candSet {
			if _, seen := visited[u]; !seen {
				visited[u] = struct{}{}
				candidates = append(candidates, u)
			}
		}
		mu.Unlock()
		if len(candidates) == 0 {
			return
		}

		var wg sync.WaitGroup
		for _, u := range candidates {
			wg.Add(1)
			go func(u string) {
				defer wg.Done()
				res, err := c.fetcher.Get(ctx, u)
				if err != nil {
					return // reconstructed chunk that doesn't exist: 404, ignore
				}
				if !looksLikeJS(res.ContentType, res.FinalURL) && !hasJSBody(res.Body) {
					return
				}
				addAsset(model.JSAsset{URL: res.FinalURL, Content: res.Body, Via: "chunkmap"})
			}(u)
		}
		wg.Wait()
	}
}

// isSPA heuristically detects a JS-heavy SPA (Next.js/webpack markers or a thin
// server-rendered body) that warrants a real browser.
func isSPA(htmlBody string) bool {
	if htmlBody == "" {
		return false
	}
	markers := []string{
		"__NEXT_DATA__", "_next/static", "/_nuxt/", "window.__NUXT__",
		"webpackJsonp", "__webpack_require__", "window.__INITIAL_STATE__",
		"data-reactroot", "id=\"root\"", "id=\"app\"", "ng-version",
		"window.__remixContext", "self.__next_f",
	}
	low := strings.ToLower(htmlBody)
	for _, m := range markers {
		if strings.Contains(low, strings.ToLower(m)) {
			return true
		}
	}
	// Thin body: lots of scripts, little visible text.
	scriptCount := strings.Count(low, "<script")
	textLen := len(visibleText(htmlBody))
	return scriptCount >= 3 && textLen < 1500
}

func visibleText(h string) string {
	var b strings.Builder
	inTag := false
	for _, r := range h {
		switch r {
		case '<':
			inTag = true
		case '>':
			inTag = false
		default:
			if !inTag {
				b.WriteRune(r)
			}
		}
	}
	return strings.TrimSpace(b.String())
}

type deadError struct{}

func (deadError) Error() string { return "host unreachable (no https/http response)" }

var errDead = deadError{}
