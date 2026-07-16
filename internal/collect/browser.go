package collect

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/playwright-community/playwright-go"

	"github.com/octayus/talon/internal/model"
)

// browserPool lazily boots a single headless Chromium and hands out contexts
// bounded by a semaphore (contexts are RAM-heavy, ~100-150MB each).
type browserPool struct {
	sem     chan struct{}
	timeout time.Duration
	logf    func(string, ...any)

	once    sync.Once
	pw      *playwright.Playwright
	browser playwright.Browser
	initErr error
}

func newBrowserPool(concurrency int, timeout time.Duration, logf func(string, ...any)) *browserPool {
	if concurrency <= 0 {
		concurrency = 10
	}
	return &browserPool{
		sem:     make(chan struct{}, concurrency),
		timeout: timeout,
		logf:    logf,
	}
}

func (b *browserPool) init() error {
	b.once.Do(func() {
		pw, err := playwright.Run()
		if err != nil {
			// Driver/browsers likely not installed — try once, then give up.
			if ierr := playwright.Install(&playwright.RunOptions{Browsers: []string{"chromium"}}); ierr != nil {
				b.initErr = fmt.Errorf("playwright unavailable: %v (install: %v)", err, ierr)
				return
			}
			pw, err = playwright.Run()
			if err != nil {
				b.initErr = fmt.Errorf("playwright run: %w", err)
				return
			}
		}
		browser, err := pw.Chromium.Launch(playwright.BrowserTypeLaunchOptions{
			Headless: playwright.Bool(true),
			Args:     []string{"--no-sandbox", "--disable-dev-shm-usage"},
		})
		if err != nil {
			b.initErr = fmt.Errorf("chromium launch: %w", err)
			_ = pw.Stop()
			return
		}
		b.pw = pw
		b.browser = browser
	})
	return b.initErr
}

func (b *browserPool) available() bool { return b.init() == nil }

func (b *browserPool) close() {
	if b.browser != nil {
		_ = b.browser.Close()
	}
	if b.pw != nil {
		_ = b.pw.Stop()
	}
}

// collect drives a real browser: capture every network response body, wait for
// network idle, then trigger lazy loading (scroll + interaction) so lazy chunks
// and dynamically injected scripts are all captured.
func (b *browserPool) collect(ctx context.Context, targetURL string) ([]model.JSAsset, error) {
	if err := b.init(); err != nil {
		return nil, err
	}

	select {
	case b.sem <- struct{}{}:
		defer func() { <-b.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	bctx, err := b.browser.NewContext(playwright.BrowserNewContextOptions{
		UserAgent: playwright.String(defaultUA),
		IgnoreHttpsErrors: playwright.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	defer bctx.Close()

	page, err := bctx.NewPage()
	if err != nil {
		return nil, err
	}

	var mu sync.Mutex
	assets := map[string]model.JSAsset{}

	page.On("response", func(response playwright.Response) {
		rt := response.Request().ResourceType()
		u := response.URL()
		if rt != "script" && rt != "xhr" && rt != "fetch" && !looksLikeJS("", u) {
			return
		}
		body, berr := response.Body()
		if berr != nil || len(body) == 0 {
			return
		}
		mu.Lock()
		if _, ok := assets[u]; !ok {
			assets[u] = model.JSAsset{URL: u, Content: string(body), Via: "browser"}
		}
		mu.Unlock()
	})

	timeoutMS := float64(b.timeout / time.Millisecond)
	if timeoutMS <= 0 {
		timeoutMS = 30000
	}
	if _, err := page.Goto(targetURL, playwright.PageGotoOptions{
		WaitUntil: playwright.WaitUntilStateNetworkidle,
		Timeout:   playwright.Float(timeoutMS),
	}); err != nil {
		if b.logf != nil {
			b.logf("  browser: goto %s: %v", targetURL, err)
		}
		// Keep whatever we captured before the failure/timeout.
	}

	b.triggerLazy(ctx, page)

	mu.Lock()
	out := make([]model.JSAsset, 0, len(assets))
	for _, a := range assets {
		out = append(out, a)
	}
	mu.Unlock()
	return out, nil
}

// triggerLazy scrolls and performs a light interaction pass to force lazy
// chunks to load, waiting briefly for network to settle between actions.
func (b *browserPool) triggerLazy(ctx context.Context, page playwright.Page) {
	steps := []string{
		`window.scrollTo(0, document.body.scrollHeight)`,
		`window.scrollTo(0, document.body.scrollHeight/2)`,
		`window.scrollTo(0, document.body.scrollHeight)`,
		`document.querySelectorAll('a,button').forEach((el,i)=>{ if(i<8){ try{ el.dispatchEvent(new MouseEvent('mouseover',{bubbles:true})); }catch(e){} } })`,
		`window.scrollTo(0, document.body.scrollHeight)`,
	}
	for _, s := range steps {
		if ctx.Err() != nil {
			return
		}
		_, _ = page.Evaluate(s)
		sleepCtx(ctx, 700*time.Millisecond)
	}
	// Final settle for any last chunk requests.
	sleepCtx(ctx, 1200*time.Millisecond)
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}
